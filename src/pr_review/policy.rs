// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Policy, path, patch, snapshot, chunking, review-schema and receipt validation.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::json::{canonical, digest};
use super::{
    MODELS, PR_AGENT_SHA, ReviewError, SCANNER_VERSION, as_finite_f64, as_json_int, field,
    field_str, has_exact_keys, is_full_sha, is_hex64, is_repository, require, runtime_err,
};
use crate::py;

static SECRET_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|/)(?:\.env(?:\.|$)|\.secrets|credentials|secrets/|private[-_]key)")
        .expect("valid secret path regex")
});
static HUNK_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@.*\z")
        .expect("valid hunk header regex")
});
static ISSUE_HEADER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A\[P[0-3]\] .+").expect("valid issue header regex"));

const SECRET_SUFFIXES: [&str; 6] = [".pem", ".key", ".p12", ".pfx", ".token", ".tokens"];
const REVIEW_KEYS: [&str; 4] = [
    "key_issues_to_review",
    "security_concerns",
    "merge_recommendation",
    "risk_level",
];
const ISSUE_KEYS: [&str; 5] = [
    "relevant_file",
    "issue_header",
    "issue_content",
    "start_line",
    "end_line",
];
const REPORT_ALLOWED_KEYS: [&str; 9] = [
    "schema",
    "context_hash",
    "engine_sha",
    "complete",
    "remaining_files",
    "failed_chunks",
    "reservation_usd",
    "spent_usd",
    "reviews",
];

fn validate_policy_limits(policy: &Value) -> Result<(), ReviewError> {
    for (name, ceiling) in [
        ("max_review_usd", 3.0),
        ("max_chunks", 12.0),
        ("chunk_bytes", 180_000.0),
        ("output_tokens", 16_000.0),
    ] {
        let val = as_finite_f64(field(policy, name)?);
        require(
            val.is_some_and(|v| v > 0.0 && v <= ceiling),
            "invalid_budget_or_size_limit",
        )?;
    }
    for name in ["max_chunks", "chunk_bytes", "output_tokens"] {
        require(
            as_json_int(field(policy, name)?).is_some(),
            "non_integer_size_limit",
        )?;
    }
    let instructions = field(policy, "instructions")?.as_str();
    require(
        instructions.is_some_and(|s| py::char_len(s) <= 8000),
        "invalid_review_instructions",
    )
}

fn validate_policy_prices(policy: &Value) -> Result<(), ReviewError> {
    let Some(prices_map) = field(policy, "prices")?.as_object() else {
        return Err(ReviewError::new("invalid_price_ceiling"));
    };
    require(has_exact_keys(prices_map, &MODELS), "invalid_price_ceiling")?;
    for model in MODELS {
        let Some(entry) = prices_map.get(model).and_then(Value::as_object) else {
            return Err(ReviewError::new("invalid_price_ceiling"));
        };
        require(
            has_exact_keys(entry, &["input", "output"]),
            "invalid_price_ceiling",
        )?;
        for rate in ["input", "output"] {
            let val = as_finite_f64(&entry[rate]);
            require(
                val.is_some_and(|v| v > 0.0 && v <= 25.0),
                "invalid_price_ceiling",
            )?;
        }
    }
    Ok(())
}

pub fn validate_policy(policy: &Value) -> Result<(), ReviewError> {
    require(
        as_json_int(field(policy, "schema")?) == Some(1)
            && field(policy, "mode")?.as_str() == Some("advisory"),
        "unsupported_policy",
    )?;
    let models_ok = field(policy, "models")?.as_array().is_some_and(|arr| {
        arr.len() == MODELS.len()
            && arr
                .iter()
                .zip(MODELS)
                .all(|(v, expected)| v.as_str() == Some(expected))
    });
    require(models_ok, "forbidden_model_or_fallback")?;
    require(
        field(policy, "private_repositories")? == &Value::Bool(false),
        "private_routes_not_qualified",
    )?;
    validate_policy_limits(policy)?;
    validate_policy_prices(policy)
}

pub fn safe_path(path: &str) -> Result<(), ReviewError> {
    let safe_chars = !path.is_empty()
        && !path.starts_with('/')
        && path.split('/').all(|part| part != "." && part != "..")
        && !path.contains(['\\', '\r', '\n', '\0']);
    require(safe_chars, "unsafe_file_path")?;
    let lower = path.to_lowercase();
    let secret = SECRET_PATH_RE.is_match(&lower)
        || SECRET_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix));
    require(!secret, "secret_path_refused")
}

fn parse_hunk_num(raw: &str) -> Result<usize, ReviewError> {
    raw.parse::<usize>()
        .or(Err(ReviewError::new("invalid_patch_hunk")))
}

fn checked_hunk_start(line_no: usize, count: usize) -> Result<usize, ReviewError> {
    line_no
        .checked_sub(usize::from(count > 0))
        .ok_or_else(|| ReviewError::new("patch_source_mismatch"))
}

fn parse_hunk_header(line: &str) -> Result<(usize, usize, usize, usize), ReviewError> {
    let caps = HUNK_HEADER_RE
        .captures(line)
        .ok_or_else(|| ReviewError::new("invalid_patch_hunk"))?;
    let exp_old = match caps.get(2) {
        Some(m) => parse_hunk_num(m.as_str())?,
        None => 1,
    };
    let exp_new = match caps.get(4) {
        Some(m) => parse_hunk_num(m.as_str())?,
        None => 1,
    };
    let old_start = checked_hunk_start(parse_hunk_num(&caps[1])?, exp_old)?;
    let new_start = checked_hunk_start(parse_hunk_num(&caps[3])?, exp_new)?;
    Ok((old_start, exp_old, new_start, exp_new))
}

struct PatchCursor {
    old_pos: usize,
    new_pos: usize,
    exp_old: usize,
    exp_new: usize,
    in_hunk: bool,
}

fn check_patch_line(
    line: &str,
    old: &[&str],
    new: &[&str],
    cur: &mut PatchCursor,
) -> Result<(), ReviewError> {
    let prefix = line.as_bytes().first().copied();
    require(
        cur.in_hunk && matches!(prefix, Some(b' ' | b'+' | b'-')),
        "invalid_patch_line",
    )?;
    let body = &line[1..];
    if matches!(prefix, Some(b' ' | b'-')) {
        require(
            cur.exp_old > 0 && cur.old_pos < old.len() && old[cur.old_pos] == body,
            "patch_source_mismatch",
        )?;
        cur.old_pos += 1;
        cur.exp_old -= 1;
    }
    if matches!(prefix, Some(b' ' | b'+')) {
        require(
            cur.exp_new > 0 && cur.new_pos < new.len() && new[cur.new_pos] == body,
            "patch_source_mismatch",
        )?;
        cur.new_pos += 1;
        cur.exp_new -= 1;
    }
    Ok(())
}

/// Prove each hunk and every unchanged gap match the frozen source pair.
pub fn verify_patch(before: &str, after: &str, patch: &str) -> Result<(), ReviewError> {
    let old = py::splitlines(before);
    let new = py::splitlines(after);
    let mut cur = PatchCursor {
        old_pos: 0,
        new_pos: 0,
        exp_old: 0,
        exp_new: 0,
        in_hunk: false,
    };
    for line in py::splitlines(patch) {
        if line.starts_with("@@") {
            require(
                cur.exp_old == 0 && cur.exp_new == 0,
                "incomplete_patch_hunk",
            )?;
            let (old_start, eo, new_start, en) = parse_hunk_header(line)?;
            require(
                cur.old_pos <= old_start
                    && old_start <= old.len()
                    && cur.new_pos <= new_start
                    && new_start <= new.len()
                    && old[cur.old_pos..old_start] == new[cur.new_pos..new_start],
                "patch_source_mismatch",
            )?;
            cur = PatchCursor {
                old_pos: old_start,
                new_pos: new_start,
                exp_old: eo,
                exp_new: en,
                in_hunk: true,
            };
        } else if line != "\\ No newline at end of file" {
            check_patch_line(line, &old, &new, &mut cur)?;
        }
    }
    require(
        cur.exp_old == 0 && cur.exp_new == 0 && old[cur.old_pos..] == new[cur.new_pos..],
        "patch_source_mismatch",
    )
}

fn verify_snapshot_files(snapshot: &Value) -> Result<(), ReviewError> {
    let files = field(snapshot, "files")?
        .as_array()
        .ok_or_else(runtime_err)?;
    let mut seen = HashSet::with_capacity(files.len());
    for f in files {
        seen.insert(field_str(f, "path")?);
    }
    require(
        !files.is_empty() && seen.len() == files.len(),
        "invalid_snapshot_files",
    )?;
    for f in files {
        safe_path(field_str(f, "path")?)?;
        safe_path(field_str(f, "old_path")?)?;
    }
    Ok(())
}

pub fn verify_snapshot(
    snapshot: &Value,
    policy: &Value,
    policy_sha: &str,
) -> Result<(), ReviewError> {
    validate_policy(policy)?;
    let policy_ok = as_json_int(field(snapshot, "schema")?) == Some(1)
        && field(snapshot, "policy_sha")?.as_str() == Some(policy_sha)
        && is_full_sha(policy_sha)
        && field(snapshot, "policy_hash")?.as_str() == Some(digest(policy)?.as_str())
        && field(snapshot, "engine_sha")?.as_str() == Some(PR_AGENT_SHA);
    require(policy_ok, "snapshot_policy_mismatch")?;
    let mut without_hash = snapshot.as_object().ok_or_else(runtime_err)?.clone();
    without_hash.shift_remove("context_hash");
    require(
        field(snapshot, "context_hash")?.as_str()
            == Some(digest(&Value::Object(without_hash))?.as_str()),
        "snapshot_hash_mismatch",
    )?;
    require(
        field(snapshot, "repository")?
            .as_str()
            .is_some_and(is_repository)
            && as_json_int(field(snapshot, "pr")?).is_some_and(|n| n > 0),
        "invalid_pr",
    )?;
    for side in ["head", "base", "merge_base"] {
        require(
            field(snapshot, side)?.as_str().is_some_and(is_full_sha),
            "invalid_commit",
        )?;
    }
    require(
        field(snapshot, "scanner_version")?.as_str() == Some(SCANNER_VERSION),
        "missing_secret_scan",
    )?;
    verify_snapshot_files(snapshot)
}

pub fn chunks(snapshot: &Value, policy: &Value) -> Result<Vec<Vec<Value>>, ReviewError> {
    let chunk_bytes = as_json_int(field(policy, "chunk_bytes")?)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(runtime_err)?;
    let max_chunks = as_json_int(field(policy, "max_chunks")?)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(runtime_err)?;
    let files = field(snapshot, "files")?
        .as_array()
        .ok_or_else(runtime_err)?;
    let mut result: Vec<Vec<Value>> = Vec::new();
    let mut group: Vec<Value> = Vec::new();
    let mut group_bytes: usize = 0;
    for f in files {
        let item_bytes = canonical(f)?.len() + 2;
        require(item_bytes <= chunk_bytes, "file_exceeds_context_budget")?;
        // Compact JSON arrays add one comma byte between adjacent elements:
        // len([g0,...,gk,f]) == len([g0,...,gk]) + len([f]) - 1.
        if !group.is_empty() && group_bytes + item_bytes - 1 > chunk_bytes {
            result.push(group);
            group = Vec::new();
            group_bytes = 0;
        }
        group_bytes = if group.is_empty() {
            item_bytes
        } else {
            group_bytes + item_bytes - 1
        };
        group.push(f.clone());
    }
    result.push(group);
    require(result.len() <= max_chunks, "review_exceeds_chunk_budget")?;
    Ok(result)
}

fn validate_issue(issue: &Value, files: &HashMap<&str, usize>) -> Result<(), ReviewError> {
    let map = issue
        .as_object()
        .ok_or_else(|| ReviewError::new("invalid_issue_schema"))?;
    require(has_exact_keys(map, &ISSUE_KEYS), "invalid_issue_schema")?;
    let path = map["relevant_file"].as_str();
    let start = as_json_int(&map["start_line"]);
    let end = as_json_int(&map["end_line"]);
    let loc_ok = path.and_then(|p| files.get(p)).is_some_and(|&max_line| {
        start.is_some_and(|s| {
            end.is_some_and(|e| {
                s >= 1 && s <= e && usize::try_from(e).ok().is_some_and(|u| u <= max_line)
            })
        })
    });
    require(loc_ok, "invalid_finding_location")?;
    let text_ok = map["issue_header"]
        .as_str()
        .is_some_and(|h| ISSUE_HEADER_RE.is_match(h))
        && map["issue_content"]
            .as_str()
            .is_some_and(|c| !c.is_empty() && py::char_len(c) <= 4000);
    require(text_ok, "invalid_finding_text")
}

pub fn validate_review(review: &Value, group: &[Value]) -> Result<(), ReviewError> {
    let map = review
        .as_object()
        .ok_or_else(|| ReviewError::new("invalid_review_schema"))?;
    require(has_exact_keys(map, &REVIEW_KEYS), "invalid_review_schema")?;
    let issues = map["key_issues_to_review"]
        .as_array()
        .filter(|arr| arr.len() <= 12)
        .ok_or_else(|| ReviewError::new("invalid_findings"))?;
    let security_ok = map["security_concerns"]
        .as_str()
        .is_some_and(|s| !py::strip(s).is_empty());
    require(security_ok, "missing_security_result")?;
    let rec_ok = matches!(
        map["merge_recommendation"].as_str(),
        Some("safe_to_merge" | "merge_with_caution" | "changes_required")
    ) && matches!(map["risk_level"].as_str(), Some("low" | "medium" | "high"));
    require(rec_ok, "invalid_recommendation")?;
    let mut files = HashMap::with_capacity(group.len());
    for f in group {
        let key = if field_str(f, "status")? == "removed" {
            "before"
        } else {
            "after"
        };
        let count = py::splitlines(field_str(f, key)?).len().max(1);
        files.insert(field_str(f, "path")?, count);
    }
    for issue in issues {
        validate_issue(issue, &files)?;
    }
    Ok(())
}

pub fn clear_review(review: &Value) -> bool {
    review
        .get("key_issues_to_review")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
        && review
            .get("security_concerns")
            .and_then(Value::as_str)
            .is_some_and(|s| py::strip(s) == "No")
        && review.get("merge_recommendation").and_then(Value::as_str) == Some("safe_to_merge")
        && review.get("risk_level").and_then(Value::as_str) == Some("low")
}

fn validate_generation_entry(generation: &Value) -> Result<(), ReviewError> {
    let map = generation
        .as_object()
        .ok_or_else(|| ReviewError::new("incomplete_generation_receipt"))?;
    let receipt_ok = has_exact_keys(map, &["generation_id_sha256", "stop_reason", "usage"])
        && map["generation_id_sha256"].as_str().is_some_and(is_hex64)
        && map["stop_reason"].as_str() == Some("end_turn");
    require(receipt_ok, "incomplete_generation_receipt")?;
    let usage = map["usage"]
        .as_object()
        .ok_or_else(|| ReviewError::new("invalid_generation_usage"))?;
    let usage_ok = has_exact_keys(usage, &["input_tokens", "output_tokens", "cost"])
        && as_json_int(&usage["input_tokens"]).is_some_and(|n| n > 0)
        && as_json_int(&usage["output_tokens"]).is_some_and(|n| n > 0)
        && as_finite_f64(&usage["cost"]).is_some_and(|c| c >= 0.0);
    require(usage_ok, "invalid_generation_usage")
}

pub fn validate_generation_receipts(report: &Value) -> Result<(), ReviewError> {
    require(
        as_json_int(field(report, "schema")?) == Some(3),
        "unsupported_public_report_schema",
    )?;
    let map = report.as_object().ok_or_else(runtime_err)?;
    require(
        map.keys()
            .all(|k| REPORT_ALLOWED_KEYS.contains(&k.as_str())),
        "unexpected_public_report_fields",
    )?;
    let reviews = field(report, "reviews")?
        .as_array()
        .ok_or_else(runtime_err)?;
    for entry in reviews {
        let emap = entry
            .as_object()
            .ok_or_else(|| ReviewError::new("unexpected_public_review_fields"))?;
        require(
            has_exact_keys(emap, &["model", "chunk_hashes", "results", "generations"]),
            "unexpected_public_review_fields",
        )?;
        let gens = emap["generations"].as_array().ok_or_else(runtime_err)?;
        for generation in gens {
            validate_generation_entry(generation)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn chunks_accounts_exact_multibyte_utf8_bytes_incrementally() {
        let files: Vec<Value> = (0..5)
            .map(|i| {
                json!({
                    "path": format!("f{i}.py"),
                    "old_path": format!("f{i}.py"),
                    "status": "modified",
                    "patch": format!("@@ -1 +1 @@\n-a\n+β🙂{i}"),
                    "before": "a\n",
                    "after": format!("β🙂{i}\n"),
                })
            })
            .collect();
        let snap = json!({ "files": files });
        let two_bytes = canonical(&Value::Array(files[..2].to_vec())).unwrap().len();
        let exact = json!({ "chunk_bytes": two_bytes, "max_chunks": 10 });
        assert_eq!(
            chunks(&snap, &exact).unwrap(),
            vec![
                files[..2].to_vec(),
                files[2..4].to_vec(),
                files[4..].to_vec(),
            ]
        );
        let tight = json!({ "chunk_bytes": two_bytes - 1, "max_chunks": 10 });
        assert_eq!(
            chunks(&snap, &tight).unwrap(),
            files.iter().cloned().map(|f| vec![f]).collect::<Vec<_>>()
        );
        let total = canonical(&Value::Array(files.clone())).unwrap().len();
        let single = json!({ "chunk_bytes": total, "max_chunks": 10 });
        assert_eq!(chunks(&snap, &single).unwrap(), vec![files]);
    }
}
