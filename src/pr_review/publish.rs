// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Review assessment, HTML-escaped summary rendering and advisory status publication.

use std::collections::HashSet;
use std::path::Path;

use serde_json::{Value, json};

use super::capture::{FetchFn, PostFn, identity, pr_metadata};
use super::json::digest;
use super::policy::{
    chunks, clear_review, validate_generation_receipts, validate_policy, validate_review,
    verify_snapshot,
};
use super::{
    CONTEXT, MODELS, PR_AGENT_SHA, PUBLICATION_CAPABILITY_STATUS, ReviewError,
    SNAPSHOT_KIND_INSTALLED, as_json_int, check_run_attempt, field, field_str, identity_path,
    is_full_sha, is_repository, is_run_id, read_json, require, runtime_err, write_json,
    write_text_file,
};
use crate::common;

fn validate_report_reviews(reviews: &[Value], groups: &[Vec<Value>]) -> Result<bool, ReviewError> {
    let mut expected_hashes = Vec::with_capacity(groups.len());
    for group in groups {
        expected_hashes.push(digest(&Value::Array(group.clone()))?);
    }
    let mut generation_ids = Vec::new();
    let mut all_clear = true;
    for (entry, model) in reviews.iter().zip(MODELS) {
        let hashes_match = field(entry, "chunk_hashes")?.as_array().is_some_and(|arr| {
            arr.len() == expected_hashes.len()
                && arr
                    .iter()
                    .zip(&expected_hashes)
                    .all(|(v, h)| v.as_str() == Some(h.as_str()))
        });
        let results = field(entry, "results")?
            .as_array()
            .ok_or_else(runtime_err)?;
        let gens = field(entry, "generations")?
            .as_array()
            .ok_or_else(runtime_err)?;
        require(
            field(entry, "model")?.as_str() == Some(model)
                && hashes_match
                && results.len() == groups.len()
                && gens.len() == groups.len(),
            "review_coverage_mismatch",
        )?;
        for generation in gens {
            generation_ids.push(field_str(generation, "generation_id_sha256")?);
        }
        for (result, group) in results.iter().zip(groups) {
            validate_review(result, group)?;
            if !clear_review(result) {
                all_clear = false;
            }
        }
    }
    let unique: HashSet<&str> = generation_ids.iter().copied().collect();
    require(
        unique.len() == generation_ids.len(),
        "duplicate_generation_id",
    )?;
    Ok(all_clear)
}

fn verify_current_pr(snapshot: &Value, fetch: &mut FetchFn<'_>) -> Result<(), ReviewError> {
    let repo = field_str(snapshot, "repository")?;
    let pr_num = as_json_int(field(snapshot, "pr")?).ok_or_else(runtime_err)?;
    let current = pr_metadata(fetch, repo, pr_num, false)?;
    let expected_id = json!({
        "repository": repo,
        "pr": pr_num,
        "head": field_str(snapshot, "head")?,
        "base": field_str(snapshot, "base")?,
    });
    let current_repo_id = field(field(&current, "base")?, "repo")?
        .get("id")
        .unwrap_or(&Value::Null);
    let files_len = field(snapshot, "files")?
        .as_array()
        .ok_or_else(runtime_err)?
        .len() as i64;
    require(
        identity(repo, pr_num, &current)? == expected_id
            && current_repo_id == field(snapshot, "repository_id")?
            && as_json_int(field(&current, "changed_files")?) == Some(files_len),
        "stale_review",
    )
}

pub fn assess_report(
    snapshot: &Value,
    report: Option<&Value>,
    policy: &Value,
    policy_sha: &str,
    fetch: &mut FetchFn<'_>,
    jobs_ok: bool,
) -> Result<&'static str, ReviewError> {
    verify_snapshot(snapshot, policy, policy_sha)?;
    let Some(report) = report.filter(|_| jobs_ok) else {
        return Ok("failure");
    };
    let complete_ok = field(report, "context_hash")? == field(snapshot, "context_hash")?
        && as_json_int(field(report, "schema")?) == Some(3)
        && field(report, "engine_sha")?.as_str() == Some(PR_AGENT_SHA)
        && field(report, "complete")? == &Value::Bool(true)
        && field(report, "remaining_files")?
            .as_array()
            .is_some_and(Vec::is_empty)
        && as_json_int(field(report, "failed_chunks")?) == Some(0);
    require(complete_ok, "incomplete_review_report")?;
    let groups = chunks(snapshot, policy)?;
    let reviews = field(report, "reviews")?
        .as_array()
        .ok_or_else(runtime_err)?;
    require(reviews.len() == MODELS.len(), "missing_independent_review")?;
    validate_generation_receipts(report)?;
    let all_clear = validate_report_reviews(reviews, &groups)?;
    verify_current_pr(snapshot, fetch)?;
    Ok(if all_clear { "success" } else { "failure" })
}

fn actions_target_url(repo: &str, repository_id: i64) -> Result<Option<String>, ReviewError> {
    if std::env::var("GITHUB_ACTIONS").ok().as_deref() != Some("true") {
        return Ok(None);
    }
    require(
        std::env::var("GITHUB_RUN_ATTEMPT").ok().as_deref() == Some("1"),
        "workflow_rerun_requires_fresh_dispatch",
    )?;
    let run_id = std::env::var("GITHUB_RUN_ID").unwrap_or_default();
    let repo_id_str = repository_id.to_string();
    let ok = std::env::var("GITHUB_SERVER_URL").ok().as_deref() == Some("https://github.com")
        && std::env::var("GITHUB_REPOSITORY").ok().as_deref() == Some(repo)
        && std::env::var("GITHUB_REPOSITORY_ID").ok().as_deref() == Some(repo_id_str.as_str())
        && is_run_id(&run_id);
    require(ok, "invalid_status_run_context")?;
    Ok(Some(format!(
        "https://github.com/{repo}/actions/runs/{run_id}/attempts/1"
    )))
}

pub fn post_advisory_status(
    repo: &str,
    repository_id: i64,
    head: &str,
    outcome: &str,
    post: &mut PostFn<'_>,
) -> Result<(), ReviewError> {
    let status = match outcome {
        "pending" => Some(("pending", "Two independent reviews requested")),
        "clear" => Some(("success", "Both reviews complete; inspect CI")),
        "findings" => Some((
            "failure",
            "Reviews complete; findings or caution require attention",
        )),
        "execution_failure" => Some((
            "failure",
            "Review failed or was cancelled; inspect this run",
        )),
        _ => None,
    };
    let valid = is_repository(repo) && repository_id > 0 && is_full_sha(head);
    let Some((state, description)) = status.filter(|_| valid) else {
        return Err(ReviewError::new("invalid_status_identity"));
    };
    let mut payload = json!({
        "state": state,
        "context": CONTEXT,
        "description": description,
    });
    if let Some(target_url) = actions_target_url(repo, repository_id)? {
        payload
            .as_object_mut()
            .expect("payload is object")
            .insert("target_url".into(), json!(target_url));
    }
    post(&format!("repos/{repo}/statuses/{head}"), &payload)?;
    Ok(())
}

/// Escape HTML special characters matching Python `html.escape(s, quote=True)`.
pub fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_summary(report: &Value) -> Result<String, ReviewError> {
    let mut lines = vec![
        "## Independent PR review".to_owned(),
        String::new(),
        "Advisory result. CI and human review remain required.".to_owned(),
        String::new(),
    ];
    let empty = Vec::new();
    let reviews = match report.get("reviews") {
        Some(v) => v.as_array().ok_or_else(runtime_err)?,
        None => &empty,
    };
    for entry in reviews {
        lines.push(format!("### {}", html_escape(field_str(entry, "model")?)));
        lines.push(String::new());
        for result in field(entry, "results")?
            .as_array()
            .ok_or_else(runtime_err)?
        {
            lines.push(format!(
                "{}; risk: {}",
                html_escape(field_str(result, "merge_recommendation")?),
                html_escape(field_str(result, "risk_level")?)
            ));
            for issue in field(result, "key_issues_to_review")?
                .as_array()
                .ok_or_else(runtime_err)?
            {
                let start = as_json_int(field(issue, "start_line")?).ok_or_else(runtime_err)?;
                let body = format!(
                    "{} {}:{start}\n{}",
                    field_str(issue, "issue_header")?,
                    field_str(issue, "relevant_file")?,
                    field_str(issue, "issue_content")?
                );
                lines.push(String::new());
                lines.push(format!("<pre>{}</pre>", html_escape(&body)));
            }
            lines.push(String::new());
            lines.push(format!(
                "<pre>Security: {}</pre>",
                html_escape(field_str(result, "security_concerns")?)
            ));
            lines.push(String::new());
        }
    }
    Ok(lines.join("\n"))
}

fn check_status_capability(
    snapshot: &Value,
    expected_repo: Option<&str>,
    code: &str,
) -> Result<i64, ReviewError> {
    let repo = field(snapshot, "repository")?.as_str();
    let repo_id = snapshot.get("repository_id").and_then(as_json_int);
    let caller_id = snapshot.get("caller_repository_id").and_then(as_json_int);
    let repo_match = expected_repo.is_none_or(|r| repo == Some(r) && is_repository(r));
    let ok = repo_match
        && snapshot.get("snapshot_kind").and_then(Value::as_str) == Some(SNAPSHOT_KIND_INSTALLED)
        && snapshot
            .get("publication_capability")
            .and_then(Value::as_str)
            == Some(PUBLICATION_CAPABILITY_STATUS)
        && snapshot.get("caller_repository").and_then(Value::as_str) == repo
        && repo_id.is_some_and(|id| id > 0)
        && caller_id == repo_id;
    require(ok, code)?;
    Ok(repo_id.expect("checked positive"))
}

pub struct PublishOptions<'a> {
    pub policy_path: &'a Path,
    pub policy_sha: &'a str,
    pub snapshot_path: &'a Path,
    pub report_path: &'a Path,
    pub jobs_ok: bool,
}

#[derive(Clone, Copy)]
pub struct PolicyRef<'a> {
    pub policy: &'a Value,
    pub sha: &'a str,
}

pub fn publish(
    snapshot: &Value,
    report: Option<&Value>,
    policy_ref: PolicyRef<'_>,
    fetch: &mut FetchFn<'_>,
    post: &mut PostFn<'_>,
    jobs_ok: bool,
    summary_path: Option<&Path>,
) -> Result<&'static str, ReviewError> {
    let repo_id = check_status_capability(snapshot, None, "status_capability_required")?;
    if !jobs_ok || report.is_none() {
        return Err(ReviewError::new("review_execution_incomplete"));
    }
    let state = assess_report(
        snapshot,
        report,
        policy_ref.policy,
        policy_ref.sha,
        fetch,
        jobs_ok,
    )?;
    if let Some(path) = summary_path {
        let rendered = render_summary(report.expect("checked some"))?;
        write_text_file(path, &rendered, false)?;
    }
    common::print(
        &format!("Independent PR review: {state} (advisory)\n"),
        false,
    );
    let repo = field_str(snapshot, "repository")?;
    let head = field_str(snapshot, "head")?;
    post_advisory_status(
        repo,
        repo_id,
        head,
        if state == "success" {
            "clear"
        } else {
            "findings"
        },
        post,
    )?;
    Ok(state)
}

pub fn failed_status(
    minimal: &Value,
    repo: &str,
    post: &mut PostFn<'_>,
) -> Result<(), ReviewError> {
    let head_ok = field(minimal, "head")?.as_str().is_some_and(is_full_sha);
    require(head_ok, "invalid_failure_identity")?;
    let repo_id = check_status_capability(minimal, Some(repo), "invalid_failure_identity")?;
    post_advisory_status(
        repo,
        repo_id,
        field_str(minimal, "head")?,
        "execution_failure",
        post,
    )
}

pub fn run_publish(
    opts: &PublishOptions<'_>,
    fetch: &mut FetchFn<'_>,
    post: &mut PostFn<'_>,
) -> Result<(), ReviewError> {
    check_run_attempt()?;
    let policy = read_json(opts.policy_path)?;
    validate_policy(&policy)?;
    let snapshot = read_json(opts.snapshot_path)?;
    let report = if opts.report_path.exists() {
        Some(read_json(opts.report_path)?)
    } else {
        None
    };
    let summary = std::env::var("GITHUB_STEP_SUMMARY")
        .ok()
        .filter(|s| !s.is_empty());
    publish(
        &snapshot,
        report.as_ref(),
        PolicyRef {
            policy: &policy,
            sha: opts.policy_sha,
        },
        fetch,
        post,
        opts.jobs_ok,
        summary.as_deref().map(Path::new),
    )?;
    Ok(())
}

pub fn write_report(path: &Path, report: &Value) -> Result<(), ReviewError> {
    validate_generation_receipts(report)?;
    write_json(path, report)
}

pub fn run_fail(
    policy_path: &Path,
    snapshot_path: &Path,
    repo: &str,
    post: &mut PostFn<'_>,
) -> Result<(), ReviewError> {
    check_run_attempt()?;
    let policy = read_json(policy_path)?;
    validate_policy(&policy)?;
    let minimal = read_json(&identity_path(snapshot_path))?;
    failed_status(&minimal, repo, post)
}
