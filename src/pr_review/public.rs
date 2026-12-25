// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Capture and report Ryan's public PRs without authenticated GitHub requests.

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};

use super::capture::{FetchFn, ScanFn, SyncFetchFn, collect, collect_parallel, pr_metadata};
use super::http::HttpClient;
use super::policy::{validate_policy, verify_snapshot};
use super::publish::{assess_report, render_summary};
use super::{
    ReviewError, as_json_int, field, field_str, is_full_sha, is_run_id, read_json, require,
    runtime_err, update_context_hash, write_json, write_text_file,
};
use crate::py;

pub const POLICY_REPOSITORY: &str = "ryanduguid/release-policy";
pub const POLICY_REPOSITORY_ID: i64 = 1_336_599_635;
pub const OWNER_ID: i64 = 152_749_594;
pub const MODE: &str = "central_public_report_v1";
pub const PUBLICATION_CAPABILITY_REPORT_ONLY: &str = "report_only";
pub const WORKFLOW_REF: &str =
    "ryanduguid/release-policy/.github/workflows/pr-review-central.yml@refs/heads/main";

static PUBLIC_PR_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\Ahttps://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)/([A-Za-z0-9_.-]{1,100})/pull/([1-9][0-9]{0,9})\z",
    )
    .expect("valid public PR URL regex")
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicCommandKind {
    Gate,
    Capture,
    Summary,
}

pub struct PublicCaptureOptions<'a> {
    pub url: &'a str,
    pub policy: &'a Value,
    pub policy_sha: &'a str,
    pub betterleaks: &'a str,
    pub gitleaks_rules: &'a Path,
    pub betterleaks_config: &'a Path,
}

pub struct PublicCliOptions<'a> {
    pub command: PublicCommandKind,
    pub mode: &'a str,
    pub url: &'a str,
    pub policy_path: &'a Path,
    pub policy_sha: &'a str,
    pub snapshot_path: &'a Path,
    pub report_path: &'a Path,
    pub betterleaks: &'a str,
    pub gitleaks_rules: &'a Path,
    pub betterleaks_config: &'a Path,
}

/// Validate and split a bounded ASCII `https://github.com/OWNER/REPO/pull/N` URL.
pub fn parse_url(url: &str) -> Result<(String, i64), ReviewError> {
    require(url.len() <= 512, "invalid_public_pr_url")?;
    let Some(caps) = PUBLIC_PR_URL_RE.captures(url) else {
        return Err(ReviewError::new("invalid_public_pr_url"));
    };
    let (owner, name, raw_num) = (&caps[1], &caps[2], &caps[3]);
    let number = raw_num.parse::<i64>().unwrap_or(i64::MAX);
    require(
        name != "." && name != ".." && number <= 2_147_483_647,
        "invalid_public_pr_url",
    )?;
    Ok((format!("{owner}/{name}"), number))
}

/// Verify fixed central-dispatch workflow caller environment variables.
pub fn caller_context() -> Result<Value, ReviewError> {
    let expected = [
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_EVENT_NAME", "workflow_dispatch"),
        ("GITHUB_REPOSITORY", POLICY_REPOSITORY),
        ("GITHUB_REPOSITORY_ID", "1336599635"),
        ("GITHUB_REPOSITORY_OWNER_ID", "152749594"),
        ("GITHUB_ACTOR_ID", "152749594"),
        ("GITHUB_REF", "refs/heads/main"),
        ("GITHUB_RUN_ATTEMPT", "1"),
        ("GITHUB_WORKFLOW_REF", WORKFLOW_REF),
    ];
    let ok = expected
        .iter()
        .all(|(key, value)| std::env::var(key).ok().as_deref() == Some(*value));
    require(ok, "untrusted_central_dispatch")?;
    let sha = std::env::var("GITHUB_WORKFLOW_SHA").unwrap_or_default();
    let run = std::env::var("GITHUB_RUN_ID").unwrap_or_default();
    require(
        is_full_sha(&sha) && is_run_id(&run),
        "invalid_caller_identity",
    )?;
    Ok(json!({
        "workflow_ref": WORKFLOW_REF,
        "workflow_sha": sha,
        "run_id": run,
    }))
}

/// Unauthenticated GitHub REST read; target requests never carry any token.
pub fn anonymous(client: &HttpClient, path: &str) -> Result<Value, ReviewError> {
    client.request_json(&client.github_url(path), "", None, None)
}

fn bind_side_repo(
    pr: &Value,
    side: &str,
    bound: &mut Map<String, Value>,
) -> Result<i64, ReviewError> {
    let side_obj = field(pr, side)?;
    let source = field(side_obj, "repo")?;
    require(
        source.as_object().is_some_and(|m| !m.is_empty()),
        "public_source_repository_required",
    )?;
    require(
        field(source, "private")? == &Value::Bool(false),
        "public_source_repository_required",
    )?;
    let Some(id) = as_json_int(field(source, "id")?).filter(|&n| n > 0) else {
        return Err(ReviewError::new("public_source_repository_required"));
    };
    bound.insert(format!("{side}_repository_id"), json!(id));
    bound.insert(side.into(), json!(field_str(side_obj, "sha")?));
    Ok(id)
}

/// Verify public target, owner authorship and non-private source repositories.
pub fn public_identity(
    fetch: &mut FetchFn<'_>,
    repo: &str,
    number: i64,
) -> Result<Value, ReviewError> {
    let repository = fetch(&format!("repos/{repo}"))?;
    let canonical = field_str(&repository, "full_name")?;
    let (parsed_repo, _) = parse_url(&format!("https://github.com/{canonical}/pull/{number}"))?;
    let repo_ok = py::casefold(&parsed_repo) == py::casefold(repo)
        && field(&repository, "private")? == &Value::Bool(false);
    require(repo_ok, "public_target_required")?;
    let Some(repo_id) =
        as_json_int(field(&repository, "id")?).filter(|&id| id > 0 && id != POLICY_REPOSITORY_ID)
    else {
        return Err(ReviewError::new("public_target_required"));
    };
    let pr = pr_metadata(fetch, canonical, number, false)?;
    require(
        as_json_int(field(&pr, "number")?) == Some(number),
        "central_author_required",
    )?;
    let user = field(&pr, "user")?;
    let author_ok = field(user, "type")?.as_str() == Some("User")
        && as_json_int(field(user, "id")?) == Some(OWNER_ID);
    require(author_ok, "central_author_required")?;
    let Some(changed_files) =
        as_json_int(field(&pr, "changed_files")?).filter(|&n| (1..=3000).contains(&n))
    else {
        return Err(ReviewError::new("unsupported_file_count"));
    };
    let mut bound = Map::new();
    bound.insert("repository".into(), json!(canonical));
    bound.insert("repository_id".into(), json!(repo_id));
    bound.insert("author_id".into(), json!(OWNER_ID));
    bound.insert("changed_files".into(), json!(changed_files));
    bind_side_repo(&pr, "head", &mut bound)?;
    let base_repo_id = bind_side_repo(&pr, "base", &mut bound)?;
    require(base_repo_id == repo_id, "target_repository_mismatch")?;
    Ok(Value::Object(bound))
}

fn capture_with(
    opts: &PublicCaptureOptions<'_>,
    fetch: &mut FetchFn<'_>,
    scan: &mut ScanFn<'_>,
    collect_fn: impl FnOnce(&mut FetchFn<'_>, &str, i64, &str, &Value) -> Result<Value, ReviewError>,
) -> Result<Value, ReviewError> {
    let caller = caller_context()?;
    let (repo, number) = parse_url(opts.url)?;
    let initial = public_identity(fetch, &repo, number)?;
    let canonical = field_str(&initial, "repository")?;
    let mut snap = collect_fn(fetch, canonical, number, opts.policy_sha, opts.policy)?;
    let rechecked = public_identity(fetch, canonical, number)?;
    let same = initial == rechecked
        && snap.get("head") == initial.get("head")
        && snap.get("base") == initial.get("base");
    require(same, "central_identity_changed")?;
    let map = snap.as_object_mut().expect("collect returns object");
    map.insert("snapshot_kind".into(), json!(MODE));
    map.insert(
        "publication_capability".into(),
        json!(PUBLICATION_CAPABILITY_REPORT_ONLY),
    );
    map.insert("caller_repository".into(), json!(POLICY_REPOSITORY));
    map.insert("caller_repository_id".into(), json!(POLICY_REPOSITORY_ID));
    map.insert("repository_id".into(), initial["repository_id"].clone());
    map.insert("caller".into(), caller);
    map.insert("target_identity".into(), initial);
    update_context_hash(&mut snap)?;
    scan(
        &snap,
        opts.betterleaks,
        opts.gitleaks_rules,
        opts.betterleaks_config,
    )?;
    Ok(snap)
}

/// Freeze immutable public PR context with `central_public_report_v1` report-only capability.
pub fn capture(
    opts: &PublicCaptureOptions<'_>,
    fetch: &mut FetchFn<'_>,
    scan: &mut ScanFn<'_>,
) -> Result<Value, ReviewError> {
    capture_with(opts, fetch, scan, collect)
}

/// Parallel variant of `capture` backed by a thread-safe `SyncFetchFn`.
pub fn capture_parallel(
    opts: &PublicCaptureOptions<'_>,
    fetch: &SyncFetchFn<'_>,
    scan: &mut ScanFn<'_>,
) -> Result<Value, ReviewError> {
    let mut serial = |path: &str| fetch(path);
    capture_with(opts, &mut serial, scan, |_, r, n, ps, p| {
        collect_parallel(fetch, r, n, ps, p)
    })
}

/// Re-verify central report capability, snapshot integrity, caller and live public PR identity.
pub fn verify_live(
    snapshot: &Value,
    policy: &Value,
    policy_sha: &str,
    fetch: &mut FetchFn<'_>,
) -> Result<(), ReviewError> {
    let capability_ok = snapshot.get("snapshot_kind").and_then(Value::as_str) == Some(MODE)
        && snapshot
            .get("publication_capability")
            .and_then(Value::as_str)
            == Some(PUBLICATION_CAPABILITY_REPORT_ONLY)
        && snapshot.get("caller_repository").and_then(Value::as_str) == Some(POLICY_REPOSITORY)
        && snapshot.get("caller_repository_id").and_then(as_json_int) == Some(POLICY_REPOSITORY_ID);
    require(capability_ok, "central_report_capability_required")?;
    verify_snapshot(snapshot, policy, policy_sha)?;
    let expected_caller = field(snapshot, "caller")?;
    require(
        expected_caller == &caller_context()?,
        "central_caller_changed",
    )?;
    let repo = field_str(snapshot, "repository")?;
    let number = as_json_int(field(snapshot, "pr")?).ok_or_else(runtime_err)?;
    let current = public_identity(fetch, repo, number)?;
    let same = &current == field(snapshot, "target_identity")?
        && current.get("head") == snapshot.get("head")
        && current.get("base") == snapshot.get("base");
    require(same, "central_identity_changed")
}

/// Render the central public PR review summary after verifying live identity and report receipts.
pub fn summary(
    snapshot: &Value,
    report: Option<&Value>,
    policy: &Value,
    policy_sha: &str,
    fetch: &mut FetchFn<'_>,
) -> Result<String, ReviewError> {
    verify_live(snapshot, policy, policy_sha, fetch)?;
    let repo = field_str(snapshot, "repository")?;
    let number = as_json_int(field(snapshot, "pr")?).ok_or_else(runtime_err)?;
    let head = field_str(snapshot, "head")?;
    let base = field_str(snapshot, "base")?;
    let url = format!("https://github.com/{repo}/pull/{number}");
    let mut lines = vec![
        format!("Public PR: [{repo}#{number}]({url})"),
        String::new(),
        format!("Head: `{head}`; base: `{base}`."),
        String::new(),
    ];
    let Some(report) = report else {
        lines.push("Review incomplete. No verdict is available.".to_owned());
        lines.push(String::new());
        lines.push(
            "Inspect the failed job and its receipt artefact. Missing bills remain unknown."
                .to_owned(),
        );
        return Ok(lines.join("\n"));
    };
    let state = assess_report(snapshot, Some(report), policy, policy_sha, fetch, true)?;
    lines.push(
        if state == "success" {
            "Both reviews completed with no findings."
        } else {
            "Both reviews completed. Inspect findings and cautious verdicts."
        }
        .to_owned(),
    );
    lines.push(String::new());
    lines.push(render_summary(report)?);
    Ok(lines.join("\n"))
}

fn run_public_with(
    opts: &PublicCliOptions<'_>,
    fetch: &mut FetchFn<'_>,
    scan: &mut ScanFn<'_>,
    capture_fn: impl FnOnce(
        &PublicCaptureOptions<'_>,
        &mut FetchFn<'_>,
        &mut ScanFn<'_>,
    ) -> Result<Value, ReviewError>,
) -> Result<(), ReviewError> {
    require(opts.mode == MODE, "unknown_review_mode")?;
    caller_context()?;
    let policy = read_json(opts.policy_path)?;
    validate_policy(&policy)?;
    require(is_full_sha(opts.policy_sha), "invalid_policy_sha")?;
    match opts.command {
        PublicCommandKind::Gate => {
            parse_url(opts.url)?;
            Ok(())
        }
        PublicCommandKind::Capture => {
            parse_url(opts.url)?;
            let cap_opts = PublicCaptureOptions {
                url: opts.url,
                policy: &policy,
                policy_sha: opts.policy_sha,
                betterleaks: opts.betterleaks,
                gitleaks_rules: opts.gitleaks_rules,
                betterleaks_config: opts.betterleaks_config,
            };
            let snap = capture_fn(&cap_opts, fetch, scan)?;
            write_json(opts.snapshot_path, &snap)
        }
        PublicCommandKind::Summary => {
            let snap = read_json(opts.snapshot_path)?;
            let report = if opts.report_path.exists() {
                Some(read_json(opts.report_path)?)
            } else {
                None
            };
            let text = summary(&snap, report.as_ref(), &policy, opts.policy_sha, fetch)?;
            let summary_path = std::env::var("GITHUB_STEP_SUMMARY").or(Err(runtime_err()))?;
            write_text_file(Path::new(&summary_path), &text, false)
        }
    }
}

/// Execute `release-policy pr-review public <gate|capture|summary>`.
pub fn run_public(
    opts: &PublicCliOptions<'_>,
    fetch: &mut FetchFn<'_>,
    scan: &mut ScanFn<'_>,
) -> Result<(), ReviewError> {
    run_public_with(opts, fetch, scan, capture)
}

/// Parallel variant of `run_public` backed by a thread-safe `SyncFetchFn`.
pub fn run_public_parallel(
    opts: &PublicCliOptions<'_>,
    fetch: &SyncFetchFn<'_>,
    scan: &mut ScanFn<'_>,
) -> Result<(), ReviewError> {
    let mut serial = |path: &str| fetch(path);
    run_public_with(opts, &mut serial, scan, |o, _, s| {
        capture_parallel(o, fetch, s)
    })
}
