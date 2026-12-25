// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Immutable PR context capture, trigger resolution and source freezing.

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use jiff::{Timestamp, tz::Offset};
use serde_json::{Map, Value, json};

use super::json::digest;
use super::policy::{safe_path, validate_policy, verify_patch};
use super::publish::post_advisory_status;
use super::{
    PR_AGENT_SHA, PUBLICATION_CAPABILITY_STATUS, ReviewError, SCANNER_VERSION,
    SNAPSHOT_KIND_INSTALLED, as_json_int, check_run_attempt, field, field_str, identity_path,
    is_full_sha, is_repository, read_json, require, runtime_err, write_json, write_text_file,
};
use crate::{common, py, verify_pypi};

pub type FetchFn<'a> = dyn FnMut(&str) -> Result<Value, ReviewError> + 'a;
pub type SyncFetchFn<'a> = dyn Fn(&str) -> Result<Value, ReviewError> + Sync + 'a;
pub type PostFn<'a> = dyn FnMut(&str, &Value) -> Result<Value, ReviewError> + 'a;
pub type ScanFn<'a> = dyn FnMut(&Value, &str, &Path, &Path) -> Result<(), ReviewError> + 'a;

const MAX_FETCH_WORKERS: usize = 8;

pub struct CaptureOptions<'a> {
    pub policy_path: &'a Path,
    pub policy_sha: &'a str,
    pub snapshot_path: &'a Path,
    pub repo: &'a str,
    pub pr: Option<i64>,
    pub betterleaks: &'a str,
    pub gitleaks_rules: &'a Path,
    pub betterleaks_config: &'a Path,
    pub publish_pending: bool,
}

pub fn identity(repo: &str, number: i64, pr: &Value) -> Result<Value, ReviewError> {
    Ok(json!({
        "repository": repo,
        "pr": number,
        "head": field_str(field(pr, "head")?, "sha")?,
        "base": field_str(field(pr, "base")?, "sha")?,
    }))
}

pub fn pr_metadata(
    fetch: &mut FetchFn<'_>,
    repo: &str,
    number: i64,
    allow_closed: bool,
) -> Result<Value, ReviewError> {
    require(is_repository(repo) && number > 0, "invalid_pr")?;
    let pr = fetch(&format!("repos/{repo}/pulls/{number}"))?;
    let base_repo = field(field(&pr, "base")?, "repo")?;
    require(
        py::casefold(field_str(base_repo, "full_name")?) == py::casefold(repo),
        "wrong_repository",
    )?;
    require(
        field(base_repo, "private")? == &Value::Bool(false),
        "private_routes_not_qualified",
    )?;
    for side in ["head", "base"] {
        require(
            field(field(&pr, side)?, "sha")?
                .as_str()
                .is_some_and(is_full_sha),
            "invalid_commit",
        )?;
    }
    let not_draft = field(&pr, "draft")? == &Value::Bool(false);
    let state = field(&pr, "state")?.as_str();
    require(
        not_draft && (state == Some("open") || (allow_closed && state == Some("closed"))),
        "pr_not_ready",
    )?;
    Ok(pr)
}

fn resolve_workflow_run(
    event: &Value,
    repo: &str,
    fetch: &mut FetchFn<'_>,
    allow_closed: bool,
) -> Result<i64, ReviewError> {
    let run_id = as_json_int(field(field(event, "workflow_run")?, "id")?);
    let Some(run_id) = run_id.filter(|&id| id > 0) else {
        return Err(ReviewError::new("invalid_trigger_run"));
    };
    let run = fetch(&format!("repos/{repo}/actions/runs/{run_id}"))?;
    require(
        run.get("run_attempt").and_then(as_json_int) == Some(1),
        "trigger_rerun_refused",
    )?;
    let path = field_str(&run, "path")?;
    let path_ok = match path.split_once('@') {
        Some((trigger_path, trigger_ref)) => {
            trigger_path == ".github/workflows/pr-review-trigger.yml" && !trigger_ref.is_empty()
        }
        None => path == ".github/workflows/pr-review-trigger.yml",
    };
    require(
        field(&run, "event")?.as_str() == Some("pull_request")
            && field(&run, "conclusion")?.as_str() == Some("success")
            && path_ok,
        "untrusted_trigger_run",
    )?;
    let head_sha = field(&run, "head_sha")?.as_str();
    require(head_sha.is_some_and(is_full_sha), "invalid_trigger_commit")?;
    let prs = run.get("pull_requests").and_then(Value::as_array);
    require(prs.is_some_and(|a| a.len() == 1), "ambiguous_trigger_prs")?;
    let pr_num = as_json_int(field(&prs.expect("checked")[0], "number")?)
        .ok_or_else(|| ReviewError::new("invalid_pr"))?;
    let pr = pr_metadata(fetch, repo, pr_num, allow_closed)?;
    let login = field_str(field(&pr, "user")?, "login")?;
    require(
        field(&pr, "head")?.get("sha").and_then(Value::as_str) == head_sha
            && login == "dependabot[bot]",
        "stale_or_non_dependabot_trigger",
    )?;
    as_json_int(field(&pr, "number")?).ok_or_else(runtime_err)
}

pub fn resolve_event(
    event: &Value,
    event_name: &str,
    repo: &str,
    fetch: &mut FetchFn<'_>,
    allow_closed: bool,
) -> Result<i64, ReviewError> {
    if event_name == "pull_request_target" {
        let number =
            as_json_int(field(event, "number")?).ok_or_else(|| ReviewError::new("invalid_pr"))?;
        let pr = pr_metadata(fetch, repo, number, allow_closed)?;
        let login = field_str(field(&pr, "user")?, "login")?;
        require(login != "dependabot[bot]", "dependabot_requires_bridge")?;
        let owner = repo.split('/').next().unwrap_or("");
        require(
            py::casefold(login) == py::casefold(owner),
            "external_author_requires_manual_dispatch",
        )?;
        return Ok(number);
    }
    if event_name == "workflow_dispatch" {
        let raw = field(field(event, "inputs")?, "pr-number")?;
        let number = match raw.as_str() {
            Some(s) => s.trim().parse::<i64>().or(Err(runtime_err()))?,
            None => as_json_int(raw).ok_or_else(runtime_err)?,
        };
        pr_metadata(fetch, repo, number, allow_closed)?;
        return Ok(number);
    }
    require(event_name == "workflow_run", "unsupported_trigger")?;
    resolve_workflow_run(event, repo, fetch, allow_closed)
}

pub fn percent_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'~' | b'/') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn file_content(
    fetch: &mut FetchFn<'_>,
    repo: &str,
    path: &str,
    sha: &str,
) -> Result<String, ReviewError> {
    safe_path(path)?;
    let encoded = percent_encode_path(path);
    let obj = fetch(&format!("repos/{repo}/contents/{encoded}?ref={sha}"))?;
    let size = as_json_int(field(&obj, "size")?);
    require(
        field(&obj, "type")?.as_str() == Some("file")
            && field(&obj, "encoding")?.as_str() == Some("base64")
            && size.is_some_and(|n| n <= 1_000_000),
        "unreadable_file",
    )?;
    let content = field_str(&obj, "content")?.replace('\n', "");
    let raw = verify_pypi::decode_base64_strict(&content).ok_or_else(runtime_err)?;
    require(
        usize::try_from(size.expect("checked")).ok() == Some(raw.len()) && !raw.contains(&0),
        "incomplete_or_binary_file",
    )?;
    String::from_utf8(raw).or(Err(runtime_err()))
}

fn fetch_pr_files(
    fetch: &mut FetchFn<'_>,
    repo: &str,
    number: i64,
    changed_files: usize,
) -> Result<Vec<Value>, ReviewError> {
    let mut files = Vec::new();
    for page in 1..=30 {
        let batch = fetch(&format!(
            "repos/{repo}/pulls/{number}/files?per_page=100&page={page}"
        ))?;
        let Some(items) = batch.as_array().filter(|a| a.len() <= 100) else {
            return Err(ReviewError::new("invalid_files_page"));
        };
        let done = items.len() < 100;
        files.extend(items.iter().cloned());
        if done {
            break;
        }
    }
    let mut names = HashSet::with_capacity(files.len());
    for f in &files {
        names.insert(field_str(f, "filename")?);
    }
    require(
        files.len() == changed_files && names.len() == files.len(),
        "incomplete_files_listing",
    )?;
    for f in &files {
        safe_path(field_str(f, "filename")?)?;
        if let Some(prev) = f.get("previous_filename") {
            let prev_str = prev
                .as_str()
                .ok_or_else(|| ReviewError::new("unsafe_file_path"))?;
            safe_path(prev_str)?;
        }
    }
    Ok(files)
}

fn validated_patch(entry: &Value, status: &str) -> Result<String, ReviewError> {
    let patch = match entry.get("patch") {
        Some(v) => v
            .as_str()
            .ok_or_else(|| ReviewError::new("invalid_patch"))?,
        None => "",
    };
    let patch_lines = py::splitlines(patch);
    let adds = patch_lines.iter().filter(|l| l.starts_with('+')).count() as i64;
    let dels = patch_lines.iter().filter(|l| l.starts_with('-')).count() as i64;
    require(
        as_json_int(field(entry, "additions")?) == Some(adds)
            && as_json_int(field(entry, "deletions")?) == Some(dels),
        "missing_or_truncated_patch",
    )?;
    require(
        !patch.is_empty() || status == "renamed",
        "unreviewable_non_text_change",
    )?;
    Ok(patch.to_owned())
}

fn freeze_file(
    fetch: &mut FetchFn<'_>,
    repo: &str,
    entry: &Value,
    merge_base: &str,
    head_sha: &str,
) -> Result<Value, ReviewError> {
    let status = field_str(entry, "status")?;
    require(
        matches!(status, "added" | "modified" | "removed" | "renamed"),
        "unsupported_file_change",
    )?;
    let patch = validated_patch(entry, status)?;
    let filename = field_str(entry, "filename")?;
    let old = entry
        .get("previous_filename")
        .and_then(Value::as_str)
        .unwrap_or(filename);
    let before = if status == "added" {
        String::new()
    } else {
        file_content(fetch, repo, old, merge_base)?
    };
    let after = if status == "removed" {
        String::new()
    } else {
        file_content(fetch, repo, filename, head_sha)?
    };
    verify_patch(&before, &after, &patch)?;
    Ok(json!({
        "path": filename,
        "old_path": old,
        "status": status,
        "patch": patch,
        "before": before,
        "after": after,
    }))
}

struct CollectState {
    pr: Value,
    files: Vec<Value>,
    merge_base: String,
    head_sha: String,
}

fn prepare_collect(
    fetch: &mut FetchFn<'_>,
    repo: &str,
    number: i64,
    policy_sha: &str,
    policy: &Value,
) -> Result<CollectState, ReviewError> {
    validate_policy(policy)?;
    require(is_full_sha(policy_sha), "invalid_policy_commit")?;
    let pr = pr_metadata(fetch, repo, number, false)?;
    let changed = as_json_int(field(&pr, "changed_files")?)
        .filter(|&n| (1..=3000).contains(&n))
        .ok_or_else(|| ReviewError::new("unsupported_file_count"))?;
    let mut files = fetch_pr_files(fetch, repo, number, changed as usize)?;
    let base_sha = field_str(field(&pr, "base")?, "sha")?;
    let head_sha = field_str(field(&pr, "head")?, "sha")?.to_owned();
    let comparison = fetch(&format!(
        "repos/{repo}/compare/{base_sha}...{head_sha}?per_page=1"
    ))?;
    let merge_base = field(field(&comparison, "merge_base_commit")?, "sha")?
        .as_str()
        .filter(|s| is_full_sha(s))
        .ok_or_else(|| ReviewError::new("invalid_merge_base"))?
        .to_owned();
    files.sort_by(|a, b| a["filename"].as_str().cmp(&b["filename"].as_str()));
    Ok(CollectState {
        pr,
        files,
        merge_base,
        head_sha,
    })
}

fn finish_collect(
    fetch: &mut FetchFn<'_>,
    repo: &str,
    number: i64,
    policy_sha: &str,
    policy: &Value,
    state: &CollectState,
    frozen: Vec<Value>,
) -> Result<Value, ReviewError> {
    let current = pr_metadata(fetch, repo, number, false)?;
    let same_id = identity(repo, number, &state.pr)? == identity(repo, number, &current)?;
    require(
        same_id && as_json_int(field(&current, "changed_files")?) == Some(frozen.len() as i64),
        "revision_changed_during_capture",
    )?;
    build_snapshot(
        repo,
        number,
        &state.pr,
        policy_sha,
        policy,
        &state.merge_base,
        frozen,
    )
}

fn run_freeze_worker(
    fetch: &SyncFetchFn<'_>,
    repo: &str,
    files: &[Value],
    merge_base: &str,
    head_sha: &str,
    next_idx: &AtomicUsize,
    failed: &AtomicBool,
) -> Vec<(usize, Result<Value, ReviewError>)> {
    let mut local = Vec::new();
    let mut worker_fetch = |path: &str| fetch(path);
    while !failed.load(Ordering::Relaxed) {
        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
        if idx >= files.len() {
            break;
        }
        let res = freeze_file(&mut worker_fetch, repo, &files[idx], merge_base, head_sha);
        let is_err = res.is_err();
        local.push((idx, res));
        if is_err {
            failed.store(true, Ordering::Relaxed);
            break;
        }
    }
    local
}

fn freeze_files_parallel(
    fetch: &SyncFetchFn<'_>,
    repo: &str,
    files: &[Value],
    merge_base: &str,
    head_sha: &str,
) -> Result<Vec<Value>, ReviewError> {
    let workers = files.len().min(MAX_FETCH_WORKERS);
    if workers <= 1 {
        let mut serial = |path: &str| fetch(path);
        return files
            .iter()
            .map(|f| freeze_file(&mut serial, repo, f, merge_base, head_sha))
            .collect();
    }
    let next_idx = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let mut ordered: Vec<(usize, Result<Value, ReviewError>)> = Vec::new();
    let mut panic_payload = None;
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    run_freeze_worker(fetch, repo, files, merge_base, head_sha, &next_idx, &failed)
                })
            })
            .collect();
        for h in handles {
            match h.join() {
                Ok(local) => ordered.extend(local),
                Err(p) => {
                    panic_payload.get_or_insert(p);
                }
            }
        }
    });
    if let Some(p) = panic_payload {
        std::panic::resume_unwind(p);
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    ordered.into_iter().map(|(_, res)| res).collect()
}

pub fn collect(
    fetch: &mut FetchFn<'_>,
    repo: &str,
    number: i64,
    policy_sha: &str,
    policy: &Value,
) -> Result<Value, ReviewError> {
    let state = prepare_collect(fetch, repo, number, policy_sha, policy)?;
    let mut frozen = Vec::with_capacity(state.files.len());
    for f in &state.files {
        frozen.push(freeze_file(
            fetch,
            repo,
            f,
            &state.merge_base,
            &state.head_sha,
        )?);
    }
    finish_collect(fetch, repo, number, policy_sha, policy, &state, frozen)
}

/// Parallel variant of `collect` using bounded worker threads and deterministic path order.
pub fn collect_parallel(
    fetch: &SyncFetchFn<'_>,
    repo: &str,
    number: i64,
    policy_sha: &str,
    policy: &Value,
) -> Result<Value, ReviewError> {
    let state = {
        let mut serial = |path: &str| fetch(path);
        prepare_collect(&mut serial, repo, number, policy_sha, policy)?
    };
    let frozen = freeze_files_parallel(
        fetch,
        repo,
        &state.files,
        &state.merge_base,
        &state.head_sha,
    )?;
    let mut serial = |path: &str| fetch(path);
    finish_collect(
        &mut serial,
        repo,
        number,
        policy_sha,
        policy,
        &state,
        frozen,
    )
}

fn build_snapshot(
    repo: &str,
    number: i64,
    pr: &Value,
    policy_sha: &str,
    policy: &Value,
    merge_base: &str,
    frozen: Vec<Value>,
) -> Result<Value, ReviewError> {
    let repo_id = field(field(pr, "base")?, "repo")?
        .get("id")
        .cloned()
        .unwrap_or(Value::Null);
    let date = Offset::UTC.to_datetime(Timestamp::now()).date().to_string();
    let mut snap = Map::new();
    snap.insert("schema".into(), json!(1));
    snap.insert("repository".into(), json!(repo));
    snap.insert("pr".into(), json!(number));
    snap.insert("head".into(), json!(field_str(field(pr, "head")?, "sha")?));
    snap.insert("base".into(), json!(field_str(field(pr, "base")?, "sha")?));
    snap.insert("policy_sha".into(), json!(policy_sha));
    snap.insert("policy_hash".into(), json!(digest(policy)?));
    snap.insert("engine_sha".into(), json!(PR_AGENT_SHA));
    snap.insert("merge_base".into(), json!(merge_base));
    snap.insert("scanner_version".into(), json!(SCANNER_VERSION));
    snap.insert("files".into(), Value::Array(frozen));
    snap.insert("snapshot_kind".into(), json!(SNAPSHOT_KIND_INSTALLED));
    snap.insert(
        "publication_capability".into(),
        json!(PUBLICATION_CAPABILITY_STATUS),
    );
    snap.insert("caller_repository".into(), json!(repo));
    snap.insert("repository_id".into(), repo_id.clone());
    snap.insert("caller_repository_id".into(), repo_id);
    snap.insert("date".into(), json!(date));
    let hash = digest(&Value::Object(snap.clone()))?;
    snap.insert("context_hash".into(), json!(hash));
    Ok(Value::Object(snap))
}

/// Write trusted same-run capture disposition outputs.
pub fn capture_disposition(value: &str) -> Result<(), ReviewError> {
    require(
        matches!(value, "captured" | "closed_before_admission"),
        "invalid_capture_disposition",
    )?;
    if value == "closed_before_admission" {
        let message =
            "No review performed: target PR closed before capture. No verdict is available.";
        common::print(&format!("{message}\n"), false);
        if let Ok(summary) = std::env::var("GITHUB_STEP_SUMMARY")
            && !summary.is_empty()
        {
            write_text_file(Path::new(&summary), &format!("{message}\n"), true)?;
        }
    }
    if let Ok(output) = std::env::var("GITHUB_OUTPUT")
        && !output.is_empty()
    {
        write_text_file(
            Path::new(&output),
            &format!("capture_disposition={value}\n"),
            true,
        )?;
    }
    Ok(())
}

fn minimal_identity(
    repo: &str,
    number: i64,
    pr: &Value,
    repo_id: i64,
) -> Result<Value, ReviewError> {
    let mut obj = identity(repo, number, pr)?
        .as_object()
        .expect("identity is object")
        .clone();
    obj.insert("snapshot_kind".into(), json!(SNAPSHOT_KIND_INSTALLED));
    obj.insert(
        "publication_capability".into(),
        json!(PUBLICATION_CAPABILITY_STATUS),
    );
    obj.insert("caller_repository".into(), json!(repo));
    obj.insert("repository_id".into(), json!(repo_id));
    obj.insert("caller_repository_id".into(), json!(repo_id));
    Ok(Value::Object(obj))
}

fn resolve_capture_pr(
    opts: &CaptureOptions<'_>,
    fetch: &mut FetchFn<'_>,
) -> Result<i64, ReviewError> {
    match opts.pr {
        Some(n) => Ok(n),
        None => {
            let event_path = std::env::var("GITHUB_EVENT_PATH").or(Err(runtime_err()))?;
            let event_name = std::env::var("GITHUB_EVENT_NAME").or(Err(runtime_err()))?;
            let event = read_json(Path::new(&event_path))?;
            resolve_event(&event, &event_name, opts.repo, fetch, true)
        }
    }
}

fn run_capture_with(
    opts: &CaptureOptions<'_>,
    fetch: &mut FetchFn<'_>,
    post: &mut PostFn<'_>,
    scan: &mut ScanFn<'_>,
    collect_fn: impl FnOnce(&mut FetchFn<'_>, &str, i64, &str, &Value) -> Result<Value, ReviewError>,
) -> Result<(), ReviewError> {
    check_run_attempt()?;
    let policy = read_json(opts.policy_path)?;
    validate_policy(&policy)?;
    require(is_full_sha(opts.policy_sha), "invalid_policy_commit")?;
    let number = resolve_capture_pr(opts, fetch)?;
    let pr = pr_metadata(fetch, opts.repo, number, true)?;
    let repo_id = field(field(&pr, "base")?, "repo")?
        .get("id")
        .and_then(as_json_int)
        .filter(|&id| id > 0)
        .ok_or_else(|| ReviewError::new("invalid_repository_id"))?;
    if field(&pr, "state")?.as_str() == Some("closed") {
        return capture_disposition("closed_before_admission");
    }
    let minimal = minimal_identity(opts.repo, number, &pr, repo_id)?;
    write_json(&identity_path(opts.snapshot_path), &minimal)?;
    if opts.publish_pending {
        let head = field_str(field(&pr, "head")?, "sha")?;
        post_advisory_status(opts.repo, repo_id, head, "pending", post)?;
    }
    let snapshot = collect_fn(fetch, opts.repo, number, opts.policy_sha, &policy)?;
    let matches_minimal = minimal
        .as_object()
        .expect("minimal is object")
        .iter()
        .all(|(k, v)| snapshot.get(k) == Some(v));
    require(matches_minimal, "revision_changed_before_capture")?;
    scan(
        &snapshot,
        opts.betterleaks,
        opts.gitleaks_rules,
        opts.betterleaks_config,
    )?;
    write_json(opts.snapshot_path, &snapshot)?;
    capture_disposition("captured")
}

pub fn run_capture(
    opts: &CaptureOptions<'_>,
    fetch: &mut FetchFn<'_>,
    post: &mut PostFn<'_>,
    scan: &mut ScanFn<'_>,
) -> Result<(), ReviewError> {
    run_capture_with(opts, fetch, post, scan, collect)
}

/// Parallel variant of `run_capture` backed by a thread-safe `SyncFetchFn`.
pub fn run_capture_parallel(
    opts: &CaptureOptions<'_>,
    fetch: &SyncFetchFn<'_>,
    post: &mut PostFn<'_>,
    scan: &mut ScanFn<'_>,
) -> Result<(), ReviewError> {
    let mut serial = |path: &str| fetch(path);
    run_capture_with(opts, &mut serial, post, scan, |_, r, n, ps, p| {
        collect_parallel(fetch, r, n, ps, p)
    })
}
