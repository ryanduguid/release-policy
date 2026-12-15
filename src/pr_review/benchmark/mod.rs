// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Prepare public benchmark snapshots, or run the approved pair for human adjudication.

mod prep;

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde_json::{Map, Value, json};

pub use prep::{
    PUBLICATION_CAPABILITY_NONE, SNAPSHOT_KIND_BENCHMARK, benchmark_python_on_path,
    generate_batch_id, mix_entropy_file, prepare_case, resolve_python_candidates, review_schema,
    review_snapshot_python, save_manifest,
};

use super::capture::{FetchFn, ScanFn};
use super::json::digest;
use super::policy::{validate_policy, verify_snapshot};
use super::{
    MAX_RESPONSE_BYTES, PR_AGENT_SHA, ReviewError, as_json_int, field, field_str, io_runtime,
    is_full_sha, is_repository, read_bounded_bytes, read_json, require, runtime_err, write_json,
};
use crate::common;

pub const BENCHMARK_SCHEMA: &str = "benchmark_batch_v2";
pub const SOURCE_FILES: [&str; 3] = [
    "pr_review_runtime.py",
    "pr_review_agent.py",
    "pr_review_receipts.py",
];

pub type ReviewFn<'a> = dyn FnMut(&Value, &Value, &Path) -> Result<Value, ReviewError> + 'a;
pub type WriteReportFn<'a> = dyn FnMut(&Path, &Value) -> Result<(), ReviewError> + 'a;
pub type SaveManifestFn<'a> = dyn FnMut(&Path, &Value) -> Result<(), ReviewError> + 'a;

pub struct BenchmarkOptions<'a> {
    pub cases_path: &'a Path,
    pub policy_path: &'a Path,
    pub policy_sha: &'a str,
    pub output: &'a Path,
    pub limit: i64,
    pub offset: i64,
    pub betterleaks: &'a str,
    pub gitleaks_rules: &'a Path,
    pub betterleaks_config: &'a Path,
    pub scripts_dir: &'a Path,
    pub run: bool,
}

pub struct BenchmarkHooks<'a> {
    pub fetch: &'a mut FetchFn<'a>,
    pub scan: &'a mut ScanFn<'a>,
    pub review: &'a mut ReviewFn<'a>,
    pub write_report: &'a mut WriteReportFn<'a>,
    pub save_manifest: &'a mut SaveManifestFn<'a>,
}

#[derive(Clone, Copy)]
enum Stage {
    Selection,
    Preparation,
    Model,
    Report,
}

impl Stage {
    fn as_str(self) -> &'static str {
        match self {
            Self::Selection => "selection",
            Self::Preparation => "preparation",
            Self::Model => "model",
            Self::Report => "report",
        }
    }

    fn failure_record_state(self) -> &'static str {
        match self {
            Self::Selection | Self::Preparation => "preparation_failed",
            Self::Model => "model_failed",
            Self::Report => "report_failed",
        }
    }
}

struct BatchState {
    manifest: Option<Value>,
    current_idx: Option<usize>,
    stage: Stage,
}

fn initial_draft(paid_calls_requested: bool) -> Value {
    json!({
        "schema": BENCHMARK_SCHEMA,
        "batch_id": generate_batch_id(),
        "state": "selecting",
        "finished": false,
        "records": [],
        "cases": [],
        "paid_calls_requested": paid_calls_requested,
        "adjudication": "pending_human_review",
        "stop_after_first_failure": true,
        "automatic_resume": false,
    })
}

fn select_cases(opts: &BenchmarkOptions<'_>) -> Result<(String, Vec<Value>), ReviewError> {
    require(
        (1..=200).contains(&opts.limit) && opts.offset >= 0,
        "invalid_benchmark_range",
    )?;
    let case_manifest = read_json(opts.cases_path)?;
    let all_cases = field(&case_manifest, "cases")?
        .as_array()
        .ok_or_else(runtime_err)?;
    let start = usize::try_from(opts.offset).unwrap_or(usize::MAX);
    let limit = usize::try_from(opts.limit).unwrap_or(0);
    let slice = all_cases
        .get(start..)
        .map_or(&[][..], |rest| &rest[..rest.len().min(limit)]);
    require(!slice.is_empty(), "empty_benchmark_range")?;
    let mut ids = HashSet::with_capacity(slice.len());
    for case in slice {
        let Some(id) = field(case, "id")?
            .as_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        else {
            return Err(ReviewError::new("invalid_benchmark_case_id"));
        };
        let identity_ok = field(case, "repository")?
            .as_str()
            .is_some_and(is_repository)
            && as_json_int(field(case, "pr")?).is_some_and(|n| n > 0)
            && field(case, "head")?.as_str().is_some_and(is_full_sha)
            && field(case, "base")?.as_str().is_some_and(is_full_sha);
        require(identity_ok, "invalid_benchmark_identity")?;
        ids.insert(id);
    }
    require(ids.len() == slice.len(), "duplicate_benchmark_case_id")?;
    let selected = slice.to_vec();
    let benchmark_sha256 = digest(&case_manifest)?;
    Ok((benchmark_sha256, selected))
}

fn candidate_digest(policy: &Value, scripts_dir: &Path) -> Result<String, ReviewError> {
    let mut source_sha256 = Map::new();
    for name in SOURCE_FILES {
        let bytes = read_bounded_bytes(&scripts_dir.join(name)).map_err(io_runtime)?;
        require(
            bytes.len() <= MAX_RESPONSE_BYTES,
            "oversized_candidate_source",
        )?;
        source_sha256.insert(name.into(), json!(common::sha256(&bytes)));
    }
    let candidate = json!({
        "policy": policy,
        "schema": review_schema(),
        "engine_sha": PR_AGENT_SHA,
        "source_sha256": Value::Object(source_sha256),
    });
    digest(&candidate)
}

fn check_previous_config(
    previous: &Value,
    draft: &Value,
    policy_sha: &str,
    cases: &[Value],
) -> Result<(), ReviewError> {
    let prev_records = field(previous, "records")?
        .as_array()
        .ok_or_else(runtime_err)?;
    let same_ids = prev_records.len() == cases.len()
        && prev_records
            .iter()
            .zip(cases)
            .all(|(r, c)| r.get("id") == c.get("id"));
    let ok = previous.get("candidate_sha256") == draft.get("candidate_sha256")
        && previous.get("benchmark_sha256") == draft.get("benchmark_sha256")
        && previous.get("policy_sha").and_then(Value::as_str) == Some(policy_sha)
        && same_ids;
    require(ok, "benchmark_configuration_changed")
}

fn build_running_draft(
    mut draft: Value,
    policy: &Value,
    opts: &BenchmarkOptions<'_>,
    benchmark_sha256: &str,
    cases: &[Value],
) -> Result<Value, ReviewError> {
    let records: Vec<Value> = cases
        .iter()
        .map(|case| {
            json!({
                "id": case["id"],
                "repository": case["repository"],
                "pr": case["pr"],
                "base": case["base"],
                "head": case["head"],
                "state": "unstarted",
            })
        })
        .collect();
    let map = draft.as_object_mut().expect("draft is object");
    map.insert("state".into(), json!("running"));
    map.insert("policy_sha".into(), json!(opts.policy_sha));
    map.insert(
        "candidate_sha256".into(),
        json!(candidate_digest(policy, opts.scripts_dir)?),
    );
    map.insert("benchmark_sha256".into(), json!(benchmark_sha256));
    map.insert("qualification".into(), json!("local_only"));
    map.insert("models".into(), field(policy, "models")?.clone());
    map.insert("records".into(), Value::Array(records));
    Ok(draft)
}

fn update_record(manifest: &mut Value, idx: usize, updates: &[(&str, Value)]) {
    let rec = manifest["records"][idx]
        .as_object_mut()
        .expect("record is object");
    for (k, v) in updates {
        rec.insert((*k).into(), v.clone());
    }
}

fn load_or_prepare_snapshot(
    case: &Value,
    case_id: &str,
    policy: &Value,
    opts: &BenchmarkOptions<'_>,
    hooks: &mut BenchmarkHooks<'_>,
) -> Result<Value, ReviewError> {
    let snap_path = opts.output.join(format!("{case_id}.snapshot.json"));
    let snap = if snap_path.exists() {
        read_json(&snap_path)?
    } else {
        let prepared = prepare_case(case, policy, opts.policy_sha, hooks.fetch)?;
        (hooks.scan)(
            &prepared,
            opts.betterleaks,
            opts.gitleaks_rules,
            opts.betterleaks_config,
        )?;
        write_json(&snap_path, &prepared)?;
        prepared
    };
    verify_snapshot(&snap, policy, opts.policy_sha)?;
    let same_case = snap.get("repository") == case.get("repository")
        && as_json_int(field(&snap, "pr")?) == as_json_int(field(case, "pr")?)
        && snap.get("head") == case.get("head")
        && snap.get("base") == case.get("base");
    require(same_case, "benchmark_case_mismatch")?;
    Ok(snap)
}

fn run_case_review(
    idx: usize,
    case_id: &str,
    snap: &Value,
    policy: &Value,
    opts: &BenchmarkOptions<'_>,
    hooks: &mut BenchmarkHooks<'_>,
    state: &mut BatchState,
) -> Result<(), ReviewError> {
    let manifest_path = opts.output.join("manifest.json");
    let manifest = state.manifest.as_mut().expect("manifest set");
    state.stage = Stage::Model;
    update_record(manifest, idx, &[("state", json!("reviewing"))]);
    (hooks.save_manifest)(&manifest_path, manifest)?;
    let receipt_path = opts.output.join(format!("{case_id}.review.receipts.json"));
    let report = (hooks.review)(snap, policy, &receipt_path)?;
    state.stage = Stage::Report;
    (hooks.write_report)(&opts.output.join(format!("{case_id}.review.json")), &report)?;
    update_record(
        manifest,
        idx,
        &[
            ("state", json!("complete_report")),
            ("report_sha256", json!(digest(&report)?)),
        ],
    );
    Ok(())
}

fn process_case(
    idx: usize,
    case: &Value,
    policy: &Value,
    opts: &BenchmarkOptions<'_>,
    hooks: &mut BenchmarkHooks<'_>,
    state: &mut BatchState,
) -> Result<(), ReviewError> {
    let manifest_path = opts.output.join("manifest.json");
    let case_id = field_str(case, "id")?;
    state.stage = Stage::Preparation;
    state.current_idx = Some(idx);
    let manifest = state.manifest.as_mut().expect("manifest set");
    update_record(manifest, idx, &[("state", json!("preparing"))]);
    (hooks.save_manifest)(&manifest_path, manifest)?;
    let snap = load_or_prepare_snapshot(case, case_id, policy, opts, hooks)?;
    update_record(
        manifest,
        idx,
        &[
            ("state", json!("prepared")),
            ("context_hash", field(&snap, "context_hash")?.clone()),
        ],
    );
    (hooks.save_manifest)(&manifest_path, manifest)?;
    if opts.run {
        run_case_review(idx, case_id, &snap, policy, opts, hooks, state)?;
    }
    let manifest = state.manifest.as_mut().expect("manifest set");
    manifest["cases"]
        .as_array_mut()
        .expect("cases is array")
        .push(json!(case_id));
    (hooks.save_manifest)(&manifest_path, manifest)
}

fn execute_batch(
    opts: &BenchmarkOptions<'_>,
    hooks: &mut BenchmarkHooks<'_>,
    state: &mut BatchState,
) -> Result<usize, ReviewError> {
    fs::create_dir_all(opts.output).map_err(io_runtime)?;
    let manifest_path = opts.output.join("manifest.json");
    let previous = if manifest_path.exists() {
        Some(read_json(&manifest_path)?)
    } else {
        None
    };
    require(
        previous
            .as_ref()
            .is_none_or(|p| p.get("state").and_then(Value::as_str) == Some("prepared")),
        "benchmark_requires_fresh_output",
    )?;
    let draft = initial_draft(opts.run);
    if previous.is_none() {
        state.manifest = Some(draft.clone());
    }
    let policy = read_json(opts.policy_path)?;
    validate_policy(&policy)?;
    let (benchmark_sha256, cases) = select_cases(opts)?;
    let draft = build_running_draft(draft, &policy, opts, &benchmark_sha256, &cases)?;
    if let Some(prev) = previous.as_ref() {
        check_previous_config(prev, &draft, opts.policy_sha, &cases)?;
    }
    state.manifest = Some(draft);
    (hooks.save_manifest)(&manifest_path, state.manifest.as_ref().expect("set"))?;
    for (idx, case) in cases.iter().enumerate() {
        process_case(idx, case, &policy, opts, hooks, state)?;
    }
    let manifest = state.manifest.as_mut().expect("manifest set");
    let map = manifest.as_object_mut().expect("manifest is object");
    map.insert(
        "state".into(),
        json!(if opts.run { "complete" } else { "prepared" }),
    );
    map.insert("finished".into(), json!(true));
    let count = map["cases"].as_array().expect("cases array").len();
    (hooks.save_manifest)(&manifest_path, manifest)?;
    Ok(count)
}

fn record_failure(output: &Path, save: &mut SaveManifestFn<'_>, state: &mut BatchState) {
    if let Some(mut manifest) = state.manifest.take() {
        let map = manifest.as_object_mut().expect("manifest is object");
        map.insert("state".into(), json!("failed"));
        map.insert("finished".into(), json!(false));
        map.insert("stop_stage".into(), json!(state.stage.as_str()));
        if let Some(idx) = state.current_idx {
            update_record(
                &mut manifest,
                idx,
                &[("state", json!(state.stage.failure_record_state()))],
            );
        }
        if save(&output.join("manifest.json"), &manifest).is_err() {
            common::print(
                "Batch evidence write failed; prior checkpoint is incomplete\n",
                true,
            );
        }
    }
}

/// Run the benchmark preparation (and optional `--run` model review) workflow.
pub fn run_benchmark_with(
    opts: &BenchmarkOptions<'_>,
    hooks: &mut BenchmarkHooks<'_>,
) -> Result<usize, ReviewError> {
    let mut state = BatchState {
        manifest: None,
        current_idx: None,
        stage: Stage::Selection,
    };
    match execute_batch(opts, hooks, &mut state) {
        Ok(count) => Ok(count),
        Err(err) => {
            record_failure(opts.output, hooks.save_manifest, &mut state);
            Err(err)
        }
    }
}
