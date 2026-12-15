// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Benchmark case preparation, batch IDs, atomic manifest writes and Python runner bridge.

use std::fmt::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use super::super::capture::{FetchFn, collect};
use super::super::json::canonical;
use super::super::{
    ReviewError, as_json_int, field, field_str, io_runtime, is_full_sha, is_repository, read_json,
    require, runtime_err, update_context_hash, write_atomic_bytes, write_json,
};
use crate::{py, verify_skills};

pub const SNAPSHOT_KIND_BENCHMARK: &str = "benchmark_v1";
pub const PUBLICATION_CAPABILITY_NONE: &str = "none";

const REVIEW_SCHEMA_JSON: &str = r#"{"type":"object","additionalProperties":false,"required":["review"],"properties":{"review":{"type":"object","additionalProperties":false,"required":["key_issues_to_review","security_concerns","merge_recommendation","risk_level"],"properties":{"risk_level":{"type":"string","enum":["low","medium","high"]},"merge_recommendation":{"type":"string","enum":["safe_to_merge","merge_with_caution","changes_required"]},"security_concerns":{"type":"string","minLength":1},"key_issues_to_review":{"type":"array","maxItems":12,"items":{"type":"object","additionalProperties":false,"required":["relevant_file","issue_header","issue_content","start_line","end_line"],"properties":{"relevant_file":{"type":"string"},"issue_header":{"type":"string","pattern":"^\\[P[0-3]\\] .+"},"issue_content":{"type":"string","minLength":1,"maxLength":4000},"start_line":{"type":"integer","minimum":1},"end_line":{"type":"integer","minimum":1}}}}}}}}"#;

const PYTHON_REVIEW_RUNNER: &str = "\
import pathlib, sys
scripts, snap_p, policy_p, receipt_p, out_p = sys.argv[1:6]
sys.path[:] = [scripts, *(p for p in sys.path if p)]
from pr_review_runtime import read_json, write_json
from pr_review_agent import review_snapshot
report = review_snapshot(read_json(pathlib.Path(snap_p)), read_json(pathlib.Path(policy_p)), receipt_path=pathlib.Path(receipt_p))
write_json(pathlib.Path(out_p), report)
";

/// Exact structured-output JSON schema shared with `scripts/pr_review_runtime.py`.
pub fn review_schema() -> Value {
    serde_json::from_str(REVIEW_SCHEMA_JSON).expect("valid review schema")
}

fn hex_16(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(32);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Mix 16 bytes from `path` into `hasher` when readable; returns `false` if unavailable.
pub fn mix_entropy_file(hasher: &mut sha2::Sha256, path: &Path) -> bool {
    use sha2::Digest;
    use std::io::Read;

    let mut bytes = [0u8; 16];
    let ok = std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok();
    if ok {
        hasher.update(bytes);
    }
    ok
}

/// Generate a 32-character lowercase hexadecimal batch identifier without panicking.
pub fn generate_batch_id() -> String {
    use sha2::Digest;
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = sha2::Sha256::new();
    #[cfg(unix)]
    let _ = mix_entropy_file(&mut hasher, Path::new("/dev/urandom"));
    for _ in 0..2 {
        let state = RandomState::new();
        hasher.update(state.build_hasher().finish().to_le_bytes());
    }
    hasher.update(jiff::Timestamp::now().as_nanosecond().to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let digest = hasher.finalize();
    hex_16(&digest[..16])
}

/// Return the first candidate interpreter on PATH, falling back to the final name.
pub fn resolve_python_candidates(candidates: &[&str]) -> String {
    for &name in candidates {
        if let Some(path) = verify_skills::program_on_path(name) {
            return path.to_string_lossy().into_owned();
        }
    }
    candidates.last().copied().unwrap_or("python").to_owned()
}

/// Resolve Python for benchmark `--run`: `python3` before `python` on Unix, `python` on Windows.
pub fn benchmark_python_on_path() -> String {
    #[cfg(windows)]
    {
        verify_skills::python_on_path()
    }
    #[cfg(not(windows))]
    {
        resolve_python_candidates(&["python3", "python"])
    }
}

/// Atomically persist the benchmark batch manifest, preserving any prior complete projection.
pub fn save_manifest(path: &Path, manifest: &Value) -> Result<(), ReviewError> {
    let mut bytes = canonical(manifest)?;
    bytes.push(b'\n');
    write_atomic_bytes(path, ".batch-", &bytes).map_err(io_runtime)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let val = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((val >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((val >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((val >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(val & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn fetch_comparison(
    case: &Value,
    repo: &str,
    base: &str,
    head: &str,
    synthetic: bool,
    fetch_github: &mut FetchFn<'_>,
) -> Result<(Value, Vec<Value>), ReviewError> {
    let comparison = if synthetic {
        json!({"merge_base_commit": {"sha": base}, "files": field(case, "files")?})
    } else {
        let repo_meta = fetch_github(&format!("repos/{repo}"))?;
        require(
            field(&repo_meta, "private")? == &Value::Bool(false),
            "benchmark_requires_public_source",
        )?;
        fetch_github(&format!("repos/{repo}/compare/{base}...{head}?per_page=1"))?
    };
    let merge_base = field(field(&comparison, "merge_base_commit")?, "sha")?.as_str();
    let files = field(&comparison, "files")?
        .as_array()
        .ok_or_else(runtime_err)?
        .clone();
    require(
        merge_base == Some(base) && files.len() < 300,
        "unsupported_benchmark_comparison",
    )?;
    Ok((comparison, files))
}

fn files_page(files: &[Value], path: &str) -> Value {
    let page = path
        .rsplit_once('=')
        .and_then(|(_, p)| p.parse::<usize>().ok())
        .unwrap_or(1);
    let start = page.saturating_sub(1).saturating_mul(100).min(files.len());
    let end = start.saturating_add(100).min(files.len());
    Value::Array(files[start..end].to_vec())
}

fn synthetic_blob(case: &Value, path: &str, base: &str) -> Result<Value, ReviewError> {
    let key = if path.ends_with(base) {
        "before"
    } else {
        "after"
    };
    let blob = field_str(field(case, "source")?, key)?.as_bytes();
    Ok(json!({
        "type": "file",
        "encoding": "base64",
        "size": blob.len(),
        "content": encode_base64(blob),
    }))
}

fn immutable_pr_metadata(
    repo: &str,
    number: i64,
    head: &str,
    base: &str,
    file_count: usize,
) -> Value {
    json!({
        "number": number,
        "state": "open",
        "draft": false,
        "changed_files": file_count,
        "head": {"sha": head},
        "base": {"sha": base, "repo": {"full_name": repo, "private": false}},
    })
}

fn finalize_benchmark_snapshot(mut snap: Value) -> Result<Value, ReviewError> {
    let map = snap.as_object_mut().expect("collect returns object");
    map.insert("snapshot_kind".into(), json!(SNAPSHOT_KIND_BENCHMARK));
    map.insert(
        "publication_capability".into(),
        json!(PUBLICATION_CAPABILITY_NONE),
    );
    update_context_hash(&mut snap)?;
    Ok(snap)
}

/// Prepare one frozen `benchmark_v1` snapshot (synthetic offline or public GitHub REST).
pub fn prepare_case(
    case: &Value,
    policy: &Value,
    policy_sha: &str,
    fetch_github: &mut FetchFn<'_>,
) -> Result<Value, ReviewError> {
    let repo = field_str(case, "repository")?;
    let number = as_json_int(field(case, "pr")?).ok_or_else(runtime_err)?;
    let base = field_str(case, "base")?;
    let head = field_str(case, "head")?;
    require(
        is_repository(repo) && is_full_sha(base) && is_full_sha(head),
        "invalid_benchmark_identity",
    )?;
    let synthetic = case.get("synthetic") == Some(&Value::Bool(true));
    let (comparison, files) = fetch_comparison(case, repo, base, head, synthetic, fetch_github)?;
    let immutable_pr = immutable_pr_metadata(repo, number, head, base, files.len());
    let pr_path = format!("repos/{repo}/pulls/{number}");
    let files_prefix = format!("repos/{repo}/pulls/{number}/files?");
    let mut fetch = |path: &str| -> Result<Value, ReviewError> {
        if path == pr_path {
            return Ok(immutable_pr.clone());
        }
        if path.contains(&files_prefix) {
            return Ok(files_page(&files, path));
        }
        if synthetic {
            return if path.contains("/compare/") {
                Ok(comparison.clone())
            } else {
                synthetic_blob(case, path, base)
            };
        }
        fetch_github(path)
    };
    finalize_benchmark_snapshot(collect(&mut fetch, repo, number, policy_sha, policy)?)
}

/// Invoke Python `pr_review_agent.review_snapshot` via subprocess for `--run`.
pub fn review_snapshot_python(
    python: &str,
    scripts_dir: &Path,
    snapshot: &Value,
    policy: &Value,
    receipt_path: &Path,
) -> Result<Value, ReviewError> {
    let work = tempfile::tempdir().map_err(io_runtime)?;
    let snap_p = work.path().join("snapshot.json");
    let policy_p = work.path().join("policy.json");
    let out_p = work.path().join("report.json");
    write_json(&snap_p, snapshot)?;
    write_json(&policy_p, policy)?;
    let resolved_scripts = py::resolve(scripts_dir);
    let status = Command::new(python)
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .arg("-c")
        .arg(PYTHON_REVIEW_RUNNER)
        .arg(&resolved_scripts)
        .arg(&snap_p)
        .arg(&policy_p)
        .arg(receipt_path)
        .arg(&out_p)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(io_runtime)?;
    require(status.success(), "review_failed")?;
    read_json(&out_p)
}
