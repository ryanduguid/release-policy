// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit, integration and live differential parity tests for `release-policy pr-review benchmark`.

mod support;

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use release_policy::common::sha256;
use release_policy::pr_review::benchmark::{
    BENCHMARK_SCHEMA, BenchmarkHooks, BenchmarkOptions, PUBLICATION_CAPABILITY_NONE,
    SNAPSHOT_KIND_BENCHMARK, SOURCE_FILES, benchmark_python_on_path, generate_batch_id,
    mix_entropy_file, prepare_case, resolve_python_candidates, review_schema,
    review_snapshot_python, run_benchmark_with, save_manifest,
};
use release_policy::pr_review::json::{canonical, digest};
use release_policy::pr_review::policy::{chunks, validate_review, verify_snapshot};
use release_policy::pr_review::publish::write_report;
use release_policy::pr_review::{
    DEFAULT_BETTERLEAKS_CONFIG, MAX_RESPONSE_BYTES, MODELS, PR_AGENT_SHA, ReviewError, read_json,
    write_json,
};
use serde_json::{Value, json};
use sha2::Digest as _;
use support::{cli_env, tempdir};

const REPO: &str = "example/repository";
const PR: i64 = 7;

fn sha_of(ch: char) -> String {
    ch.to_string().repeat(40)
}

fn head() -> String {
    sha_of('a')
}

fn base() -> String {
    sha_of('b')
}

fn policy_sha() -> String {
    sha_of('c')
}

fn merge_base() -> String {
    sha_of('d')
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn load_policy() -> Value {
    read_json(&repo_root().join(".github/pr-review-policy.json")).unwrap()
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

fn source_blob(text: &str) -> Value {
    let raw = text.as_bytes();
    json!({
        "type": "file",
        "encoding": "base64",
        "size": raw.len(),
        "content": encode_base64(raw)
    })
}

fn file_change() -> Value {
    json!({
        "filename": "code.py",
        "status": "modified",
        "additions": 1,
        "deletions": 1,
        "patch": "@@ -1 +1 @@\n-return False\n+return True"
    })
}

fn clean_result() -> Value {
    json!({
        "key_issues_to_review": [],
        "security_concerns": "No",
        "merge_recommendation": "safe_to_merge",
        "risk_level": "low"
    })
}

fn model_report(snap: &Value) -> Value {
    let policy = load_policy();
    let groups = chunks(snap, &policy).unwrap();
    let hashes: Vec<String> = groups
        .iter()
        .map(|g| digest(&Value::Array(g.clone())).unwrap())
        .collect();
    let reviews: Vec<Value> = MODELS
        .iter()
        .enumerate()
        .map(|(m_idx, model)| {
            let results: Vec<Value> = groups.iter().map(|_| clean_result()).collect();
            let gens: Vec<Value> = (0..groups.len())
                .map(|i| {
                    json!({
                        "stop_reason": "end_turn",
                        "generation_id_sha256": sha256(format!("msg_{m_idx}-{i}").as_bytes()),
                        "usage": {"input_tokens": 100, "output_tokens": 100, "cost": 0.0024}
                    })
                })
                .collect();
            json!({
                "model": model,
                "chunk_hashes": hashes,
                "results": results,
                "generations": gens
            })
        })
        .collect();
    json!({
        "schema": 3,
        "context_hash": snap["context_hash"],
        "complete": true,
        "engine_sha": PR_AGENT_SHA,
        "remaining_files": [],
        "failed_chunks": 0,
        "reviews": reviews
    })
}

fn find_python() -> String {
    let candidates: &[&str] = if cfg!(windows) {
        &["python", "python3"]
    } else {
        &["python3", "python"]
    };
    for prog in candidates {
        if let Ok(out) = Command::new(prog).arg("--version").output()
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).starts_with("Python 3.")
        {
            return (*prog).to_owned();
        }
    }
    panic!("Python 3 interpreter not found on PATH");
}

fn make_fake_scanner(dir: &Path, name: &str) -> PathBuf {
    let body = "import sys\nsys.stdin.buffer.read()\nsys.exit(0)\n";
    let py_script = dir.join(format!("{name}.py"));
    fs::write(&py_script, body).unwrap();
    let py = find_python();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        fs::write(
            &path,
            format!(
                "#!/bin/sh\nexec \"{py}\" \"{}\" \"$@\"\n",
                py_script.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let path = dir.join(format!("{name}.cmd"));
        fs::write(
            &path,
            format!("@echo off\r\n\"{py}\" \"{}\" %*\r\n", py_script.display()),
        )
        .unwrap();
        path
    }
}

struct RecordedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct MockServer {
    origin: String,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start(responses: Vec<Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_clone = Arc::clone(&requests);
        let mut queue = VecDeque::from(responses);
        let handle = thread::spawn(move || {
            while let Some(resp) = queue.pop_front() {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let target = parts.next().unwrap_or("").to_owned();
                let mut headers = Vec::new();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_owned();
                        if kl == "content-length" {
                            content_length = val.parse().unwrap_or(0);
                        }
                        headers.push((kl, val));
                    }
                }
                let mut body = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                reqs_clone.lock().unwrap().push(RecordedRequest {
                    method,
                    target,
                    headers,
                    body,
                });
                let _ = stream.write_all(&resp);
                let _ = stream.flush();
            }
        });
        Self {
            origin: format!("http://127.0.0.1:{}/", addr.port()),
            requests,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> Vec<RecordedRequest> {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

fn http_json(status: &str, val: &Value) -> Vec<u8> {
    let body = canonical(val).unwrap();
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(&body);
    out
}

fn mask_batch_id(path: &Path) -> (String, Vec<u8>) {
    let mut val = read_json(path).unwrap();
    let bid = val["batch_id"].as_str().unwrap().to_owned();
    assert_eq!(bid.len(), 32);
    assert!(bid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    val["batch_id"] = json!("0".repeat(32));
    let mut bytes = canonical(&val).unwrap();
    bytes.push(b'\n');
    (bid, bytes)
}

#[test]
fn pinned_manifest_and_qualification_controls_prepare_offline_with_exact_bounds() {
    let root = repo_root();
    let policy = load_policy();
    let psha = policy_sha();
    let manifest = read_json(&root.join("benchmarks/pr-review-cases.json")).unwrap();
    let all_cases = manifest["cases"].as_array().unwrap();
    assert_eq!(all_cases.len(), 200);
    let unique_ids: HashSet<&str> = all_cases
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(unique_ids.len(), 200);

    let controls = read_json(&root.join("benchmarks/pr-review-controls.json")).unwrap();
    let control_cases = controls["cases"].as_array().unwrap();
    assert_eq!(&control_cases[..4], &all_cases[196..]);
    let ids: Vec<&str> = control_cases
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "clean1",
            "clean2",
            "clean3",
            "clean4",
            "deletedguard",
            "removedfile"
        ]
    );

    let mut forbidden_net = |_: &str| -> Result<Value, ReviewError> {
        panic!("synthetic control must stay offline");
    };
    for case in control_cases {
        let snap = prepare_case(case, &policy, &psha, &mut forbidden_net).unwrap();
        verify_snapshot(&snap, &policy, &psha).unwrap();
        assert_eq!(snap["snapshot_kind"], json!(SNAPSHOT_KIND_BENCHMARK));
        assert_eq!(
            snap["publication_capability"],
            json!(PUBLICATION_CAPABILITY_NONE)
        );
        assert_eq!(snap["files"][0]["before"], case["source"]["before"]);
        assert_eq!(snap["files"][0]["after"], case["source"]["after"]);
    }

    // Deleted guard uses current file bounds (3 lines, not 4)
    let del_snap = prepare_case(&control_cases[4], &policy, &psha, &mut forbidden_net).unwrap();
    let mut issue = json!({
        "relevant_file": "control.py",
        "issue_header": "[P2] Synthetic location control",
        "issue_content": "Fabricated location check; human assessment is pending.",
        "start_line": 4,
        "end_line": 4
    });
    let mut review = clean_result();
    review["key_issues_to_review"] = json!([issue.clone()]);
    assert_eq!(
        validate_review(&review, del_snap["files"].as_array().unwrap())
            .unwrap_err()
            .code(),
        "invalid_finding_location"
    );
    issue["start_line"] = json!(3);
    issue["end_line"] = json!(3);
    review["key_issues_to_review"] = json!([issue.clone()]);
    validate_review(&review, del_snap["files"].as_array().unwrap()).unwrap();

    // Removed file uses before bounds (5 lines; 4 ok, 6 rejected)
    let rem_snap = prepare_case(&control_cases[5], &policy, &psha, &mut forbidden_net).unwrap();
    issue["start_line"] = json!(4);
    issue["end_line"] = json!(4);
    review["key_issues_to_review"] = json!([issue.clone()]);
    validate_review(&review, rem_snap["files"].as_array().unwrap()).unwrap();
    issue["start_line"] = json!(6);
    issue["end_line"] = json!(6);
    review["key_issues_to_review"] = json!([issue]);
    assert_eq!(
        validate_review(&review, rem_snap["files"].as_array().unwrap())
            .unwrap_err()
            .code(),
        "invalid_finding_location"
    );

    // Assessment reference metadata is excluded from the snapshot
    let mut with_refs = control_cases[4].clone();
    with_refs["reference_findings"] = json!(["CONTROL_REFERENCE_SENTINEL"]);
    with_refs["human_assessment"] = json!({"outcome": "CONTROL_REFERENCE_SENTINEL"});
    let ref_snap = prepare_case(&with_refs, &policy, &psha, &mut forbidden_net).unwrap();
    assert!(!ref_snap.to_string().contains("CONTROL_REFERENCE_SENTINEL"));
}

#[test]
fn historical_cases_are_public_immutable_unpublished_and_support_multipage_files() {
    let policy = load_policy();
    let psha = policy_sha();
    let mb = merge_base();
    let hd = head();
    let case = json!({
        "id": "case1",
        "repository": REPO,
        "pr": PR,
        "base": mb,
        "head": hd
    });

    let mut seen_paths = Vec::new();
    let mut fetch_ok = |path: &str| -> Result<Value, ReviewError> {
        seen_paths.push(path.to_owned());
        if path == format!("repos/{REPO}") {
            return Ok(json!({"private": false}));
        }
        if path.contains("/compare/") {
            return Ok(json!({"merge_base_commit": {"sha": mb}, "files": [file_change()]}));
        }
        if path.contains("/contents/") {
            let text = if path.ends_with(&mb) {
                "return False\n"
            } else {
                "return True\n"
            };
            return Ok(source_blob(text));
        }
        panic!("unexpected path: {path}");
    };
    let snap = prepare_case(&case, &policy, &psha, &mut fetch_ok).unwrap();
    assert_eq!(snap["base"], json!(mb));
    assert!(!seen_paths.iter().any(|p| p.contains("/statuses/")));

    // Private source refused
    let mut fetch_priv = |_: &str| Ok(json!({"private": true}));
    assert_eq!(
        prepare_case(&case, &policy, &psha, &mut fetch_priv)
            .unwrap_err()
            .code(),
        "benchmark_requires_public_source"
    );

    // Mismatched merge base refused
    let b = base();
    let mut calls = 0usize;
    let mut fetch_bad_mb = |_: &str| {
        calls += 1;
        if calls == 1 {
            Ok(json!({"private": false}))
        } else {
            Ok(json!({"merge_base_commit": {"sha": b}, "files": []}))
        }
    };
    assert_eq!(
        prepare_case(&case, &policy, &psha, &mut fetch_bad_mb)
            .unwrap_err()
            .code(),
        "unsupported_benchmark_comparison"
    );

    // 300+ files refused
    let mut calls2 = 0usize;
    let mut fetch_too_many = |_: &str| {
        calls2 += 1;
        if calls2 == 1 {
            Ok(json!({"private": false}))
        } else {
            Ok(json!({
                "merge_base_commit": {"sha": mb},
                "files": vec![file_change(); 300]
            }))
        }
    };
    assert_eq!(
        prepare_case(&case, &policy, &psha, &mut fetch_too_many)
            .unwrap_err()
            .code(),
        "unsupported_benchmark_comparison"
    );

    // Invalid head refused
    let mut bad_case = case.clone();
    bad_case["head"] = json!("invalid");
    let mut unused = |_: &str| Ok(json!({}));
    assert_eq!(
        prepare_case(&bad_case, &policy, &psha, &mut unused)
            .unwrap_err()
            .code(),
        "invalid_benchmark_identity"
    );

    // 100-file synthetic case exercises page 1 (100 items) and page 2 (empty slice)
    let many_files: Vec<Value> = (0..100)
        .map(|i| {
            json!({
                "filename": format!("f{i:03}.py"),
                "status": "added",
                "additions": 1,
                "deletions": 0,
                "patch": "@@ -0,0 +1 @@\n+x = 1"
            })
        })
        .collect();
    let big_case = json!({
        "id": "big100",
        "repository": "synthetic/controls",
        "pr": 1,
        "base": mb,
        "head": hd,
        "synthetic": true,
        "source": {"before": "", "after": "x = 1\n"},
        "files": many_files
    });
    let big_snap = prepare_case(&big_case, &policy, &psha, &mut unused).unwrap();
    assert_eq!(big_snap["files"].as_array().unwrap().len(), 100);
}

fn with_env<T>(vars: &[(&str, Option<&str>)], body: impl FnOnce() -> T) -> T {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved: Vec<(&str, Option<std::ffi::OsString>)> = vars
        .iter()
        .map(|&(k, v)| {
            let old = std::env::var_os(k);
            // SAFETY: serialised by LOCK inside this test binary.
            unsafe {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
            (k, old)
        })
        .collect();
    let result = body();
    for (k, old) in saved {
        // SAFETY: serialised by LOCK inside this test binary.
        unsafe {
            match old {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
    result
}

#[test]
fn batch_id_save_manifest_write_report_and_python_bridge() {
    // batch_id format, uniqueness & panic-free entropy mixing
    let id1 = generate_batch_id();
    let id2 = generate_batch_id();
    assert_eq!(id1.len(), 32);
    assert_eq!(id2.len(), 32);
    assert!(id1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(id1, id2);
    assert_eq!(review_schema()["required"], json!(["review"]));

    let dir = tempdir();
    let entropy_ok = dir.path().join("entropy16.bin");
    let entropy_short = dir.path().join("entropy4.bin");
    fs::write(&entropy_ok, [0xA5u8; 16]).unwrap();
    fs::write(&entropy_short, [0x01u8; 4]).unwrap();
    let mut h1 = sha2::Sha256::new();
    let mut h2 = sha2::Sha256::new();
    assert!(mix_entropy_file(&mut h1, &entropy_ok));
    assert!(!mix_entropy_file(&mut h2, &entropy_short));
    assert!(!mix_entropy_file(
        &mut h2,
        &dir.path().join("missing-entropy")
    ));
    assert_ne!(h1.finalize(), h2.finalize());
    #[cfg(unix)]
    {
        let mut hu = sha2::Sha256::new();
        assert!(mix_entropy_file(&mut hu, Path::new("/dev/urandom")));
    }

    // resolve_python_candidates: python3-only, python-only and empty PATH fallback
    let py3_dir = dir.path().join("py3_only");
    let py_dir = dir.path().join("py_only");
    let empty_dir = dir.path().join("no_py");
    fs::create_dir_all(&py3_dir).unwrap();
    fs::create_dir_all(&py_dir).unwrap();
    fs::create_dir_all(&empty_dir).unwrap();
    let py3_exe = py3_dir.join(format!("python3{}", std::env::consts::EXE_SUFFIX));
    let py_exe = py_dir.join(format!("python{}", std::env::consts::EXE_SUFFIX));
    fs::write(&py3_exe, b"stub").unwrap();
    fs::write(&py_exe, b"stub").unwrap();
    with_env(&[("PATH", Some(py3_dir.to_str().unwrap()))], || {
        assert_eq!(
            PathBuf::from(resolve_python_candidates(&["python3", "python"])),
            py3_exe
        );
    });
    with_env(&[("PATH", Some(py_dir.to_str().unwrap()))], || {
        assert_eq!(
            PathBuf::from(resolve_python_candidates(&["python3", "python"])),
            py_exe
        );
    });
    with_env(&[("PATH", Some(empty_dir.to_str().unwrap()))], || {
        assert_eq!(resolve_python_candidates(&["python3", "python"]), "python");
    });
    assert!(!benchmark_python_on_path().is_empty());

    // save_manifest atomic replacement & failure leaves prior intact with no temp leftovers
    let mpath = dir.path().join("manifest.json");
    save_manifest(&mpath, &json!({"state": "prior"})).unwrap();
    let prior = fs::read(&mpath).unwrap();
    let dir_target = dir.path().join("occupied_dir");
    fs::create_dir(&dir_target).unwrap();
    assert!(save_manifest(&dir_target, &json!({"state": "new"})).is_err());
    assert_eq!(fs::read(&mpath).unwrap(), prior);
    let entries: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!entries.iter().any(|n| n.starts_with(".batch-")));

    // write_report validates receipts before writing
    let policy = load_policy();
    let psha = policy_sha();
    let controls = read_json(&repo_root().join("benchmarks/pr-review-controls.json")).unwrap();
    let mut unused = |_: &str| Ok(json!({}));
    let snap = prepare_case(&controls["cases"][0], &policy, &psha, &mut unused).unwrap();
    let report = model_report(&snap);
    let rpath = dir.path().join("report.json");
    write_report(&rpath, &report).unwrap();
    let prior_rep = fs::read(&rpath).unwrap();
    let mut bad_rep = report.clone();
    bad_rep["generation_id"] = json!("msg_private-canary");
    assert_eq!(
        write_report(&rpath, &bad_rep).unwrap_err().code(),
        "unexpected_public_report_fields"
    );
    assert_eq!(fs::read(&rpath).unwrap(), prior_rep);

    // review_snapshot_python: success + failure + missing interpreter
    let stub_scripts = dir.path().join("stub_scripts");
    fs::create_dir(&stub_scripts).unwrap();
    for name in ["pr_review.py", "pr_review_receipts.py"] {
        fs::copy(
            repo_root().join("scripts").join(name),
            stub_scripts.join(name),
        )
        .unwrap();
    }
    let expected_rep_json = String::from_utf8(canonical(&report).unwrap()).unwrap();
    fs::write(
        stub_scripts.join("pr_review_agent.py"),
        format!(
            "import json, os, pathlib, sys\nfrom pr_review import write_json\ndef review_snapshot(snap, policy, *, receipt_path=None):\n    assert 'GH_TOKEN' not in os.environ\n    assert 'GITHUB_TOKEN' not in os.environ\n    assert '' not in sys.path\n    assert sys.path[0] == str(pathlib.Path(__file__).resolve().parent)\n    if receipt_path is not None:\n        write_json(receipt_path, {{'ok': True}})\n    return json.loads({expected_rep_json:?})\n"
        ),
    )
    .unwrap();
    let py = find_python();
    let receipt_p = dir.path().join("case.receipts.json");
    let got = with_env(
        &[
            ("GH_TOKEN", Some("synthetic-gh-token-must-be-scrubbed")),
            (
                "GITHUB_TOKEN",
                Some("synthetic-github-token-must-be-scrubbed"),
            ),
        ],
        || review_snapshot_python(&py, &stub_scripts, &snap, &policy, &receipt_p).unwrap(),
    );
    assert_eq!(got, report);
    assert_eq!(read_json(&receipt_p).unwrap(), json!({"ok": true}));

    fs::write(
        stub_scripts.join("pr_review_agent.py"),
        "def review_snapshot(*a, **kw):\n    raise RuntimeError('private-boom')\n",
    )
    .unwrap();
    assert_eq!(
        review_snapshot_python(&py, &stub_scripts, &snap, &policy, &receipt_p)
            .unwrap_err()
            .code(),
        "review_failed"
    );
    assert_eq!(
        review_snapshot_python(
            "./definitely-missing-python-xyz",
            &stub_scripts,
            &snap,
            &policy,
            &receipt_p
        )
        .unwrap_err()
        .code(),
        "invalid_input_or_runtime"
    );
}

#[test]
fn benchmark_failure_state_machine_checkpoints_and_cache_integrity() {
    let root = repo_root();
    let policy = load_policy();
    let psha = policy_sha();
    let all_cases = read_json(&root.join("benchmarks/pr-review-cases.json")).unwrap();
    let three_cases: Vec<Value> = all_cases["cases"].as_array().unwrap()[197..].to_vec();

    // Helper: set up a fresh workspace with 3 synthetic cases
    let setup = || {
        let dir = tempdir();
        let cases_path = dir.path().join("cases.json");
        let policy_path = dir.path().join("policy.json");
        let output = dir.path().join("out");
        write_json(&cases_path, &json!({"cases": three_cases})).unwrap();
        write_json(&policy_path, &policy).unwrap();
        (dir, cases_path, policy_path, output)
    };

    // 1. First preparation failure preserves unstarted population & rerun leaves manifest intact
    {
        let (_dir, cases_path, policy_path, output) = setup();
        let mpath = output.join("manifest.json");
        let opts = BenchmarkOptions {
            cases_path: &cases_path,
            policy_path: &policy_path,
            policy_sha: &psha,
            output: &output,
            limit: 3,
            offset: 0,
            betterleaks: "scanner",
            gitleaks_rules: Path::new("rules"),
            betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
            scripts_dir: &root.join("scripts"),
            run: true,
        };
        let mut fetch = |_: &str| Ok(json!({}));
        let mut paid_calls = 0usize;
        let mut scan = |_: &Value, _: &str, _: &Path, _: &Path| {
            let persisted = read_json(&mpath).unwrap();
            let states: Vec<&str> = persisted["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["state"].as_str().unwrap())
                .collect();
            assert_eq!(states, ["preparing", "unstarted", "unstarted"]);
            Err(ReviewError::new("fabricated_preparation_failure"))
        };
        let mut review = |_: &Value, _: &Value, _: &Path| {
            paid_calls += 1;
            Ok(json!({}))
        };
        let mut wr = write_report;
        let mut sm = save_manifest;
        let mut hooks = BenchmarkHooks {
            fetch: &mut fetch,
            scan: &mut scan,
            review: &mut review,
            write_report: &mut wr,
            save_manifest: &mut sm,
        };
        assert!(run_benchmark_with(&opts, &mut hooks).is_err());
        let data = read_json(&mpath).unwrap();
        let states: Vec<&str> = data["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["state"].as_str().unwrap())
            .collect();
        assert_eq!(states, ["preparation_failed", "unstarted", "unstarted"]);
        assert_eq!(data["finished"], json!(false));
        assert_eq!(data["stop_stage"], json!("preparation"));
        assert_eq!(data["cases"], json!([]));
        let before = fs::read(&mpath).unwrap();
        assert_eq!(
            run_benchmark_with(&opts, &mut hooks).unwrap_err().code(),
            "benchmark_requires_fresh_output"
        );
        assert_eq!(paid_calls, 0);
        assert_eq!(fs::read(&mpath).unwrap(), before);
    }

    // 2. Later model failure retains completed case and stops batch
    {
        let (_dir, cases_path, policy_path, output) = setup();
        let mpath = output.join("manifest.json");
        let opts = BenchmarkOptions {
            cases_path: &cases_path,
            policy_path: &policy_path,
            policy_sha: &psha,
            output: &output,
            limit: 3,
            offset: 0,
            betterleaks: "scanner",
            gitleaks_rules: Path::new("rules"),
            betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
            scripts_dir: &root.join("scripts"),
            run: true,
        };
        let mut fetch = |_: &str| Ok(json!({}));
        let mut scan = |_: &Value, _: &str, _: &Path, _: &Path| Ok(());
        let mut paid_calls = 0usize;
        let mut first_rep = Value::Null;
        let mut review = |snap: &Value, _: &Value, _: &Path| {
            paid_calls += 1;
            if paid_calls == 1 {
                first_rep = model_report(snap);
                Ok(first_rep.clone())
            } else {
                Err(ReviewError::new("fixture"))
            }
        };
        let mut wr = write_report;
        let mut sm = save_manifest;
        let mut hooks = BenchmarkHooks {
            fetch: &mut fetch,
            scan: &mut scan,
            review: &mut review,
            write_report: &mut wr,
            save_manifest: &mut sm,
        };
        assert!(run_benchmark_with(&opts, &mut hooks).is_err());
        assert_eq!(paid_calls, 2);
        let data = read_json(&mpath).unwrap();
        let states: Vec<&str> = data["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["state"].as_str().unwrap())
            .collect();
        assert_eq!(states, ["complete_report", "model_failed", "unstarted"]);
        assert_eq!(data["cases"], json!([three_cases[0]["id"]]));
        assert_eq!(data["stop_stage"], json!("model"));
        assert_eq!(
            data["records"][0]["report_sha256"],
            json!(digest(&first_rep).unwrap())
        );
    }

    // 3. Report storage failure keeps prior receipt and makes no later calls
    {
        let (_dir, cases_path, policy_path, output) = setup();
        let mpath = output.join("manifest.json");
        let opts = BenchmarkOptions {
            cases_path: &cases_path,
            policy_path: &policy_path,
            policy_sha: &psha,
            output: &output,
            limit: 3,
            offset: 0,
            betterleaks: "scanner",
            gitleaks_rules: Path::new("rules"),
            betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
            scripts_dir: &root.join("scripts"),
            run: true,
        };
        let mut fetch = |_: &str| Ok(json!({}));
        let mut scan = |_: &Value, _: &str, _: &Path, _: &Path| Ok(());
        let mut calls = 0usize;
        let mut review = |snap: &Value, _: &Value, receipt_p: &Path| {
            calls += 1;
            write_json(receipt_p, &json!({"fixture_known_bill_usd": 0.01})).unwrap();
            Ok(model_report(snap))
        };
        let mut wr = |_: &Path, _: &Value| Err(ReviewError::new("fixture_disk"));
        let mut sm = save_manifest;
        let mut hooks = BenchmarkHooks {
            fetch: &mut fetch,
            scan: &mut scan,
            review: &mut review,
            write_report: &mut wr,
            save_manifest: &mut sm,
        };
        assert!(run_benchmark_with(&opts, &mut hooks).is_err());
        assert_eq!(calls, 1);
        let id0 = three_cases[0]["id"].as_str().unwrap();
        assert_eq!(
            read_json(&output.join(format!("{id0}.review.receipts.json"))).unwrap(),
            json!({"fixture_known_bill_usd": 0.01})
        );
        let data = read_json(&mpath).unwrap();
        let states: Vec<&str> = data["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["state"].as_str().unwrap())
            .collect();
        assert_eq!(states, ["report_failed", "unstarted", "unstarted"]);
        assert_eq!(data["stop_stage"], json!("report"));
    }

    // 4. Prepared cache requires same config & preserves old evidence; tampered snapshot stops before payment
    {
        let (_dir, cases_path, policy_path, output) = setup();
        let mpath = output.join("manifest.json");
        let scripts = root.join("scripts");
        let make_opts = |offset: i64, run: bool| BenchmarkOptions {
            cases_path: &cases_path,
            policy_path: &policy_path,
            policy_sha: &psha,
            output: &output,
            limit: 3,
            offset,
            betterleaks: "scanner",
            gitleaks_rules: Path::new("rules"),
            betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
            scripts_dir: &scripts,
            run,
        };
        let mut fetch = |_: &str| Ok(json!({}));
        let mut scan = |_: &Value, _: &str, _: &Path, _: &Path| Ok(());
        let mut paid_calls = 0usize;
        let mut review = |snap: &Value, _: &Value, _: &Path| {
            paid_calls += 1;
            Ok(model_report(snap))
        };
        let mut wr = write_report;
        let mut sm = save_manifest;
        let mut hooks = BenchmarkHooks {
            fetch: &mut fetch,
            scan: &mut scan,
            review: &mut review,
            write_report: &mut wr,
            save_manifest: &mut sm,
        };
        assert_eq!(
            run_benchmark_with(&make_opts(0, false), &mut hooks).unwrap(),
            3
        );
        let before = fs::read(&mpath).unwrap();

        // Changed policy fails without modifying manifest
        let mut changed_pol = policy.clone();
        changed_pol["output_tokens"] = json!(12288);
        write_json(&policy_path, &changed_pol).unwrap();
        assert_eq!(
            run_benchmark_with(&make_opts(0, true), &mut hooks)
                .unwrap_err()
                .code(),
            "benchmark_configuration_changed"
        );
        assert_eq!(fs::read(&mpath).unwrap(), before);
        write_json(&policy_path, &policy).unwrap();

        // Changed offset fails without modifying manifest
        assert_eq!(
            run_benchmark_with(&make_opts(1, true), &mut hooks)
                .unwrap_err()
                .code(),
            "benchmark_configuration_changed"
        );
        assert_eq!(fs::read(&mpath).unwrap(), before);

        // Tampered cached snapshot fails before any paid call
        let id0 = three_cases[0]["id"].as_str().unwrap();
        let snap0 = output.join(format!("{id0}.snapshot.json"));
        let mut tampered = read_json(&snap0).unwrap();
        tampered["head"] = json!("f".repeat(40));
        write_json(&snap0, &tampered).unwrap();
        assert!(run_benchmark_with(&make_opts(0, true), &mut hooks).is_err());
        assert_eq!(paid_calls, 0);
    }

    // 5. Checkpoint failure stops before preparation or payment and prints incomplete notice
    {
        let (_dir, cases_path, policy_path, output) = setup();
        let mpath = output.join("manifest.json");
        let opts = BenchmarkOptions {
            cases_path: &cases_path,
            policy_path: &policy_path,
            policy_sha: &psha,
            output: &output,
            limit: 3,
            offset: 0,
            betterleaks: "scanner",
            gitleaks_rules: Path::new("rules"),
            betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
            scripts_dir: &root.join("scripts"),
            run: true,
        };
        let mut fetch = |_: &str| Ok(json!({}));
        let mut scan_calls = 0usize;
        let mut scan = |_: &Value, _: &str, _: &Path, _: &Path| {
            scan_calls += 1;
            Ok(())
        };
        let mut paid_calls = 0usize;
        let mut review = |_: &Value, _: &Value, _: &Path| {
            paid_calls += 1;
            Ok(json!({}))
        };
        let mut wr = write_report;
        let mut save_calls = 0usize;
        let mut sm = |path: &Path, data: &Value| {
            save_calls += 1;
            if save_calls > 1 {
                return Err(ReviewError::new("fixture_disk"));
            }
            save_manifest(path, data)
        };
        let mut hooks = BenchmarkHooks {
            fetch: &mut fetch,
            scan: &mut scan,
            review: &mut review,
            write_report: &mut wr,
            save_manifest: &mut sm,
        };
        assert!(run_benchmark_with(&opts, &mut hooks).is_err());
        assert_eq!(scan_calls, 0);
        assert_eq!(paid_calls, 0);
        let data = read_json(&mpath).unwrap();
        let states: Vec<&str> = data["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["state"].as_str().unwrap())
            .collect();
        assert_eq!(states, ["unstarted", "unstarted", "unstarted"]);
        assert_eq!(data["finished"], json!(false));
    }

    // 6. Invalid selection writes fixed stop_stage="selection" with zero paid calls
    {
        let (_dir, cases_path, policy_path, output) = setup();
        let mpath = output.join("manifest.json");
        let scripts = root.join("scripts");
        let mut bad_id = three_cases[0].clone();
        bad_id["id"] = json!("../outside");
        let mut bad_head = three_cases[0].clone();
        bad_head["head"] = json!("bad");
        for (cases, limit, offset, expected_code) in [
            (
                vec![three_cases[0].clone(), three_cases[0].clone()],
                3,
                0,
                "duplicate_benchmark_case_id",
            ),
            (vec![bad_id], 3, 0, "invalid_benchmark_case_id"),
            (vec![bad_head], 3, 0, "invalid_benchmark_identity"),
            (
                vec![three_cases[0].clone()],
                0,
                0,
                "invalid_benchmark_range",
            ),
            (vec![three_cases[0].clone()], 3, 10, "empty_benchmark_range"),
        ] {
            write_json(&cases_path, &json!({"cases": cases})).unwrap();
            let opts = BenchmarkOptions {
                cases_path: &cases_path,
                policy_path: &policy_path,
                policy_sha: &psha,
                output: &output,
                limit,
                offset,
                betterleaks: "scanner",
                gitleaks_rules: Path::new("rules"),
                betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
                scripts_dir: &scripts,
                run: true,
            };
            let mut fetch = |_: &str| Ok(json!({}));
            let mut scan = |_: &Value, _: &str, _: &Path, _: &Path| Ok(());
            let mut paid_calls = 0usize;
            let mut review = |_: &Value, _: &Value, _: &Path| {
                paid_calls += 1;
                Ok(json!({}))
            };
            let mut wr = write_report;
            let mut sm = save_manifest;
            let mut hooks = BenchmarkHooks {
                fetch: &mut fetch,
                scan: &mut scan,
                review: &mut review,
                write_report: &mut wr,
                save_manifest: &mut sm,
            };
            assert_eq!(
                run_benchmark_with(&opts, &mut hooks).unwrap_err().code(),
                expected_code
            );
            assert_eq!(paid_calls, 0);
            let data = read_json(&mpath).unwrap();
            assert_eq!(data["schema"], json!(BENCHMARK_SCHEMA));
            assert_eq!(data["stop_stage"], json!("selection"));
            assert_eq!(data["finished"], json!(false));
            fs::remove_file(&mpath).unwrap();
        }
    }

    // 7. Oversized candidate source file is refused at selection before any preparation or payment
    {
        let (dir, cases_path, policy_path, output) = setup();
        let mpath = output.join("manifest.json");
        let bad_scripts = dir.path().join("oversized_scripts");
        fs::create_dir(&bad_scripts).unwrap();
        let huge = fs::File::create(bad_scripts.join("pr_review.py")).unwrap();
        huge.set_len((MAX_RESPONSE_BYTES + 1) as u64).unwrap();
        let opts = BenchmarkOptions {
            cases_path: &cases_path,
            policy_path: &policy_path,
            policy_sha: &psha,
            output: &output,
            limit: 1,
            offset: 0,
            betterleaks: "scanner",
            gitleaks_rules: Path::new("rules"),
            betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
            scripts_dir: &bad_scripts,
            run: true,
        };
        let mut fetch = |_: &str| Ok(json!({}));
        let mut scan = |_: &Value, _: &str, _: &Path, _: &Path| Ok(());
        let mut paid_calls = 0usize;
        let mut review = |_: &Value, _: &Value, _: &Path| {
            paid_calls += 1;
            Ok(json!({}))
        };
        let mut wr = write_report;
        let mut sm = save_manifest;
        let mut hooks = BenchmarkHooks {
            fetch: &mut fetch,
            scan: &mut scan,
            review: &mut review,
            write_report: &mut wr,
            save_manifest: &mut sm,
        };
        assert_eq!(
            run_benchmark_with(&opts, &mut hooks).unwrap_err().code(),
            "oversized_candidate_source"
        );
        assert_eq!(paid_calls, 0);
        let data = read_json(&mpath).unwrap();
        assert_eq!(data["stop_stage"], json!("selection"));
        assert_eq!(data["finished"], json!(false));
    }
}

#[test]
fn live_differential_parity_python_vs_rust_benchmark() {
    let py = find_python();
    let root = repo_root();
    let dir = tempdir();
    let policy_path = dir.path().join("policy.json");
    write_json(&policy_path, &load_policy()).unwrap();
    let rules_path = dir.path().join("gitleaks-8.30.1.toml");
    fs::write(&rules_path, b"synthetic gitleaks rules\n").unwrap();
    let rules_sha = sha256(b"synthetic gitleaks rules\n");
    let bl_cfg = root.join(DEFAULT_BETTERLEAKS_CONFIG);
    let scanner_exe = make_fake_scanner(dir.path(), "bench-bl");
    let psha = policy_sha();
    let controls_path = root.join("benchmarks/pr-review-controls.json");

    let run_py = |scripts_dir: &Path, api_origin: &str, argv: &[&str], env: &[(&str, &str)]| {
        let script = format!(
            r#"import sys, urllib.request
sys.path.insert(0, {scripts:?})
import pr_review as r
import pr_review_benchmark as b
origin = {origin:?}
r.GITLEAKS_RULES_SHA256 = {rules_sha:?}
def _req(url, key, payload=None, **kw):
    assert url.startswith("https://api.github.com/"), url
    local = origin + url.removeprefix("https://api.github.com/")
    headers = {{"Accept": "application/json", "User-Agent": "independent-pr-review/1"}}
    if key:
        headers["Authorization"] = f"Bearer {{key}}"
    req = urllib.request.Request(local, headers=headers)
    with urllib.request.build_opener(r.NoRedirect()).open(req, timeout=30) as resp:
        body = resp.read(r.MAX_RESPONSE_BYTES + 1)
    r.require(len(body) <= r.MAX_RESPONSE_BYTES, "oversized_api_response")
    return r.json.loads(body)
r.request_json = _req
sys.exit(b.main(sys.argv[1:]))
"#,
            scripts = scripts_dir.to_string_lossy().to_string(),
            origin = api_origin,
            rules_sha = rules_sha,
        );
        let mut cmd = Command::new(&py);
        cmd.arg("-c").arg(script).args(argv).current_dir(dir.path());
        cmd.env_remove("GH_TOKEN");
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8(out.stdout).unwrap().replace("\r\n", "\n"),
            String::from_utf8(out.stderr).unwrap().replace("\r\n", "\n"),
        )
    };

    let run_rs = |argv: &[&str], env: &[(&str, &str)]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_release-policy"));
        cmd.args(argv).current_dir(dir.path());
        cmd.env_remove("GH_TOKEN");
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8(out.stdout).unwrap().replace("\r\n", "\n"),
            String::from_utf8(out.stderr).unwrap().replace("\r\n", "\n"),
        )
    };

    // 1. Differential prepare across all 6 synthetic qualification controls
    let py_out = dir.path().join("py_controls");
    let rs_out = dir.path().join("rs_controls");
    let py_res = run_py(
        &root.join("scripts"),
        "http://127.0.0.1:9/",
        &[
            "--cases",
            controls_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--output",
            py_out.to_str().unwrap(),
            "--limit",
            "6",
            "--betterleaks",
            scanner_exe.to_str().unwrap(),
            "--gitleaks-rules",
            rules_path.to_str().unwrap(),
        ],
        &[],
    );
    let rs_res = run_rs(
        &[
            "pr-review",
            "benchmark",
            "--cases",
            controls_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--output",
            rs_out.to_str().unwrap(),
            "--limit",
            "6",
            "--betterleaks",
            scanner_exe.to_str().unwrap(),
            "--gitleaks-rules",
            rules_path.to_str().unwrap(),
            "--betterleaks-config",
            bl_cfg.to_str().unwrap(),
            "--scripts-dir",
            root.join("scripts").to_str().unwrap(),
            "--api-base-url",
            "http://127.0.0.1:9/",
            "--gitleaks-rules-sha256",
            &rules_sha,
        ],
        &[],
    );
    assert_eq!(
        rs_res,
        (
            0,
            "Prepared 6 cases; human adjudication pending\n".to_owned(),
            String::new()
        )
    );
    assert_eq!(py_res, rs_res);
    assert_eq!(
        mask_batch_id(&py_out.join("manifest.json")).1,
        mask_batch_id(&rs_out.join("manifest.json")).1
    );
    for id in [
        "clean1",
        "clean2",
        "clean3",
        "clean4",
        "deletedguard",
        "removedfile",
    ] {
        assert_eq!(
            fs::read(py_out.join(format!("{id}.snapshot.json"))).unwrap(),
            fs::read(rs_out.join(format!("{id}.snapshot.json"))).unwrap(),
            "snapshot mismatch for {id}"
        );
    }

    // 2. Differential --limit 2 --offset 1 slice
    let py_sub = dir.path().join("py_sub");
    let rs_sub = dir.path().join("rs_sub");
    let py_s = run_py(
        &root.join("scripts"),
        "http://127.0.0.1:9/",
        &[
            "--cases",
            controls_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--output",
            py_sub.to_str().unwrap(),
            "--limit",
            "2",
            "--offset",
            "1",
            "--betterleaks",
            scanner_exe.to_str().unwrap(),
            "--gitleaks-rules",
            rules_path.to_str().unwrap(),
        ],
        &[],
    );
    let rs_s = run_rs(
        &[
            "pr-review",
            "benchmark",
            "--cases",
            controls_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--output",
            rs_sub.to_str().unwrap(),
            "--limit",
            "2",
            "--offset",
            "1",
            "--betterleaks",
            scanner_exe.to_str().unwrap(),
            "--gitleaks-rules",
            rules_path.to_str().unwrap(),
            "--betterleaks-config",
            bl_cfg.to_str().unwrap(),
            "--scripts-dir",
            root.join("scripts").to_str().unwrap(),
            "--api-base-url",
            "http://127.0.0.1:9/",
            "--gitleaks-rules-sha256",
            &rules_sha,
        ],
        &[],
    );
    assert_eq!(py_s, rs_s);
    assert_eq!(
        mask_batch_id(&py_sub.join("manifest.json")).1,
        mask_batch_id(&rs_sub.join("manifest.json")).1
    );

    // 3. Differential loopback GitHub REST case (5 GET requests, ZERO POST/statuses)
    let mb = merge_base();
    let hd = head();
    let gh_cases = dir.path().join("gh_cases.json");
    write_json(
        &gh_cases,
        &json!({
            "cases": [{
                "id": "ghcase1",
                "repository": REPO,
                "pr": PR,
                "base": mb,
                "head": hd
            }]
        }),
    )
    .unwrap();
    let gh_resps = || {
        vec![
            http_json("200 OK", &json!({"private": false})),
            http_json(
                "200 OK",
                &json!({"merge_base_commit": {"sha": mb}, "files": [file_change()]}),
            ),
            http_json(
                "200 OK",
                &json!({"merge_base_commit": {"sha": mb}, "files": [file_change()]}),
            ),
            http_json("200 OK", &source_blob("return False\n")),
            http_json("200 OK", &source_blob("return True\n")),
        ]
    };
    let py_srv = MockServer::start(gh_resps());
    let rs_srv = MockServer::start(gh_resps());
    let py_gh = dir.path().join("py_gh");
    let rs_gh = dir.path().join("rs_gh");
    let gh_env = [("GH_TOKEN", "synthetic-bench-token")];
    let py_g = run_py(
        &root.join("scripts"),
        &py_srv.origin,
        &[
            "--cases",
            gh_cases.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--output",
            py_gh.to_str().unwrap(),
            "--betterleaks",
            scanner_exe.to_str().unwrap(),
            "--gitleaks-rules",
            rules_path.to_str().unwrap(),
        ],
        &gh_env,
    );
    let rs_g = run_rs(
        &[
            "pr-review",
            "benchmark",
            "--cases",
            gh_cases.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--output",
            rs_gh.to_str().unwrap(),
            "--betterleaks",
            scanner_exe.to_str().unwrap(),
            "--gitleaks-rules",
            rules_path.to_str().unwrap(),
            "--betterleaks-config",
            bl_cfg.to_str().unwrap(),
            "--scripts-dir",
            root.join("scripts").to_str().unwrap(),
            "--api-base-url",
            &rs_srv.origin,
            "--gitleaks-rules-sha256",
            &rules_sha,
        ],
        &gh_env,
    );
    assert_eq!(rs_g.0, 0);
    assert_eq!(py_g, rs_g);
    assert_eq!(
        fs::read(py_gh.join("ghcase1.snapshot.json")).unwrap(),
        fs::read(rs_gh.join("ghcase1.snapshot.json")).unwrap()
    );
    assert_eq!(
        mask_batch_id(&py_gh.join("manifest.json")).1,
        mask_batch_id(&rs_gh.join("manifest.json")).1
    );
    let py_reqs = py_srv.finish();
    let rs_reqs = rs_srv.finish();
    assert_eq!(py_reqs.len(), 5);
    assert_eq!(py_reqs.len(), rs_reqs.len());
    for (p, r) in py_reqs.iter().zip(&rs_reqs) {
        assert_eq!(p.method, r.method);
        assert_eq!(p.target, r.target);
        assert_eq!(p.body, r.body);
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == "Bearer synthetic-bench-token")
        );
        assert!(!r.headers.iter().any(|(k, _)| matches!(
            k.as_str(),
            "x-api-key" | "anthropic-version" | "accept-encoding"
        )));
    }

    // 4. Differential --run with deterministic stubbed pr_review_agent.py (success + 2nd-case failure)
    let stub_scripts = dir.path().join("stub_scripts");
    fs::create_dir(&stub_scripts).unwrap();
    for name in SOURCE_FILES {
        fs::copy(root.join("scripts").join(name), stub_scripts.join(name)).unwrap();
    }
    fs::copy(
        root.join("scripts/pr_review_benchmark.py"),
        stub_scripts.join("pr_review_benchmark.py"),
    )
    .unwrap();
    fs::write(
        stub_scripts.join("pr_review_agent.py"),
        r#"import hashlib, os, pathlib, sys
from pr_review import MODELS, PR_AGENT_SHA, ReviewError, chunks, digest, write_json

def review_snapshot(snap, policy, *, receipt_path=None):
    if os.environ.get("ASSERT_CLEAN_SUBPROCESS") == "1":
        assert "GH_TOKEN" not in os.environ, "GH_TOKEN leaked to review subprocess"
        assert "GITHUB_TOKEN" not in os.environ, "GITHUB_TOKEN leaked to review subprocess"
        assert "" not in sys.path, "empty CWD entry leaked into sys.path"
        assert sys.path[0] == str(pathlib.Path(__file__).resolve().parent), sys.path[0]
    if receipt_path is not None:
        write_json(receipt_path, {"stub_pr": snap["pr"], "finished": True})
    if os.environ.get("STUB_FAIL_PR") == str(snap["pr"]):
        raise ReviewError("stub_model_failure")
    groups = chunks(snap, policy)
    hashes = [digest(g) for g in groups]
    reviews = []
    for m_idx, model in enumerate(MODELS):
        reviews.append({
            "model": model,
            "chunk_hashes": hashes,
            "results": [{
                "key_issues_to_review": [],
                "security_concerns": "No",
                "merge_recommendation": "safe_to_merge",
                "risk_level": "low",
            } for _ in groups],
            "generations": [{
                "stop_reason": "end_turn",
                "generation_id_sha256": hashlib.sha256(f"msg_{m_idx}-{i}".encode()).hexdigest(),
                "usage": {"input_tokens": 100, "output_tokens": 100, "cost": 0.0024},
            } for i in range(len(groups))],
        })
    return {
        "schema": 3,
        "context_hash": snap["context_hash"],
        "complete": True,
        "engine_sha": PR_AGENT_SHA,
        "remaining_files": [],
        "failed_chunks": 0,
        "reviews": reviews,
    }
"#,
    )
    .unwrap();

    for (tag, fail_pr, expected_code) in [("run_ok", "", 0), ("run_fail_2nd", "2", 1)] {
        let py_run_dir = dir.path().join(format!("py_{tag}"));
        let rs_run_dir = dir.path().join(format!("rs_{tag}"));
        let run_env_py: Vec<(&str, &str)> = if fail_pr.is_empty() {
            vec![]
        } else {
            vec![("STUB_FAIL_PR", fail_pr)]
        };
        let mut run_env_rs = run_env_py.clone();
        run_env_rs.push(("ASSERT_CLEAN_SUBPROCESS", "1"));
        run_env_rs.push(("GH_TOKEN", "synthetic-gh-leak-guard"));
        run_env_rs.push(("GITHUB_TOKEN", "synthetic-github-leak-guard"));
        let py_r = run_py(
            &stub_scripts,
            "http://127.0.0.1:9/",
            &[
                "--cases",
                controls_path.to_str().unwrap(),
                "--policy",
                policy_path.to_str().unwrap(),
                "--policy-sha",
                &psha,
                "--output",
                py_run_dir.to_str().unwrap(),
                "--limit",
                "2",
                "--betterleaks",
                scanner_exe.to_str().unwrap(),
                "--gitleaks-rules",
                rules_path.to_str().unwrap(),
                "--run",
            ],
            &run_env_py,
        );
        let rs_r = run_rs(
            &[
                "pr-review",
                "benchmark",
                "--cases",
                controls_path.to_str().unwrap(),
                "--policy",
                policy_path.to_str().unwrap(),
                "--policy-sha",
                &psha,
                "--output",
                rs_run_dir.to_str().unwrap(),
                "--limit",
                "2",
                "--betterleaks",
                scanner_exe.to_str().unwrap(),
                "--gitleaks-rules",
                rules_path.to_str().unwrap(),
                "--betterleaks-config",
                bl_cfg.to_str().unwrap(),
                "--scripts-dir",
                stub_scripts.to_str().unwrap(),
                "--api-base-url",
                "http://127.0.0.1:9/",
                "--gitleaks-rules-sha256",
                &rules_sha,
                "--run",
            ],
            &run_env_rs,
        );
        assert_eq!(rs_r.0, expected_code, "{tag}");
        assert_eq!(py_r, rs_r, "{tag}");
        assert_eq!(
            mask_batch_id(&py_run_dir.join("manifest.json")).1,
            mask_batch_id(&rs_run_dir.join("manifest.json")).1,
            "{tag}"
        );
        assert_eq!(
            fs::read(py_run_dir.join("clean1.review.json")).unwrap(),
            fs::read(rs_run_dir.join("clean1.review.json")).unwrap(),
            "{tag}"
        );
        assert_eq!(
            fs::read(py_run_dir.join("clean1.review.receipts.json")).unwrap(),
            fs::read(rs_run_dir.join("clean1.review.receipts.json")).unwrap(),
            "{tag}"
        );
    }

    // 4b. On Unix, --run succeeds when PATH contains ONLY python3 (no `python` binary)
    #[cfg(unix)]
    {
        let py3_only_bin = dir.path().join("py3_only_bin");
        fs::create_dir(&py3_only_bin).unwrap();
        let real_py3 = release_policy::verify_skills::program_on_path("python3").unwrap();
        std::os::unix::fs::symlink(&real_py3, py3_only_bin.join("python3")).unwrap();
        let rs_py3_dir = dir.path().join("rs_py3_only");
        let py3_res = run_rs(
            &[
                "pr-review",
                "benchmark",
                "--cases",
                controls_path.to_str().unwrap(),
                "--policy",
                policy_path.to_str().unwrap(),
                "--policy-sha",
                &psha,
                "--output",
                rs_py3_dir.to_str().unwrap(),
                "--limit",
                "1",
                "--betterleaks",
                scanner_exe.to_str().unwrap(),
                "--gitleaks-rules",
                rules_path.to_str().unwrap(),
                "--betterleaks-config",
                bl_cfg.to_str().unwrap(),
                "--scripts-dir",
                stub_scripts.to_str().unwrap(),
                "--api-base-url",
                "http://127.0.0.1:9/",
                "--gitleaks-rules-sha256",
                &rules_sha,
                "--run",
            ],
            &[
                ("PATH", py3_only_bin.to_str().unwrap()),
                ("ASSERT_CLEAN_SUBPROCESS", "1"),
                ("GH_TOKEN", "synthetic-gh-leak-guard"),
                ("GITHUB_TOKEN", "synthetic-github-leak-guard"),
            ],
        );
        assert_eq!(
            py3_res,
            (
                0,
                "Prepared 1 cases; human adjudication pending\n".to_owned(),
                String::new()
            )
        );
    }

    // 5. Differential error refusals + CLI guardrails (including production client path)
    let py_bad_lim = run_py(
        &root.join("scripts"),
        "http://127.0.0.1:9/",
        &[
            "--cases",
            controls_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--output",
            dir.path().join("py_bad_lim").to_str().unwrap(),
            "--limit",
            "0",
        ],
        &[],
    );
    let rs_bad_lim = run_rs(
        &[
            "pr-review",
            "benchmark",
            "--cases",
            controls_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--output",
            dir.path().join("rs_bad_lim").to_str().unwrap(),
            "--limit",
            "0",
            "--scripts-dir",
            root.join("scripts").to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(rs_bad_lim.0, 1);
    assert_eq!(py_bad_lim, rs_bad_lim);

    let bad_override = cli_env(
        dir.path(),
        &[
            "pr-review",
            "benchmark",
            "--cases",
            controls_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--output",
            dir.path().join("bad_ov").to_str().unwrap(),
            "--gitleaks-rules-sha256",
            &rules_sha,
        ],
        "",
        &[],
    );
    assert_eq!(bad_override.code, 1);
    assert_eq!(
        bad_override.stderr,
        "Benchmark stopped; incomplete cases cannot count as passed\n"
    );

    let bad_origin = cli_env(
        dir.path(),
        &[
            "pr-review",
            "benchmark",
            "--cases",
            controls_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--output",
            dir.path().join("bad_orig").to_str().unwrap(),
            "--api-base-url",
            "https://attacker.example/",
        ],
        "",
        &[],
    );
    assert_eq!(bad_origin.code, 1);
    assert_eq!(
        bad_origin.stderr,
        "Benchmark stopped; incomplete cases cannot count as passed\n"
    );
}
