// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit, integration and frozen Python parity tests for `release-policy pr-review`
//! (`capture`, `publish`, `fail`, REST transport, error redaction and Betterleaks scanner).

mod support;

use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use release_policy::common::{sha256, text_bytes};
use release_policy::pr_review::capture::{
    CaptureOptions, capture_disposition, collect, collect_parallel, file_content, identity,
    percent_encode_path, pr_metadata, resolve_event, run_capture, run_capture_parallel,
};
use release_policy::pr_review::gitleaks_v2::translate;
use release_policy::pr_review::http::{HttpClient, percent_decode, validate_api_url};
use release_policy::pr_review::json::{canonical, digest, parse_api_json_bytes};
use release_policy::pr_review::policy::{
    chunks, clear_review, safe_path, validate_generation_receipts, validate_policy,
    validate_review, verify_patch, verify_snapshot,
};
use release_policy::pr_review::publish::{
    PolicyRef, PublishOptions, assess_report, failed_status, html_escape, post_advisory_status,
    publish, render_summary, run_fail, run_publish,
};
use release_policy::pr_review::redact::{
    content_length_ok, decode_json_escapes, read_api_error_reader, sanitise_api_error_bytes,
    sanitise_api_error_reader,
};
use release_policy::pr_review::scan::{
    binary_sniff_padding, resolve_scanner, scan_context, scan_context_with, scan_translated,
    scanned_source,
};
use release_policy::pr_review::{
    ANTHROPIC_API, CONTEXT, COPY_STRETCH_BYTES, DEFAULT_BETTERLEAKS_CONFIG, GITHUB_API,
    GITLEAKS_RULES_SHA256, GITLEAKS_RULES_V2_SHA256, MAX_RESPONSE_BYTES, MODELS, PR_AGENT_SHA,
    ReviewError, check_run_attempt, identity_path, is_full_sha, is_hex64, is_repository, is_run_id,
    read_json, write_json,
};
use serde_json::{Value, json};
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

fn metadata() -> Value {
    json!({
        "number": PR,
        "state": "open",
        "draft": false,
        "changed_files": 1,
        "author_association": "OWNER",
        "head": {"sha": head()},
        "base": {"sha": base(), "repo": {"full_name": REPO, "private": false, "id": 123}},
        "user": {"login": "example"}
    })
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

fn fake_fetch_with(
    pr: Value,
    files: Vec<Value>,
    old: String,
    new_src: String,
) -> impl FnMut(&str) -> Result<Value, ReviewError> {
    let mb = merge_base();
    move |path: &str| {
        if path.contains("/files?") {
            if path.ends_with("page=1") {
                return Ok(Value::Array(files.clone()));
            }
            return Ok(Value::Array(Vec::new()));
        }
        if path.contains("/contents/") {
            let text = if path.ends_with(&mb) { &old } else { &new_src };
            return Ok(source_blob(text));
        }
        if path.contains("/compare/") {
            return Ok(json!({"merge_base_commit": {"sha": mb}}));
        }
        Ok(pr.clone())
    }
}

fn fake_fetch() -> impl FnMut(&str) -> Result<Value, ReviewError> {
    fake_fetch_with(
        metadata(),
        vec![file_change()],
        "return False\n".into(),
        "return True\n".into(),
    )
}

fn sample_snapshot() -> Value {
    let mut fetch = fake_fetch();
    collect(&mut fetch, REPO, PR, &policy_sha(), &load_policy()).unwrap()
}

fn clean_result() -> Value {
    json!({
        "key_issues_to_review": [],
        "security_concerns": "No",
        "merge_recommendation": "safe_to_merge",
        "risk_level": "low"
    })
}

fn sample_finding() -> Value {
    json!({
        "relevant_file": "code.py",
        "issue_header": "[P1] Wrong result",
        "issue_content": "The change returns True for a case requiring False.",
        "start_line": 1,
        "end_line": 1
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

fn rehash_snapshot(snap: &mut Value) {
    let mut without = snap.as_object().unwrap().clone();
    without.shift_remove("context_hash");
    let h = digest(&Value::Object(without)).unwrap();
    snap["context_hash"] = json!(h);
}

fn minimal_from_snapshot(snap: &Value) -> Value {
    json!({
        "repository": snap["repository"],
        "pr": snap["pr"],
        "head": snap["head"],
        "base": snap["base"],
        "snapshot_kind": snap["snapshot_kind"],
        "publication_capability": snap["publication_capability"],
        "caller_repository": snap["caller_repository"],
        "repository_id": snap["repository_id"],
        "caller_repository_id": snap["caller_repository_id"],
    })
}

/// Serialise process-wide environment mutations inside in-process library tests.
fn with_env<T>(vars: &[(&str, Option<&str>)], body: impl FnOnce() -> T) -> T {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved: Vec<(String, Option<std::ffi::OsString>)> = vars
        .iter()
        .map(|(k, v)| {
            let old = std::env::var_os(k);
            // SAFETY: serialised by LOCK across this test binary.
            unsafe {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
            ((*k).to_owned(), old)
        })
        .collect();
    let result = body();
    for (k, old) in saved {
        // SAFETY: as above.
        unsafe {
            match old {
                Some(val) => std::env::set_var(&k, val),
                None => std::env::remove_var(&k),
            }
        }
    }
    result
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct MockServer {
    origin: String,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start(responses: Vec<Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}/", listener.local_addr().unwrap());
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&recorded);
        let mut queue = VecDeque::from(responses);
        let handle = thread::spawn(move || {
            while let Some(wire) = queue.pop_front() {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let mut parts = first.trim_end().split(' ');
                let method = parts.next().unwrap_or("").to_owned();
                let target = parts.next().unwrap_or("").to_owned();
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_owned();
                        if key == "content-length" {
                            content_len = val.parse().unwrap_or(0);
                        }
                        headers.push((key, val));
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut body).unwrap();
                }
                rec_clone.lock().unwrap().push(RecordedRequest {
                    method,
                    target,
                    headers,
                    body,
                });
                let _ = stream.write_all(&wire);
                let _ = stream.flush();
            }
        });
        Self {
            origin,
            recorded,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> Vec<RecordedRequest> {
        if let Some(h) = self.handle.take() {
            h.join().unwrap();
        }
        self.recorded.lock().unwrap().clone()
    }
}

fn http_response(status: &str, extra_headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn http_json(status: &str, val: &Value) -> Vec<u8> {
    let body = canonical(val).unwrap();
    http_response(status, "Content-Type: application/json\r\n", &body)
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

/// Write a tiny cross-platform fake scanner executable (Python wrapper via `.cmd` on Windows / `#!/bin/sh` on Unix).
fn make_fake_scanner(dir: &Path, name: &str, script_body: &str) -> PathBuf {
    let py_script = dir.join(format!("{name}.py"));
    fs::write(&py_script, script_body).unwrap();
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

fn make_fake_scanner_with_code(dir: &Path, name: &str, codes: &[i32]) -> (PathBuf, PathBuf) {
    let log = dir.join(format!("{name}.log"));
    let body = format!(
        r#"import json, os, sys
from pathlib import Path
log = Path({log_path:?})
count = len(log.read_text().splitlines()) if log.exists() else 0
data = sys.stdin.buffer.read()
entry = {{"args": sys.argv[1:], "cwd": os.getcwd(), "stdin_len": len(data), "stdin_sha256": __import__("hashlib").sha256(data).hexdigest()}}
with log.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(entry) + "\n")
codes = {codes:?}
sys.exit(codes[count] if count < len(codes) else 0)
"#,
        log_path = log.to_string_lossy().to_string(),
        codes = codes,
    );
    (make_fake_scanner(dir, name, &body), log)
}

#[test]
fn primitives_and_atomic_json_io_boundaries() {
    assert!(is_full_sha(&head()));
    assert!(!is_full_sha(&head().to_uppercase()));
    assert!(!is_full_sha("short"));
    assert!(is_hex64(&"a".repeat(64)));
    assert!(!is_hex64(&"A".repeat(64)));
    assert!(is_repository(REPO));
    assert!(!is_repository("no-slash"));
    assert!(!is_repository("/name"));
    assert!(!is_repository("owner/"));
    assert!(!is_repository("owner/bad/extra"));
    assert!(is_run_id("1"));
    assert!(is_run_id(&"9".repeat(20)));
    assert!(!is_run_id(""));
    assert!(!is_run_id("0"));
    assert!(!is_run_id("01"));
    assert!(!is_run_id(&"1".repeat(21)));
    assert_eq!(
        identity_path(Path::new("evidence/snapshot.json")),
        PathBuf::from("evidence/snapshot.identity.json")
    );
    assert_eq!(percent_encode_path("a/b c~d-e_f.g"), "a/b%20c~d-e_f.g");
    assert_eq!(percent_decode("a%2Eb%2e%ZZ%"), "a.b.%ZZ%");

    let dir = tempdir();
    let file = dir.path().join("ok.json");
    write_json(&file, &json!({"b": 2, "a": 1})).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"{\"a\":1,\"b\":2}\n");
    assert_eq!(read_json(&file).unwrap(), json!({"a": 1, "b": 2}));

    // Write directly to a bare filename in cwd (empty parent -> ".")
    let prev = std::env::current_dir().unwrap();
    std::env::set_current_dir(dir.path()).unwrap();
    write_json(Path::new("bare.json"), &json!({"ok": true})).unwrap();
    std::env::set_current_dir(&prev).unwrap();
    assert!(dir.path().join("bare.json").is_file());

    // Error paths: missing file, invalid UTF-8, invalid JSON, oversized > 12MB, persist onto dir
    assert_eq!(
        read_json(&dir.path().join("missing.json"))
            .unwrap_err()
            .code(),
        "invalid_input_or_runtime"
    );
    let bad_utf8 = dir.path().join("bad_utf8.json");
    fs::write(&bad_utf8, [0x80u8, 0x81]).unwrap();
    assert_eq!(
        read_json(&bad_utf8).unwrap_err().code(),
        "invalid_input_or_runtime"
    );
    let bad_json = dir.path().join("bad.json");
    fs::write(&bad_json, b"{").unwrap();
    assert_eq!(
        read_json(&bad_json).unwrap_err().code(),
        "invalid_input_or_runtime"
    );
    let huge = dir.path().join("huge.json");
    fs::write(&huge, vec![b' '; MAX_RESPONSE_BYTES + 1]).unwrap();
    assert_eq!(read_json(&huge).unwrap_err().code(), "oversized_json");
    let subdir = dir.path().join("existing_dir");
    fs::create_dir(&subdir).unwrap();
    assert_eq!(
        write_json(&subdir, &json!({"x": 1})).unwrap_err().code(),
        "invalid_input_or_runtime"
    );
    assert_eq!(
        write_json(&dir.path().join("no_parent/out.json"), &json!({"x": 1}))
            .unwrap_err()
            .code(),
        "invalid_input_or_runtime"
    );

    // check_run_attempt matrix
    with_env(
        &[
            ("GITHUB_ACTIONS", Some("false")),
            ("GITHUB_RUN_ATTEMPT", None),
        ],
        || {
            assert!(check_run_attempt().is_ok());
        },
    );
    with_env(
        &[
            ("GITHUB_ACTIONS", Some("true")),
            ("GITHUB_RUN_ATTEMPT", Some("1")),
        ],
        || {
            assert!(check_run_attempt().is_ok());
        },
    );
    for attempt in [Some("2"), Some(""), None] {
        with_env(
            &[
                ("GITHUB_ACTIONS", Some("true")),
                ("GITHUB_RUN_ATTEMPT", attempt),
            ],
            || {
                assert_eq!(
                    check_run_attempt().unwrap_err().code(),
                    "workflow_rerun_requires_fresh_dispatch"
                );
            },
        );
    }
}

#[test]
fn policy_paths_patches_snapshots_and_chunks_enforce_exact_contracts() {
    let policy = load_policy();
    validate_policy(&policy).unwrap();
    for (field_name, value, expected) in [
        ("models", json!(["claude"]), "forbidden_model_or_fallback"),
        ("mode", json!("enforce"), "unsupported_policy"),
        ("schema", json!(2), "unsupported_policy"),
        (
            "private_repositories",
            json!(true),
            "private_routes_not_qualified",
        ),
        (
            "max_review_usd",
            json!(null),
            "invalid_budget_or_size_limit",
        ),
        (
            "max_review_usd",
            serde_json::from_str("1e400").unwrap(),
            "invalid_budget_or_size_limit",
        ),
        ("max_review_usd", json!(4), "invalid_budget_or_size_limit"),
        (
            "output_tokens",
            json!(16001),
            "invalid_budget_or_size_limit",
        ),
        ("output_tokens", json!(15999.5), "non_integer_size_limit"),
        ("output_tokens", json!(true), "invalid_budget_or_size_limit"),
        ("max_chunks", json!(1.5), "non_integer_size_limit"),
        ("chunk_bytes", json!(180001), "invalid_budget_or_size_limit"),
        (
            "chunk_bytes",
            json!(180000.5),
            "invalid_budget_or_size_limit",
        ),
        ("chunk_bytes", json!(179999.5), "non_integer_size_limit"),
        (
            "instructions",
            json!("x".repeat(8001)),
            "invalid_review_instructions",
        ),
        ("prices", json!([]), "invalid_price_ceiling"),
    ] {
        let mut bad = policy.clone();
        bad[field_name] = value;
        assert_eq!(
            validate_policy(&bad).unwrap_err().code(),
            expected,
            "{field_name}"
        );
    }
    for prices in [
        json!({MODELS[0]: policy["prices"][MODELS[0]]}),
        json!({MODELS[0]: policy["prices"][MODELS[0]], MODELS[1]: policy["prices"][MODELS[1]], "claude-haiku-5-5": {"input": 1, "output": 5}}),
        json!({MODELS[0]: [], MODELS[1]: policy["prices"][MODELS[1]]}),
    ] {
        let mut bad = policy.clone();
        bad["prices"] = prices;
        assert_eq!(
            validate_policy(&bad).unwrap_err().code(),
            "invalid_price_ceiling"
        );
    }
    for price in [
        json!({"input": 4}),
        json!({"input": 4, "output": 20, "cache_read": 1}),
        json!({"input": 0, "output": 20}),
        json!({"input": 26, "output": 20}),
        json!({"input": true, "output": 20}),
        json!({"input": "4", "output": 20}),
        json!({"input": 4, "output": serde_json::from_str::<Value>("1e400").unwrap()}),
    ] {
        let mut bad = policy.clone();
        bad["prices"][MODELS[0]] = price;
        assert_eq!(
            validate_policy(&bad).unwrap_err().code(),
            "invalid_price_ceiling"
        );
    }

    // safe_path
    safe_path("src/normal.py").unwrap();
    for p in [
        "",
        "/absolute",
        "../outside",
        "a/./b",
        "line\nbreak",
        "a\\b",
        "a\0b",
    ] {
        assert_eq!(
            safe_path(p).unwrap_err().code(),
            "unsafe_file_path",
            "{p:?}"
        );
    }
    for p in [
        "credentials",
        "secrets/key.txt",
        ".env",
        ".env.production",
        ".secrets",
        "private_key.txt",
        "private-key.txt",
        "cert.pem",
        "a.key",
        "a.p12",
        "a.pfx",
        "a.token",
        "a.tokens",
    ] {
        assert_eq!(
            safe_path(p).unwrap_err().code(),
            "secret_path_refused",
            "{p:?}"
        );
    }

    // verify_patch
    verify_patch(
        "a\nb\nc\n",
        "a\nx\nc\n",
        "@@ -1,3 +1,3 @@ function\n a\n-b\n+x\n c\n\\ No newline at end of file",
    )
    .unwrap();
    verify_patch(
        "a\nb\nc\n",
        "x\nb\ny\n",
        "@@ -1 +1 @@\n-a\n+x\n@@ -3 +3 @@\n-c\n+y",
    )
    .unwrap();
    for (before, after, patch, expected) in [
        (
            "old\n",
            "new\n",
            "@@ -1 +1 @@\n-wrong\n+new",
            "patch_source_mismatch",
        ),
        ("old\n", "new\n", "@@ invalid", "invalid_patch_hunk"),
        (
            "old\n",
            "new\n",
            "@@ -99999999999999999999999999 +1 @@",
            "invalid_patch_hunk",
        ),
        (
            "old\n",
            "new\n",
            "@@ -0,1 +1,1 @@\n-old\n+new",
            "patch_source_mismatch",
        ),
        ("old\n", "new\n", "not a hunk", "invalid_patch_line"),
        (
            "old\n",
            "new\n",
            "@@ -1,2 +1 @@\n-old\n+new\n@@ -1 +1 @@",
            "incomplete_patch_hunk",
        ),
        (
            "a\nb\n",
            "z\nx\n",
            "@@ -2 +2 @@\n-b\n+x",
            "patch_source_mismatch",
        ),
        (
            "a\nb\n",
            "x\nz\n",
            "@@ -1 +1 @@\n-a\n+x",
            "patch_source_mismatch",
        ),
        (
            "a\n",
            "b\n",
            "@@ -1 +1 @@\n-a\n+wrong",
            "patch_source_mismatch",
        ),
    ] {
        assert_eq!(
            verify_patch(before, after, patch).unwrap_err().code(),
            expected,
            "{patch}"
        );
    }

    // verify_snapshot
    let snap = sample_snapshot();
    verify_snapshot(&snap, &policy, &policy_sha()).unwrap();
    for (field_name, value, expected) in [
        ("policy_sha", json!(head()), "snapshot_policy_mismatch"),
        ("context_hash", json!("bad"), "snapshot_hash_mismatch"),
        ("head", json!("bad"), "invalid_commit"),
        ("repository", json!("bad"), "invalid_pr"),
        ("files", json!([]), "invalid_snapshot_files"),
        ("scanner_version", json!("none"), "missing_secret_scan"),
    ] {
        let mut bad = snap.clone();
        bad[field_name] = value;
        if field_name != "context_hash" {
            rehash_snapshot(&mut bad);
        }
        assert_eq!(
            verify_snapshot(&bad, &policy, &policy_sha())
                .unwrap_err()
                .code(),
            expected,
            "{field_name}"
        );
    }
    let mut bad_policy = policy.clone();
    bad_policy["chunk_bytes"] = json!(120000);
    assert_eq!(
        verify_snapshot(&snap, &bad_policy, &policy_sha())
            .unwrap_err()
            .code(),
        "snapshot_policy_mismatch"
    );

    // Exact 180,000-byte chunk boundary and multi-group chunking
    let before = "x = \"\\β🙂\"\r\n".repeat(3500);
    let after = format!("y{}", &before[1..]);
    let b0 = before.split("\r\n").next().unwrap();
    let a0 = after.split("\r\n").next().unwrap();
    let patch = format!("@@ -1 +1 @@\n-{b0}\n+{a0}");
    let mut fc = file_change();
    fc["patch"] = json!(patch);
    let mut f = fake_fetch_with(metadata(), vec![fc], before.clone(), after.clone());
    let big_snap = collect(&mut f, REPO, PR, &policy_sha(), &policy).unwrap();
    let size = canonical(&big_snap["files"]).unwrap().len();
    assert!(size > 120_000 && size <= 180_000);
    let groups = chunks(&big_snap, &policy).unwrap();
    assert_eq!(groups, vec![big_snap["files"].as_array().unwrap().clone()]);
    let mut tight = policy.clone();
    tight["chunk_bytes"] = json!(size - 1);
    assert_eq!(
        chunks(&big_snap, &tight).unwrap_err().code(),
        "file_exceeds_context_budget"
    );

    let mut multi = snap.clone();
    let f0 = snap["files"][0].clone();
    multi["files"] = json!([f0.clone(), f0.clone(), f0]);
    let mut small_budget = policy.clone();
    small_budget["chunk_bytes"] = json!(canonical(&json!([snap["files"][0]])).unwrap().len() + 1);
    assert_eq!(chunks(&multi, &small_budget).unwrap().len(), 3);
    assert_eq!(chunks(&multi, &policy).unwrap().len(), 1);
    small_budget["max_chunks"] = json!(2);
    assert_eq!(
        chunks(&multi, &small_budget).unwrap_err().code(),
        "review_exceeds_chunk_budget"
    );
}

#[test]
fn review_validation_location_bounds_and_generation_receipts() {
    let snap = sample_snapshot();
    let group = snap["files"].as_array().unwrap();
    let clean = clean_result();
    validate_review(&clean, group).unwrap();
    assert!(clear_review(&clean));

    assert_eq!(
        validate_review(&json!([]), group).unwrap_err().code(),
        "invalid_review_schema"
    );
    for (k, v, expected) in [
        ("extra", json!("field"), "invalid_review_schema"),
        ("key_issues_to_review", json!("none"), "invalid_findings"),
        ("security_concerns", json!(""), "missing_security_result"),
        (
            "merge_recommendation",
            json!("approved"),
            "invalid_recommendation",
        ),
        ("risk_level", json!("unknown"), "invalid_recommendation"),
    ] {
        let mut bad = clean.clone();
        bad[k] = v;
        assert_eq!(validate_review(&bad, group).unwrap_err().code(), expected);
    }

    let mut with_finding = clean.clone();
    with_finding["key_issues_to_review"] = json!([sample_finding()]);
    validate_review(&with_finding, group).unwrap();
    assert!(!clear_review(&with_finding));

    for bad_issue in [
        json!([]),
        json!({ "relevant_file": "other.py", "issue_header": "[P1] x", "issue_content": "y", "start_line": 1, "end_line": 1 }),
        json!({ "relevant_file": "code.py", "issue_header": "[P1] x", "issue_content": "y", "start_line": true, "end_line": 1 }),
        json!({ "relevant_file": "code.py", "issue_header": "[P1] x", "issue_content": "y", "start_line": 1, "end_line": 100 }),
        json!({ "relevant_file": "code.py", "issue_header": "Good job", "issue_content": "y", "start_line": 1, "end_line": 1 }),
        json!({ "relevant_file": "code.py", "issue_header": "[P1] x", "issue_content": "", "start_line": 1, "end_line": 1 }),
        json!({ "relevant_file": "code.py", "issue_header": "[P1] x", "issue_content": "y", "start_line": 1, "end_line": 1, "extra": 1 }),
    ] {
        let mut bad = clean.clone();
        bad["key_issues_to_review"] = json!([bad_issue]);
        assert!(validate_review(&bad, group).is_err());
    }

    // Removed file uses `before` line bounds; modified file uses `after` line bounds.
    let removed_group = vec![json!({
        "path": "control.py",
        "old_path": "control.py",
        "status": "removed",
        "patch": "",
        "before": "l1\nl2\nl3\nl4\nl5\n",
        "after": ""
    })];
    let mut rem_res = clean.clone();
    rem_res["key_issues_to_review"] = json!([{
        "relevant_file": "control.py",
        "issue_header": "[P2] Removed",
        "issue_content": "Check before bounds.",
        "start_line": 5,
        "end_line": 5
    }]);
    validate_review(&rem_res, &removed_group).unwrap();
    rem_res["key_issues_to_review"][0]["end_line"] = json!(6);
    assert_eq!(
        validate_review(&rem_res, &removed_group)
            .unwrap_err()
            .code(),
        "invalid_finding_location"
    );

    // clear_review false cases
    for (k, v) in [
        ("security_concerns", json!("Concern")),
        ("merge_recommendation", json!("merge_with_caution")),
        ("risk_level", json!("medium")),
    ] {
        let mut r = clean.clone();
        r[k] = v;
        assert!(!clear_review(&r));
    }

    // validate_generation_receipts
    let report = model_report(&snap);
    validate_generation_receipts(&report).unwrap();
    let mut bad_schema = report.clone();
    bad_schema["schema"] = json!(1);
    assert_eq!(
        validate_generation_receipts(&bad_schema)
            .unwrap_err()
            .code(),
        "unsupported_public_report_schema"
    );
    let mut extra_root = report.clone();
    extra_root["generation_id"] = json!("msg_private");
    assert_eq!(
        validate_generation_receipts(&extra_root)
            .unwrap_err()
            .code(),
        "unexpected_public_report_fields"
    );
    let mut non_obj_entry = report.clone();
    non_obj_entry["reviews"][0] = json!([]);
    assert_eq!(
        validate_generation_receipts(&non_obj_entry)
            .unwrap_err()
            .code(),
        "unexpected_public_review_fields"
    );
    let mut non_obj_gen = report.clone();
    non_obj_gen["reviews"][0]["generations"][0] = json!([]);
    assert_eq!(
        validate_generation_receipts(&non_obj_gen)
            .unwrap_err()
            .code(),
        "incomplete_generation_receipt"
    );
    let mut bad_stop = report.clone();
    bad_stop["reviews"][0]["generations"][0]["stop_reason"] = json!("max_tokens");
    assert_eq!(
        validate_generation_receipts(&bad_stop).unwrap_err().code(),
        "incomplete_generation_receipt"
    );
    let mut non_obj_usage = report.clone();
    non_obj_usage["reviews"][0]["generations"][0]["usage"] = json!([]);
    assert_eq!(
        validate_generation_receipts(&non_obj_usage)
            .unwrap_err()
            .code(),
        "invalid_generation_usage"
    );
    for (k, v) in [
        ("input_tokens", json!(true)),
        ("output_tokens", json!(0)),
        ("cost", json!(-1)),
        ("cost", json!("0")),
        ("extra", json!(1)),
    ] {
        let mut bad = report.clone();
        bad["reviews"][0]["generations"][0]["usage"][k] = v;
        assert_eq!(
            validate_generation_receipts(&bad).unwrap_err().code(),
            "invalid_generation_usage"
        );
    }
}

#[test]
fn capture_collect_event_resolution_and_file_content() {
    let policy = load_policy();

    // pr_metadata rejections
    for mut pr in [metadata(), metadata(), metadata(), metadata(), metadata()] {
        let _ = pr.as_object_mut();
    }
    let mut draft_pr = metadata();
    draft_pr["draft"] = json!(true);
    let mut closed_pr = metadata();
    closed_pr["state"] = json!("closed");
    let mut bad_sha = metadata();
    bad_sha["head"]["sha"] = json!("bad");
    let mut wrong_repo = metadata();
    wrong_repo["base"]["repo"]["full_name"] = json!("other/repo");
    let mut private_repo = metadata();
    private_repo["base"]["repo"]["private"] = json!(true);
    for (pr, expected) in [
        (draft_pr, "pr_not_ready"),
        (closed_pr, "pr_not_ready"),
        (bad_sha, "invalid_commit"),
        (wrong_repo, "wrong_repository"),
        (private_repo, "private_routes_not_qualified"),
    ] {
        assert_eq!(
            pr_metadata(&mut |_| Ok(pr.clone()), REPO, PR, false)
                .unwrap_err()
                .code(),
            expected
        );
    }
    assert_eq!(
        pr_metadata(&mut fake_fetch(), "../bad", PR, false)
            .unwrap_err()
            .code(),
        "wrong_repository"
    );
    assert_eq!(
        pr_metadata(&mut fake_fetch(), "no-slash", PR, false)
            .unwrap_err()
            .code(),
        "invalid_pr"
    );
    assert_eq!(
        pr_metadata(&mut fake_fetch(), REPO, 0, false)
            .unwrap_err()
            .code(),
        "invalid_pr"
    );

    // resolve_event: pull_request_target, workflow_dispatch, workflow_run, closed
    assert_eq!(
        resolve_event(
            &json!({"number": PR}),
            "pull_request_target",
            REPO,
            &mut fake_fetch(),
            false
        )
        .unwrap(),
        PR
    );
    assert_eq!(
        resolve_event(
            &json!({"number": true}),
            "pull_request_target",
            REPO,
            &mut fake_fetch(),
            false
        )
        .unwrap_err()
        .code(),
        "invalid_pr"
    );
    let mut upper_user = metadata();
    upper_user["user"]["login"] = json!("EXAMPLE");
    assert_eq!(
        resolve_event(
            &json!({"number": PR}),
            "pull_request_target",
            REPO,
            &mut fake_fetch_with(upper_user, vec![file_change()], "a\n".into(), "b\n".into()),
            false
        )
        .unwrap(),
        PR
    );
    let mut outsider = metadata();
    outsider["user"]["login"] = json!("outside");
    assert_eq!(
        resolve_event(
            &json!({"number": PR}),
            "pull_request_target",
            REPO,
            &mut fake_fetch_with(
                outsider.clone(),
                vec![file_change()],
                "a\n".into(),
                "b\n".into()
            ),
            false
        )
        .unwrap_err()
        .code(),
        "external_author_requires_manual_dispatch"
    );
    assert_eq!(
        resolve_event(
            &json!({"inputs": {"pr-number": PR.to_string()}}),
            "workflow_dispatch",
            REPO,
            &mut fake_fetch_with(outsider, vec![file_change()], "a\n".into(), "b\n".into()),
            false
        )
        .unwrap(),
        PR
    );
    assert_eq!(
        resolve_event(
            &json!({"inputs": {"pr-number": PR}}),
            "workflow_dispatch",
            REPO,
            &mut fake_fetch(),
            false
        )
        .unwrap(),
        PR
    );

    let mut bot = metadata();
    bot["user"]["login"] = json!("dependabot[bot]");
    assert_eq!(
        resolve_event(
            &json!({"number": PR}),
            "pull_request_target",
            REPO,
            &mut |_| Ok(bot.clone()),
            false
        )
        .unwrap_err()
        .code(),
        "dependabot_requires_bridge"
    );

    let run = json!({
        "event": "pull_request",
        "conclusion": "success",
        "head_sha": head(),
        "path": ".github/workflows/pr-review-trigger.yml",
        "run_attempt": 1,
        "pull_requests": [{"number": PR}]
    });
    let wf_event = json!({"workflow_run": {"id": 123}});
    for wf_path in [
        ".github/workflows/pr-review-trigger.yml".to_owned(),
        ".github/workflows/pr-review-trigger.yml@main".to_owned(),
        format!(".github/workflows/pr-review-trigger.yml@{}", head()),
    ] {
        let mut r = run.clone();
        r["path"] = json!(wf_path);
        let mut bridge = |p: &str| {
            Ok(if p.contains("/actions/runs/") {
                r.clone()
            } else {
                bot.clone()
            })
        };
        assert_eq!(
            resolve_event(&wf_event, "workflow_run", REPO, &mut bridge, false).unwrap(),
            PR
        );
    }
    for (mut_field, mut_val, expected) in [
        (
            "path",
            json!(".github/workflows/pr-review-trigger.yml@"),
            "untrusted_trigger_run",
        ),
        (
            "path",
            json!(".github/workflows/pr-review-trigger.yml.evil@main"),
            "untrusted_trigger_run",
        ),
        ("path", json!("evil.yml"), "untrusted_trigger_run"),
        ("head_sha", json!("bad"), "invalid_trigger_commit"),
        ("pull_requests", json!([]), "ambiguous_trigger_prs"),
        (
            "pull_requests",
            json!([{"number": PR}, {"number": PR}]),
            "ambiguous_trigger_prs",
        ),
        ("pull_requests", json!(null), "ambiguous_trigger_prs"),
        ("run_attempt", json!(2), "trigger_rerun_refused"),
        ("run_attempt", json!(null), "trigger_rerun_refused"),
        ("run_attempt", json!("1"), "trigger_rerun_refused"),
        ("pull_requests", json!([{"number": true}]), "invalid_pr"),
    ] {
        let mut r = run.clone();
        r[mut_field] = mut_val;
        assert_eq!(
            resolve_event(
                &wf_event,
                "workflow_run",
                REPO,
                &mut |_| Ok(r.clone()),
                false
            )
            .unwrap_err()
            .code(),
            expected
        );
    }
    assert_eq!(
        resolve_event(
            &wf_event,
            "workflow_run",
            REPO,
            &mut |p| Ok(if p.contains("/actions/") {
                run.clone()
            } else {
                metadata()
            }),
            false
        )
        .unwrap_err()
        .code(),
        "stale_or_non_dependabot_trigger"
    );
    assert_eq!(
        resolve_event(&wf_event, "push", REPO, &mut fake_fetch(), false)
            .unwrap_err()
            .code(),
        "unsupported_trigger"
    );
    assert_eq!(
        resolve_event(
            &json!({"workflow_run": {"id": 0}}),
            "workflow_run",
            REPO,
            &mut fake_fetch(),
            false
        )
        .unwrap_err()
        .code(),
        "invalid_trigger_run"
    );

    // file_content
    let mut with_nl = source_blob("hello");
    with_nl["content"] = json!(format!("{}\n", with_nl["content"].as_str().unwrap()));
    assert_eq!(
        file_content(&mut |_| Ok(with_nl.clone()), REPO, "normal.py", &head()).unwrap(),
        "hello"
    );
    for (bad, expected) in [
        (
            json!({"type": "symlink", "encoding": "base64", "size": 1, "content": "eA=="}),
            "unreadable_file",
        ),
        (
            json!({"type": "file", "encoding": "none", "size": 1, "content": "eA=="}),
            "unreadable_file",
        ),
        (
            json!({"type": "file", "encoding": "base64", "size": 1000001, "content": "eA=="}),
            "unreadable_file",
        ),
        (
            json!({"type": "file", "encoding": "base64", "size": 2, "content": "eA=="}),
            "incomplete_or_binary_file",
        ),
        (source_blob("\0"), "incomplete_or_binary_file"),
        (
            json!({"type": "file", "encoding": "base64", "size": 1, "content": "!!!"}),
            "invalid_input_or_runtime",
        ),
        (
            json!({"type": "file", "encoding": "base64", "size": 1, "content": encode_base64(&[0xFF])}),
            "invalid_input_or_runtime",
        ),
    ] {
        assert_eq!(
            file_content(&mut |_| Ok(bad.clone()), REPO, "normal.py", &head())
                .unwrap_err()
                .code(),
            expected
        );
    }

    // collect edge cases: added/removed/renamed, ---old/+++new, pagination, failures
    let added = json!({"filename": "a.py", "status": "added", "additions": 1, "deletions": 0, "patch": "@@ -0,0 +1 @@\n+return True"});
    let removed = json!({"filename": "r.py", "status": "removed", "additions": 0, "deletions": 1, "patch": "@@ -1 +0,0 @@\n-return False"});
    let renamed = json!({"filename": "n.py", "previous_filename": "old.py", "status": "renamed", "additions": 0, "deletions": 0});
    for fc in [added, removed, renamed] {
        let is_ren = fc["status"] == "renamed";
        let mut f = fake_fetch_with(
            metadata(),
            vec![fc.clone()],
            "return False\n".into(),
            if is_ren {
                "return False\n"
            } else {
                "return True\n"
            }
            .into(),
        );
        let s = collect(&mut f, REPO, PR, &policy_sha(), &policy).unwrap();
        assert_eq!(s["files"][0]["status"], fc["status"]);
    }
    // Changed lines starting with '+'/'-' counted once
    let mut plus_fc = file_change();
    plus_fc["patch"] = json!("@@ -1 +1 @@\n---old\n+++new");
    collect(
        &mut fake_fetch_with(
            metadata(),
            vec![plus_fc],
            "--old\n".into(),
            "++new\n".into(),
        ),
        REPO,
        PR,
        &policy_sha(),
        &policy,
    )
    .unwrap();

    // Pagination (100 files across page 1 + empty page 2)
    let files100: Vec<Value> = (0..100)
        .map(|i| {
            let mut fc = file_change();
            fc["filename"] = json!(format!("f{i}.py"));
            fc
        })
        .collect();
    let mut pr100 = metadata();
    pr100["changed_files"] = json!(100);
    let snap100 = collect(
        &mut fake_fetch_with(
            pr100,
            files100,
            "return False\n".into(),
            "return True\n".into(),
        ),
        REPO,
        PR,
        &policy_sha(),
        &policy,
    )
    .unwrap();
    assert_eq!(snap100["files"].as_array().unwrap().len(), 100);

    // Collect error branches
    assert_eq!(
        collect(&mut fake_fetch(), REPO, PR, "short", &policy)
            .unwrap_err()
            .code(),
        "invalid_policy_commit"
    );
    let mut pr_over = metadata();
    pr_over["changed_files"] = json!(3001);
    assert_eq!(
        collect(
            &mut fake_fetch_with(pr_over, vec![], "".into(), "".into()),
            REPO,
            PR,
            &policy_sha(),
            &policy
        )
        .unwrap_err()
        .code(),
        "unsupported_file_count"
    );
    assert_eq!(
        collect(
            &mut |p| Ok(if p.contains("/files?") {
                json!({})
            } else {
                metadata()
            }),
            REPO,
            PR,
            &policy_sha(),
            &policy
        )
        .unwrap_err()
        .code(),
        "invalid_files_page"
    );
    let mut pr2 = metadata();
    pr2["changed_files"] = json!(2);
    assert_eq!(
        collect(
            &mut fake_fetch_with(pr2.clone(), vec![file_change()], "".into(), "".into()),
            REPO,
            PR,
            &policy_sha(),
            &policy
        )
        .unwrap_err()
        .code(),
        "incomplete_files_listing"
    );
    let mut bad_prev = file_change();
    bad_prev["previous_filename"] = json!(null);
    assert_eq!(
        collect(
            &mut fake_fetch_with(metadata(), vec![bad_prev], "".into(), "".into()),
            REPO,
            PR,
            &policy_sha(),
            &policy
        )
        .unwrap_err()
        .code(),
        "unsafe_file_path"
    );
    let mut bad_status = file_change();
    bad_status["status"] = json!("copied");
    assert_eq!(
        collect(
            &mut fake_fetch_with(metadata(), vec![bad_status], "".into(), "".into()),
            REPO,
            PR,
            &policy_sha(),
            &policy
        )
        .unwrap_err()
        .code(),
        "unsupported_file_change"
    );
    let mut null_patch = file_change();
    null_patch["patch"] = json!(null);
    assert_eq!(
        collect(
            &mut fake_fetch_with(metadata(), vec![null_patch], "".into(), "".into()),
            REPO,
            PR,
            &policy_sha(),
            &policy
        )
        .unwrap_err()
        .code(),
        "invalid_patch"
    );
    let mut empty_patch = file_change();
    empty_patch["patch"] = json!("");
    assert_eq!(
        collect(
            &mut fake_fetch_with(metadata(), vec![empty_patch.clone()], "".into(), "".into()),
            REPO,
            PR,
            &policy_sha(),
            &policy
        )
        .unwrap_err()
        .code(),
        "missing_or_truncated_patch"
    );
    empty_patch["additions"] = json!(0);
    empty_patch["deletions"] = json!(0);
    assert_eq!(
        collect(
            &mut fake_fetch_with(metadata(), vec![empty_patch], "".into(), "".into()),
            REPO,
            PR,
            &policy_sha(),
            &policy
        )
        .unwrap_err()
        .code(),
        "unreviewable_non_text_change"
    );
    assert_eq!(
        collect(
            &mut |p| {
                if p.contains("/compare/") {
                    Ok(json!({"merge_base_commit": {"sha": "bad"}}))
                } else {
                    fake_fetch()(p)
                }
            },
            REPO,
            PR,
            &policy_sha(),
            &policy
        )
        .unwrap_err()
        .code(),
        "invalid_merge_base"
    );
    let mut calls = 0;
    let mut moving = |p: &str| {
        if p == format!("repos/{REPO}/pulls/{PR}") {
            calls += 1;
            let mut pr = metadata();
            if calls > 1 {
                pr["head"]["sha"] = json!(sha_of('e'));
            }
            return Ok(pr);
        }
        fake_fetch()(p)
    };
    assert_eq!(
        collect(&mut moving, REPO, PR, &policy_sha(), &policy)
            .unwrap_err()
            .code(),
        "revision_changed_during_capture"
    );
    // Secret file checked BEFORE /contents/ fetch
    let mut fetched_contents = false;
    let mut secret_fc = file_change();
    secret_fc["filename"] = json!(".env");
    let mut inner = fake_fetch_with(metadata(), vec![secret_fc], "".into(), "".into());
    let mut spy = |p: &str| {
        if p.contains("/contents/") {
            fetched_contents = true;
        }
        inner(p)
    };
    assert_eq!(
        collect(&mut spy, REPO, PR, &policy_sha(), &policy)
            .unwrap_err()
            .code(),
        "secret_path_refused"
    );
    assert!(!fetched_contents);
    assert_eq!(
        identity(REPO, PR, &metadata()).unwrap()["head"],
        json!(head())
    );
}

#[test]
fn run_capture_disposition_publish_fail_and_actions_status_guards() {
    let dir = tempdir();
    let policy_path = dir.path().join("policy.json");
    let snap_path = dir.path().join("snapshot.json");
    let report_path = dir.path().join("review.json");
    let output_path = dir.path().join("output");
    let summary_path = dir.path().join("summary");
    write_json(&policy_path, &load_policy()).unwrap();

    // capture_disposition invalid value & without env vars
    assert_eq!(
        capture_disposition("closed\npass=true").unwrap_err().code(),
        "invalid_capture_disposition"
    );
    with_env(
        &[("GITHUB_OUTPUT", None), ("GITHUB_STEP_SUMMARY", None)],
        || {
            capture_disposition("closed_before_admission").unwrap();
        },
    );

    // Closed PR capture: no snapshot, no identity, no status POST, fixed disposition
    let mut closed_pr = metadata();
    closed_pr["state"] = json!("closed");
    let mut posted = Vec::new();
    let mut scanned = 0usize;
    with_env(
        &[
            ("GITHUB_ACTIONS", Some("false")),
            ("GITHUB_RUN_ATTEMPT", Some("1")),
            ("GITHUB_OUTPUT", Some(output_path.to_str().unwrap())),
            ("GITHUB_STEP_SUMMARY", Some(summary_path.to_str().unwrap())),
        ],
        || {
            let opts = CaptureOptions {
                policy_path: &policy_path,
                policy_sha: &policy_sha(),
                snapshot_path: &snap_path,
                repo: REPO,
                pr: Some(PR),
                betterleaks: "betterleaks",
                gitleaks_rules: Path::new("gitleaks.toml"),
                betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
                publish_pending: true,
            };
            run_capture(
                &opts,
                &mut fake_fetch_with(closed_pr.clone(), vec![], "".into(), "".into()),
                &mut |p, v| {
                    posted.push((p.to_owned(), v.clone()));
                    Ok(json!({}))
                },
                &mut |_, _, _, _| {
                    scanned += 1;
                    Ok(())
                },
            )
            .unwrap();
        },
    );
    assert!(posted.is_empty());
    assert_eq!(scanned, 0);
    assert!(!snap_path.exists());
    assert!(!identity_path(&snap_path).exists());
    assert_eq!(
        fs::read_to_string(&output_path)
            .unwrap()
            .replace("\r\n", "\n"),
        "capture_disposition=closed_before_admission\n"
    );
    assert!(
        fs::read_to_string(&summary_path)
            .unwrap()
            .contains("No verdict")
    );

    // Closed PR with id=0 fails closed
    let mut bad_id_pr = closed_pr.clone();
    bad_id_pr["base"]["repo"]["id"] = json!(0);
    with_env(
        &[
            ("GITHUB_ACTIONS", Some("false")),
            ("GITHUB_RUN_ATTEMPT", Some("1")),
        ],
        || {
            let opts = CaptureOptions {
                policy_path: &policy_path,
                policy_sha: &policy_sha(),
                snapshot_path: &snap_path,
                repo: REPO,
                pr: Some(PR),
                betterleaks: "betterleaks",
                gitleaks_rules: Path::new("gitleaks.toml"),
                betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
                publish_pending: false,
            };
            assert_eq!(
                run_capture(
                    &opts,
                    &mut fake_fetch_with(bad_id_pr, vec![], "".into(), "".into()),
                    &mut |_, _| Ok(json!({})),
                    &mut |_, _, _, _| Ok(()),
                )
                .unwrap_err()
                .code(),
                "invalid_repository_id"
            );
        },
    );

    // Revision changed before capture (initial pr_metadata returns HEAD, collect sees NEW_HEAD)
    let mut pr_calls = 0;
    let new_head = sha_of('e');
    let mut shifting_fetch = |p: &str| {
        if p == format!("repos/{REPO}/pulls/{PR}") {
            pr_calls += 1;
            let mut pr = metadata();
            if pr_calls >= 2 {
                pr["head"]["sha"] = json!(new_head);
            }
            return Ok(pr);
        }
        fake_fetch()(p)
    };
    with_env(
        &[
            ("GITHUB_ACTIONS", Some("false")),
            ("GITHUB_RUN_ATTEMPT", Some("1")),
        ],
        || {
            let opts = CaptureOptions {
                policy_path: &policy_path,
                policy_sha: &policy_sha(),
                snapshot_path: &snap_path,
                repo: REPO,
                pr: Some(PR),
                betterleaks: "betterleaks",
                gitleaks_rules: Path::new("gitleaks.toml"),
                betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
                publish_pending: false,
            };
            assert_eq!(
                run_capture(
                    &opts,
                    &mut shifting_fetch,
                    &mut |_, _| Ok(json!({})),
                    &mut |_, _, _, _| Ok(()),
                )
                .unwrap_err()
                .code(),
                "revision_changed_before_capture"
            );
        },
    );

    // Open capture via GITHUB_EVENT_PATH/GITHUB_EVENT_NAME + publish-pending + Actions target_url
    let event_path = dir.path().join("event.json");
    write_json(
        &event_path,
        &json!({"inputs": {"pr-number": PR.to_string()}}),
    )
    .unwrap();
    let _ = fs::remove_file(&output_path);
    let _ = fs::remove_file(&summary_path);
    let mut writes = Vec::new();
    with_env(
        &[
            ("GITHUB_ACTIONS", Some("true")),
            ("GITHUB_SERVER_URL", Some("https://github.com")),
            ("GITHUB_REPOSITORY", Some(REPO)),
            ("GITHUB_REPOSITORY_ID", Some("123")),
            ("GITHUB_RUN_ID", Some("456")),
            ("GITHUB_RUN_ATTEMPT", Some("1")),
            ("GITHUB_EVENT_PATH", Some(event_path.to_str().unwrap())),
            ("GITHUB_EVENT_NAME", Some("workflow_dispatch")),
            ("GITHUB_OUTPUT", Some(output_path.to_str().unwrap())),
            ("GITHUB_STEP_SUMMARY", Some(summary_path.to_str().unwrap())),
        ],
        || {
            let opts = CaptureOptions {
                policy_path: &policy_path,
                policy_sha: &policy_sha(),
                snapshot_path: &snap_path,
                repo: REPO,
                pr: None,
                betterleaks: "betterleaks",
                gitleaks_rules: Path::new("gitleaks.toml"),
                betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
                publish_pending: true,
            };
            run_capture(
                &opts,
                &mut fake_fetch(),
                &mut |p, v| {
                    writes.push((p.to_owned(), v.clone()));
                    Ok(json!({}))
                },
                &mut |_, _, _, _| Ok(()),
            )
            .unwrap();
            let snap = read_json(&snap_path).unwrap();
            let rep = model_report(&snap);
            write_json(&report_path, &rep).unwrap();
            run_publish(
                &PublishOptions {
                    policy_path: &policy_path,
                    policy_sha: &policy_sha(),
                    snapshot_path: &snap_path,
                    report_path: &report_path,
                    jobs_ok: true,
                },
                &mut fake_fetch(),
                &mut |p, v| {
                    writes.push((p.to_owned(), v.clone()));
                    Ok(json!({}))
                },
            )
            .unwrap();
            let mut finding_rep = rep.clone();
            finding_rep["reviews"][0]["results"][0]["key_issues_to_review"] =
                json!([sample_finding()]);
            write_json(&report_path, &finding_rep).unwrap();
            run_publish(
                &PublishOptions {
                    policy_path: &policy_path,
                    policy_sha: &policy_sha(),
                    snapshot_path: &snap_path,
                    report_path: &report_path,
                    jobs_ok: true,
                },
                &mut fake_fetch(),
                &mut |p, v| {
                    writes.push((p.to_owned(), v.clone()));
                    Ok(json!({}))
                },
            )
            .unwrap();
            run_fail(&policy_path, &snap_path, REPO, &mut |p, v| {
                writes.push((p.to_owned(), v.clone()));
                Ok(json!({}))
            })
            .unwrap();
        },
    );
    let expected = [
        ("pending", "Two independent reviews requested"),
        ("success", "Both reviews complete; inspect CI"),
        (
            "failure",
            "Reviews complete; findings or caution require attention",
        ),
        (
            "failure",
            "Review failed or was cancelled; inspect this run",
        ),
    ];
    assert_eq!(writes.len(), 4);
    for ((path, payload), (state, desc)) in writes.iter().zip(expected) {
        assert_eq!(path, &format!("repos/{REPO}/statuses/{}", head()));
        assert_eq!(
            payload,
            &json!({
                "state": state,
                "context": CONTEXT,
                "description": desc,
                "target_url": format!("https://github.com/{REPO}/actions/runs/456/attempts/1"),
            })
        );
    }

    // Invalid Actions context fails before status POST
    let base_actions = [
        ("GITHUB_ACTIONS", Some("true")),
        ("GITHUB_SERVER_URL", Some("https://github.com")),
        ("GITHUB_REPOSITORY", Some(REPO)),
        ("GITHUB_REPOSITORY_ID", Some("123")),
        ("GITHUB_RUN_ID", Some("456")),
        ("GITHUB_RUN_ATTEMPT", Some("1")),
    ];
    for (bad_key, bad_val, expected_err) in [
        (
            "GITHUB_SERVER_URL",
            Some("https://example.com"),
            "invalid_status_run_context",
        ),
        (
            "GITHUB_REPOSITORY",
            Some("other/repo"),
            "invalid_status_run_context",
        ),
        (
            "GITHUB_REPOSITORY_ID",
            Some("124"),
            "invalid_status_run_context",
        ),
        ("GITHUB_RUN_ID", Some("0456"), "invalid_status_run_context"),
        (
            "GITHUB_RUN_ATTEMPT",
            Some("2"),
            "workflow_rerun_requires_fresh_dispatch",
        ),
    ] {
        let mut env = base_actions.to_vec();
        env.push((bad_key, bad_val));
        with_env(&env, || {
            let mut called = false;
            assert_eq!(
                post_advisory_status(REPO, 123, &head(), "pending", &mut |_, _| {
                    called = true;
                    Ok(json!({}))
                })
                .unwrap_err()
                .code(),
                expected_err
            );
            assert!(!called);
        });
    }

    // Invalid status identity/outcome & local omits target_url
    for (repo, repo_id, sha, outcome) in [
        ("invalid", 123, head(), "pending"),
        (REPO, 0, head(), "pending"),
        (REPO, 123, "bad".into(), "pending"),
        (REPO, 123, head(), "unknown"),
    ] {
        assert_eq!(
            post_advisory_status(repo, repo_id, &sha, outcome, &mut |_, _| Ok(json!({})))
                .unwrap_err()
                .code(),
            "invalid_status_identity"
        );
    }
    with_env(&[("GITHUB_ACTIONS", Some("false"))], || {
        let mut sent = Value::Null;
        post_advisory_status(REPO, 123, &head(), "pending", &mut |_, v| {
            sent = v.clone();
            Ok(json!({}))
        })
        .unwrap();
        assert!(sent.get("target_url").is_none());
    });

    // assess_report direct cases, publish capability guards, html_escape, render_summary
    let snap = sample_snapshot();
    let policy = load_policy();
    let rep = model_report(&snap);
    assert_eq!(
        assess_report(&snap, None, &policy, &policy_sha(), &mut fake_fetch(), true).unwrap(),
        "failure"
    );
    assert_eq!(
        assess_report(
            &snap,
            Some(&rep),
            &policy,
            &policy_sha(),
            &mut fake_fetch(),
            false
        )
        .unwrap(),
        "failure"
    );
    for (k, v, expected) in [
        ("complete", json!(false), "incomplete_review_report"),
        ("reviews", json!([]), "missing_independent_review"),
        (
            "remaining_files",
            json!(["omitted.py"]),
            "incomplete_review_report",
        ),
        ("failed_chunks", json!(1), "incomplete_review_report"),
    ] {
        let mut bad = rep.clone();
        bad[k] = v;
        assert_eq!(
            assess_report(
                &snap,
                Some(&bad),
                &policy,
                &policy_sha(),
                &mut fake_fetch(),
                true
            )
            .unwrap_err()
            .code(),
            expected
        );
    }
    let mut bad_model = rep.clone();
    bad_model["reviews"][1]["model"] = json!(MODELS[0]);
    assert_eq!(
        assess_report(
            &snap,
            Some(&bad_model),
            &policy,
            &policy_sha(),
            &mut fake_fetch(),
            true
        )
        .unwrap_err()
        .code(),
        "review_coverage_mismatch"
    );
    let mut dup_gen = rep.clone();
    dup_gen["reviews"][1]["generations"][0]["generation_id_sha256"] =
        dup_gen["reviews"][0]["generations"][0]["generation_id_sha256"].clone();
    assert_eq!(
        assess_report(
            &snap,
            Some(&dup_gen),
            &policy,
            &policy_sha(),
            &mut fake_fetch(),
            true
        )
        .unwrap_err()
        .code(),
        "duplicate_generation_id"
    );
    let mut stale_pr = metadata();
    stale_pr["changed_files"] = json!(2);
    assert_eq!(
        assess_report(
            &snap,
            Some(&rep),
            &policy,
            &policy_sha(),
            &mut fake_fetch_with(stale_pr, vec![], "".into(), "".into()),
            true
        )
        .unwrap_err()
        .code(),
        "stale_review"
    );

    // Capability guards on publish and failed_status
    for (field_name, value) in [
        ("snapshot_kind", json!("central_public_report_v1")),
        ("publication_capability", json!("none")),
        ("caller_repository", json!("other/repo")),
        ("repository_id", json!(0)),
        ("caller_repository_id", json!(999)),
    ] {
        let mut cand = snap.clone();
        cand[field_name] = value;
        assert_eq!(
            publish(
                &cand,
                Some(&rep),
                PolicyRef {
                    policy: &policy,
                    sha: &policy_sha()
                },
                &mut fake_fetch(),
                &mut |_, _| Ok(json!({})),
                true,
                None
            )
            .unwrap_err()
            .code(),
            "status_capability_required"
        );
        assert_eq!(
            failed_status(&cand, REPO, &mut |_, _| Ok(json!({})))
                .unwrap_err()
                .code(),
            "invalid_failure_identity"
        );
    }
    let mut bad_head_min = minimal_from_snapshot(&snap);
    bad_head_min["head"] = json!("invalid");
    assert_eq!(
        failed_status(&bad_head_min, REPO, &mut |_, _| Ok(json!({})))
            .unwrap_err()
            .code(),
        "invalid_failure_identity"
    );

    // run_publish missing report & !jobs_ok, plus publish write/POST failure
    let _ = fs::remove_file(&report_path);
    with_env(
        &[
            ("GITHUB_ACTIONS", Some("false")),
            ("GITHUB_RUN_ATTEMPT", Some("1")),
        ],
        || {
            assert_eq!(
                run_publish(
                    &PublishOptions {
                        policy_path: &policy_path,
                        policy_sha: &policy_sha(),
                        snapshot_path: &snap_path,
                        report_path: &report_path,
                        jobs_ok: true,
                    },
                    &mut fake_fetch(),
                    &mut |_, _| Ok(json!({})),
                )
                .unwrap_err()
                .code(),
                "review_execution_incomplete"
            );

            // publish write failure (missing parent dir) and status POST failure
            let absent_summary = dir.path().join("absent/summary.md");
            assert_eq!(
                publish(
                    &snap,
                    Some(&rep),
                    PolicyRef {
                        policy: &policy,
                        sha: &policy_sha()
                    },
                    &mut fake_fetch(),
                    &mut |_, _| Ok(json!({})),
                    true,
                    Some(&absent_summary),
                )
                .unwrap_err()
                .code(),
                "invalid_input_or_runtime"
            );
            assert_eq!(
                publish(
                    &snap,
                    Some(&rep),
                    PolicyRef {
                        policy: &policy,
                        sha: &policy_sha()
                    },
                    &mut fake_fetch(),
                    &mut |_, _| Err(ReviewError::new("http_500")),
                    true,
                    None,
                )
                .unwrap_err()
                .code(),
                "http_500"
            );
        },
    );

    // html_escape & render_summary
    assert_eq!(html_escape("&<>\"'"), "&amp;&lt;&gt;&quot;&#x27;");
    assert!(
        render_summary(&json!({}))
            .unwrap()
            .contains("## Independent PR review")
    );
    let mut xss_rep = rep;
    xss_rep["reviews"][0]["results"][0]["key_issues_to_review"] = json!([{"relevant_file": "code.py", "issue_header": "[P1] x", "issue_content": "<img src=x>", "start_line": 1, "end_line": 1}]);
    let html_out = render_summary(&xss_rep).unwrap();
    assert!(html_out.contains("&lt;img src=x&gt;"));
    assert!(!html_out.contains("<img"));
}

#[test]
fn http_transport_origin_dot_segments_redirects_limits_and_json_strictness() {
    // Origin and dot-segment rejection before network
    for url in [
        "https://attacker.example/x",
        "https://openrouter.ai/api/v1/key",
        "https://api.anthropic.com/v2/messages",
        "https://api.anthropic.com.attacker.example/v1/",
    ] {
        assert_eq!(
            validate_api_url(url, GITHUB_API, Some(ANTHROPIC_API))
                .unwrap_err()
                .code(),
            "untrusted_api_origin"
        );
    }
    assert!(!validate_api_url(&format!("{GITHUB_API}repos/o/r"), GITHUB_API, None).unwrap());
    assert_eq!(
        validate_api_url(&format!("{ANTHROPIC_API}messages"), GITHUB_API, None)
            .unwrap_err()
            .code(),
        "untrusted_api_origin"
    );
    for path in [
        "repos/../user",
        "repos/owner/./name",
        "repos/%2E%2E/user",
        "repos/%2e/user",
        "repos/owner/..?ref=x",
    ] {
        assert_eq!(
            validate_api_url(
                &format!("{GITHUB_API}{path}"),
                GITHUB_API,
                Some(ANTHROPIC_API),
            )
            .unwrap_err()
            .code(),
            "dot_segment_api_path",
            "{path}"
        );
    }
    assert!(
        HttpClient::loopback(
            "https://api.github.com/",
            "http://127.0.0.1:80/",
            Duration::from_secs(5)
        )
        .is_err()
    );
    assert_eq!(
        HttpClient::loopback(
            "http://127.0.0.1:80/",
            "http://127.0.0.1:80/",
            Duration::from_secs(5)
        )
        .err()
        .unwrap()
        .code(),
        "untrusted_api_origin"
    );
    assert_eq!(
        HttpClient::loopback(
            "http://127.0.0.1:80/v1/",
            "http://127.0.0.1:80/",
            Duration::from_secs(5)
        )
        .err()
        .unwrap()
        .code(),
        "untrusted_api_origin"
    );
    assert_eq!(
        HttpClient::loopback_github("https://api.github.com/", Duration::from_secs(5))
            .err()
            .unwrap()
            .code(),
        "untrusted_api_origin"
    );
    assert_eq!(
        HttpClient::production()
            .request_json("https://attacker.example/x", "k", None, None)
            .unwrap_err()
            .code(),
        "untrusted_api_origin"
    );

    // strict API JSON parsing across all types, duplicates and non-finite constants
    assert_eq!(
        parse_api_json_bytes(b"{\"cost\":0,\"cost\":1}")
            .unwrap_err()
            .code(),
        "duplicate_api_json_key"
    );
    for raw in [
        b"{\"x\":NaN}".as_slice(),
        b"{\"x\":Infinity}",
        b"{\"x\":-Infinity}",
    ] {
        assert_eq!(
            parse_api_json_bytes(raw).unwrap_err().code(),
            "non_finite_api_json_number"
        );
    }
    assert_eq!(
        parse_api_json_bytes(b"{").unwrap_err().code(),
        "api_transport_or_json_error"
    );

    // Live loopback HTTP tests: GET auth/no-auth, POST Anthropic headers, observer, redirect, errors, depth, oversized
    let rich_body = br#"{"a":null,"b":[true,false,1,1e0,1.5,"s",[],{}],"c":{"k":"v"}}"#;
    let depth_128_body = format!("{}1{}", "[".repeat(128), "]".repeat(128)).into_bytes();
    let depth_129_arr = format!("{}{}", "[".repeat(129), "]".repeat(129)).into_bytes();
    let depth_129_obj = format!("{}1{}", "{\"a\":".repeat(129), "}".repeat(129)).into_bytes();
    let depth_4096_arr = format!("{}{}", "[".repeat(4096), "]".repeat(4096)).into_bytes();
    let oversized_exact = vec![b' '; MAX_RESPONSE_BYTES + 1];
    let oversized_over = vec![b' '; MAX_RESPONSE_BYTES + 2];
    let server = MockServer::start(vec![
        http_response("200 OK", "", rich_body),
        http_json("200 OK", &json!({"ok": true})),
        http_json("200 OK", &json!({"ok": "anth"})),
        http_response("302 Found", "Location: https://attacker.example/\r\n", b""),
        http_response(
            "400 Bad Request",
            "",
            b"{\"err\":\"bad fixture-key sk-ant-api03-secret\"}",
        ),
        http_response("429 Too Many Requests", "", b""),
        http_response("200 OK", "", b"{\"cost\":0,\"cost\":1}"),
        http_response("200 OK", "", b"{\"cost\":NaN}"),
        http_response("200 OK", "", &depth_128_body),
        http_response("200 OK", "", &depth_129_arr),
        http_response("200 OK", "", &depth_129_obj),
        http_response("200 OK", "", &depth_4096_arr),
        http_response("200 OK", "", &oversized_exact),
        http_response("200 OK", "", &oversized_over),
        b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\nConnection: close\r\n\r\nshort".to_vec(),
    ]);
    let client = HttpClient::loopback(
        &server.origin,
        &format!("{}v1/", server.origin),
        Duration::from_secs(10),
    )
    .unwrap();

    // 1. GET with Bearer token + observer + rich JSON types (including 1e0 staying float)
    let mut observed = 0usize;
    let val = client
        .request_json(
            &client.github_url("test"),
            "fixture-key",
            None,
            Some(&mut || observed += 1),
        )
        .unwrap();
    assert_eq!(observed, 1);
    assert_eq!(val["b"][3].to_string(), "1.0");
    assert_eq!(val["c"]["k"], "v");

    // 2. GET with empty key via github()
    with_env(&[("GH_TOKEN", Some(""))], || {
        assert_eq!(client.github("anon", None).unwrap(), json!({"ok": true}));
    });

    // 3. POST to Anthropic origin
    let anth_url = format!("{}v1/messages", server.origin);
    assert_eq!(
        client
            .request_json(&anth_url, "anth-key", Some(&json!({"x": 1})), None)
            .unwrap(),
        json!({"ok": "anth"})
    );

    // 4. 302 redirect refused BEFORE observer fires
    assert_eq!(
        client
            .request_json(
                &client.github_url("redir"),
                "k",
                None,
                Some(&mut || observed += 1),
            )
            .unwrap_err()
            .code(),
        "http_redirect_refused"
    );
    assert_eq!(observed, 1);

    // 5. 400 error body redacted & logged to stderr, observer still called
    let mut logged = String::new();
    let err = client
        .request_json_with_stderr(
            &client.github_url("err400"),
            "fixture-key",
            None,
            Some(&mut || observed += 1),
            &mut |line| logged.push_str(line),
        )
        .unwrap_err();
    assert_eq!(err.code(), "http_400");
    assert_eq!(observed, 2);
    assert!(logged.contains("API error body:"));
    assert!(logged.contains("[redacted]"));
    assert!(!logged.contains("fixture-key"));
    assert!(!logged.contains("sk-ant-api03-secret"));

    // 6. 429 empty body produces no stderr line
    logged.clear();
    let err429 = client
        .request_json_with_stderr(&client.github_url("err429"), "k", None, None, &mut |line| {
            logged.push_str(line)
        })
        .unwrap_err();
    assert_eq!(err429.code(), "http_429");
    assert!(logged.is_empty());

    // 7-8. Duplicate key & non-finite number
    assert_eq!(
        client
            .request_json(&client.github_url("dup"), "", None, None)
            .unwrap_err()
            .code(),
        "duplicate_api_json_key"
    );
    assert_eq!(
        client
            .request_json(&client.github_url("nan"), "", None, None)
            .unwrap_err()
            .code(),
        "non_finite_api_json_number"
    );

    // 9. JSON nesting depth limit: 128 allowed, >128 array/object/deep rejected without stack overflow
    assert!(
        client
            .request_json(&client.github_url("depth128"), "", None, None)
            .is_ok()
    );
    for path in ["depth129arr", "depth129obj", "depth4096"] {
        assert_eq!(
            client
                .request_json(&client.github_url(path), "", None, None)
                .unwrap_err()
                .code(),
            "api_transport_or_json_error",
            "{path}"
        );
    }

    // 10-11. Oversized 12,000,001 bytes AND Content-Length: 12,000,002
    assert_eq!(
        client
            .request_json(&client.github_url("big1"), "", None, None)
            .unwrap_err()
            .code(),
        "oversized_api_response"
    );
    assert_eq!(
        client
            .request_json(&client.github_url("big2"), "", None, None)
            .unwrap_err()
            .code(),
        "oversized_api_response"
    );

    // 11. Premature EOF on 200 body -> api_transport_or_json_error
    assert_eq!(
        client
            .request_json(&client.github_url("eof"), "", None, None)
            .unwrap_err()
            .code(),
        "api_transport_or_json_error"
    );

    let reqs = server.finish();
    for req in &reqs {
        assert!(
            !req.headers.iter().any(|(k, _)| k == "accept-encoding"),
            "unexpected accept-encoding on {} {}",
            req.method,
            req.target
        );
    }
    assert!(
        reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer fixture-key")
    );
    assert!(!reqs[1].headers.iter().any(|(k, _)| k == "authorization"));
    assert!(
        reqs[2]
            .headers
            .iter()
            .any(|(k, v)| k == "x-api-key" && v == "anth-key")
    );
    assert!(
        reqs[2]
            .headers
            .iter()
            .any(|(k, v)| k == "anthropic-version" && v == "2026-10-21")
    );

    // Connection refused -> api_transport_or_json_error
    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_origin = format!("http://{}/", closed_listener.local_addr().unwrap());
    drop(closed_listener);
    let dead_client = HttpClient::loopback_github(&dead_origin, Duration::from_secs(2)).unwrap();
    assert_eq!(
        dead_client
            .request_json(&dead_client.github_url("down"), "", None, None)
            .unwrap_err()
            .code(),
        "api_transport_or_json_error"
    );
}

fn assert_error_codes(cases: &[(&str, &[u8], bool, &str)]) {
    let responses: Vec<Vec<u8>> = cases
        .iter()
        .map(|(status, body, _, _)| http_response(status, "", body))
        .collect();
    let server = MockServer::start(responses);
    let client = HttpClient::loopback(
        &server.origin,
        &format!("{}v1/", server.origin),
        Duration::from_secs(10),
    )
    .unwrap();
    let anth_url = format!("{}v1/messages/count_tokens", server.origin);
    for (idx, (_, _, is_anth, expected)) in cases.iter().enumerate() {
        let url = if *is_anth {
            anth_url.clone()
        } else {
            client.github_url("repos/o/r")
        };
        let mut logged = String::new();
        let err = client
            .request_json_with_stderr(&url, "fixture-key", None, None, &mut |line| {
                logged.push_str(line);
            })
            .unwrap_err();
        assert_eq!(err.code(), *expected, "case {idx}");
        assert!(!logged.contains("fixture-key"), "case {idx}");
    }
}

#[test]
fn anthropic_billing_refusal_named_in_failure_code() {
    let credit_low = br#"{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API. Echo fixture-key"}}"#;
    let billing_err =
        br#"{"type":"error","error":{"type":"billing_error","message":"Account suspended"}}"#;
    let truncated_billing = [vec![b' '; 18_000], billing_err.to_vec()].concat();
    assert_error_codes(&[
        (
            "400 Bad Request",
            credit_low,
            true,
            "anthropic_billing_refused",
        ),
        (
            "400 Bad Request",
            billing_err,
            true,
            "anthropic_billing_refused",
        ),
        (
            "402 Payment Required",
            billing_err,
            true,
            "anthropic_billing_refused",
        ),
        (
            "400 Bad Request",
            br#"{"type":"error","error":{"type":"invalid_request_error","message":123}}"#,
            true,
            "http_400",
        ),
        (
            "400 Bad Request",
            br#"{"type":"other","error":{"type":"billing_error"}}"#,
            true,
            "http_400",
        ),
        (
            "400 Bad Request",
            br#"{"type":"error","error":"billing_error"}"#,
            true,
            "http_400",
        ),
        ("400 Bad Request", b"[]", true, "http_400"),
        ("400 Bad Request", b"not-json", true, "http_400"),
        ("400 Bad Request", &truncated_billing, true, "http_400"),
        ("500 Internal Server Error", billing_err, true, "http_500"),
        ("400 Bad Request", credit_low, false, "http_400"),
    ]);
    assert!(
        read_api_error_reader(&mut std::io::Cursor::new(billing_err), &[Some("999")], "").is_none()
    );
}

#[test]
fn error_redaction_escapes_content_length_boundaries_and_workflow_hardening() {
    let make_tok =
        |prefix: &str, tag: &str| format!("{prefix}{tag}{}{}", "0".repeat(12), "9".repeat(12));
    let supplied_non_pattern = format!("{}{}{}", "fixture", "-nonpattern-", "secret0001");
    let supplied_gh = make_tok(&format!("{}{}", "gh", "p_"), "supplied");
    let other_anth = make_tok(&format!("{}{}", "sk", "-ant-"), "api03-echoed");
    let other_gh = make_tok(&format!("{}{}", "github", "_pat_"), "other99");

    // content_length_ok matrix
    assert!(content_length_ok(&[], 42));
    assert!(content_length_ok(&[Some(" 42\t")], 42));
    assert!(!content_length_ok(&[Some("42"), Some("42")], 42));
    assert!(!content_length_ok(&[None], 42));
    for bad in [
        "invalid",
        "-1",
        "+42",
        "0_42",
        "5, 5",
        &"9".repeat(4500),
        "99",
    ] {
        assert!(!content_length_ok(&[Some(bad)], 42), "{bad}");
    }

    // All token families with empty key
    for prefix in [
        format!("{}{}", "sk", "-ant-"),
        format!("{}{}", "gh", "p_"),
        format!("{}{}", "gh", "o_"),
        format!("{}{}", "gh", "u_"),
        format!("{}{}", "gh", "s_"),
        format!("{}{}", "gh", "r_"),
        format!("{}{}", "github", "_pat_"),
        format!(
            "{}{}{}_{}",
            "github",
            "_pat_",
            "11AAAAAAAAAAAAAAAAAAAA",
            "B".repeat(29)
        ),
    ] {
        let tok = make_tok(&prefix, "fam");
        let body = format!("{{\"msg\":\"{tok}\"}}");
        let out = sanitise_api_error_bytes(body.as_bytes(), false, &[], "");
        assert_eq!(out, "{\"msg\":\"[redacted]\"}");
        assert!(!out.contains(&tok));
    }

    // Boundary crossing 4096 chars
    for (key, tok) in [
        (supplied_non_pattern.as_str(), supplied_non_pattern.as_str()),
        ("", other_anth.as_str()),
        ("", other_gh.as_str()),
    ] {
        let mut body = vec![b'x'; 4090];
        body.extend_from_slice(tok.as_bytes());
        body.extend_from_slice(b" trailing");
        let out = sanitise_api_error_bytes(&body, false, &[], key);
        assert!(out.starts_with(&format!("{}[redac", "x".repeat(4090))));
        assert!(out.chars().count() <= 4096);
        assert!(!out.contains(&tok[..6]));
    }

    // Truncated read window with multibyte UTF-8 and JSON escapes
    let mut big = "\u{2603}".repeat(5760).into_bytes();
    big.extend_from_slice(b" gh\\u0070_tail000000000000 ");
    big.extend_from_slice(&[b'z'; 200]);
    let mut cursor = std::io::Cursor::new(big);
    let out = sanitise_api_error_reader(&mut cursor, &[], &supplied_non_pattern);
    assert!(!out.contains("tail000000000000"));
    assert!(!out.contains(&supplied_non_pattern));

    // Failing reader returns ""
    struct BrokenReader;
    impl Read for BrokenReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("socket reset"))
        }
    }
    assert_eq!(
        sanitise_api_error_reader(&mut BrokenReader, &[], &supplied_gh),
        ""
    );

    // Bad Content-Length returns ""
    assert_eq!(
        sanitise_api_error_bytes(b"{\"err\":\"secret\"}", false, &[Some("999")], "secret"),
        ""
    );

    // Overlapping exact-key and pattern matches + self-overlapping key ("aa" in "aaa")
    let inner_gh = make_tok(&format!("{}{}", "gh", "p_"), "inner");
    let outer_pat = format!("{}{}AAA{}{}", "github", "_pat_", inner_gh, "C".repeat(22));
    assert_eq!(
        sanitise_api_error_bytes(
            format!("{{\"err\":\"{outer_pat}\"}}").as_bytes(),
            false,
            &[],
            &inner_gh
        ),
        "{\"err\":\"[redacted]\"}"
    );
    assert_eq!(
        sanitise_api_error_bytes(b"aaa", false, &[], "aa"),
        "[redacted]"
    );
    assert_eq!(
        sanitise_api_error_bytes(b"aaaa", false, &[], "aaa"),
        "[redacted]"
    );
    // Large key (>100 KiB) redacts cleanly without regex size-limit panic
    let huge_key = "k".repeat(200 * 1024);
    let huge_body = format!("prefix {huge_key} suffix");
    assert_eq!(
        sanitise_api_error_bytes(huge_body.as_bytes(), false, &[], &huge_key),
        "prefix [redacted] suffix"
    );
    // Span crossing safe_len when truncated
    let mut trunc_cross = b"ab".repeat(9000);
    trunc_cross.extend_from_slice(b"secret");
    assert!(!sanitise_api_error_bytes(&trunc_cross, true, &[], "secret").contains("secret"));

    // All JSON escape branches: simple escapes, surrogate pair, lone surrogate, invalid escapes, literal \u0074
    let (dec, _) = decode_json_escapes(r#"\"\\\/\b\f\n\r\t\u0041\uD83D\uDE00\uD800\q\u12"#);
    let dec_str: String = dec.into_iter().collect();
    assert_eq!(dec_str, "\"\\/\x08\x0c\n\r\tA\u{1F600}\u{FFFD}\\q\\u12");
    let (trail, _) = decode_json_escapes("\\");
    assert_eq!(trail, vec!['\\']);

    let emoji_key = "fix\u{1F600}-key04";
    let escaped_emoji = r#"{"err":"fix\uD83D\uDE00-key04"}"#;
    assert_eq!(
        sanitise_api_error_bytes(escaped_emoji.as_bytes(), false, &[], emoji_key),
        "{\"err\":\"[redacted]\"}"
    );
    let escaped_gh = format!(r#"{{"err":"gh\u0070_escaped00{}"}}"#, "0".repeat(12));
    assert_eq!(
        sanitise_api_error_bytes(escaped_gh.as_bytes(), false, &[], ""),
        "{\"err\":\"[redacted]\"}"
    );

    // Workflow delimiter flattening across \n, \r\n, \u2028, ::, :::, ##[, ###[
    let multi = "bad input\n::error::injected\r\n:::error:::triple\n::::quad::::\u{2028}##[error]legacy\n###[warning]triple-hash";
    let hardened = sanitise_api_error_bytes(multi.as_bytes(), false, &[], "");
    assert!(hardened.contains("bad input"));
    assert!(!hardened.contains('\n'));
    assert!(!hardened.contains("::"));
    assert!(!hardened.contains("##["));
}

#[test]
fn scanner_source_transform_path_resolution_isolation_and_timeout() {
    // scanned_source parity
    let plain = "value = 1\n".repeat(10);
    assert_eq!(scanned_source(&plain), plain);
    let encoded = "ab".repeat(16);
    assert_eq!(
        scanned_source(&format!("blob = \"{encoded}\"\n")),
        format!("blob = \"{encoded}\"\n")
    );
    for suffix in ["-staging", "_v2"] {
        let src = format!("blob = \"{encoded}{suffix}\"\n");
        assert_eq!(
            scanned_source(&src),
            format!("{src}\n\nblob = \"{encoded}\n{suffix}\"\n")
        );
    }
    // CRLF + Unicode line endings + 16,000-byte / 8,000-byte offset stretches
    let lines: Vec<String> = (0..400).map(|n| format!("{n:098}\n")).collect();
    let joined = lines
        .concat()
        .replace(&lines[7], &format!("{} \t\r\n\n", lines[7]));
    let source = format!("{}\n{joined}", "y".repeat(15_999));
    let out = scanned_source(&source);
    let copies = out.strip_prefix(&format!("{source}\n\n")).unwrap();
    for start in 0..(lines.len() - 79) {
        let window: String = lines[start..start + 80].concat();
        assert!(copies.contains(&window));
    }
    let max_chunk = copies.split("\n\n\n").map(str::len).max().unwrap();
    assert!(max_chunk < COPY_STRETCH_BYTES + lines[0].len());
    assert_eq!(binary_sniff_padding().len(), 32_776);
    assert_eq!(scanned_source("no-trailing-nl"), "no-trailing-nl");
    assert_eq!(scanned_source("a\r\nb\r\n"), "a\r\nb\r\n");

    // resolve_scanner: empty, missing, relative path, PATH lookup
    assert_eq!(
        resolve_scanner("").unwrap_err().code(),
        "secret_scan_failed_or_unavailable"
    );
    assert_eq!(
        resolve_scanner("definitely-missing-betterleaks-binary-xyz")
            .unwrap_err()
            .code(),
        "secret_scan_failed_or_unavailable"
    );
    let dir = tempdir();
    let rel_exe = resolve_scanner("./verified-betterleaks").unwrap();
    assert!(rel_exe.is_absolute());
    let tools_dir = dir.path().join("tools");
    fs::create_dir(&tools_dir).unwrap();
    let (scanner_path, log_path) = make_fake_scanner_with_code(&tools_dir, "fake-bl", &[0, 0]);
    let bare_name = scanner_path
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let stem_name = "fake-bl";
    with_env(&[("PATH", Some(tools_dir.to_str().unwrap()))], || {
        let found = resolve_scanner(&bare_name).unwrap();
        assert_eq!(found, release_policy::py::resolve(&scanner_path));
        #[cfg(windows)]
        {
            let found_via_pathext = resolve_scanner(stem_name).unwrap();
            assert_eq!(
                found_via_pathext,
                release_policy::py::resolve(&scanner_path)
            );
        }
        let _ = stem_name;
    });
    #[cfg(windows)]
    with_env(
        &[
            ("PATH", Some(tools_dir.to_str().unwrap())),
            ("PATHEXT", None),
        ],
        || {
            let found_default_ext = resolve_scanner(stem_name).unwrap();
            assert_eq!(
                found_default_ext,
                release_policy::py::resolve(&scanner_path)
            );
        },
    );

    // scan_context_with: hash mismatch, missing rules file, valid 2-config scan, non-zero exits, timeout
    let snap = sample_snapshot();
    let rules = dir.path().join("gitleaks.toml");
    let cfg = repo_root().join(DEFAULT_BETTERLEAKS_CONFIG);
    fs::write(&rules, b"fabricated rules").unwrap();
    let rules_sha = sha256(b"fabricated rules");

    assert_eq!(
        scan_context(&snap, scanner_path.to_str().unwrap(), &rules, &cfg)
            .unwrap_err()
            .code(),
        "secret_scan_failed_or_unavailable"
    );
    assert_eq!(
        scan_context_with(
            &snap,
            scanner_path.to_str().unwrap(),
            &dir.path().join("missing.toml"),
            &cfg,
            &rules_sha,
            Duration::from_secs(5)
        )
        .unwrap_err()
        .code(),
        "secret_scan_failed_or_unavailable"
    );
    assert_eq!(
        scan_context_with(
            &snap,
            "./no-such-scanner-exe",
            &rules,
            &cfg,
            &rules_sha,
            Duration::from_secs(5)
        )
        .unwrap_err()
        .code(),
        "secret_scan_failed_or_unavailable"
    );

    scan_context_with(
        &snap,
        scanner_path.to_str().unwrap(),
        &rules,
        &cfg,
        &rules_sha,
        Duration::from_secs(15),
    )
    .unwrap();
    let entries: Vec<Value> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(entries.len(), 2);
    let raw_src = format!(
        "{}\n{}\n{}",
        snap["files"][0]["before"].as_str().unwrap(),
        snap["files"][0]["after"].as_str().unwrap(),
        snap["files"][0]["patch"].as_str().unwrap()
    );
    let mut expected_stdin = binary_sniff_padding();
    expected_stdin.extend_from_slice(scanned_source(&raw_src).as_bytes());
    let expected_sha = sha256(&expected_stdin);
    let caller_cwd = release_policy::py::resolve(&std::env::current_dir().unwrap());
    for (idx, entry) in entries.iter().enumerate() {
        let args: Vec<&str> = entry["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(args[0], "stdin");
        assert_eq!(args[1], "--config");
        let expected_cfg = if idx == 0 {
            release_policy::py::resolve(&rules)
        } else {
            release_policy::py::resolve(&cfg)
        };
        assert_eq!(PathBuf::from(args[2]), expected_cfg);
        assert!(args.contains(&"--no-allow-signatures"));
        assert!(args.contains(&"--redact"));
        assert_eq!(entry["stdin_sha256"].as_str().unwrap(), expected_sha);
        assert_ne!(
            release_policy::py::resolve(Path::new(entry["cwd"].as_str().unwrap())),
            caller_cwd
        );
    }

    // Non-zero exit codes (1,0) and (0,1) fail closed
    for (tag, codes) in [("fail1", &[1, 0][..]), ("fail2", &[0, 1][..])] {
        let (bad_scanner, _) = make_fake_scanner_with_code(&tools_dir, tag, codes);
        assert_eq!(
            scan_context_with(
                &snap,
                bad_scanner.to_str().unwrap(),
                &rules,
                &cfg,
                &rules_sha,
                Duration::from_secs(15)
            )
            .unwrap_err()
            .code(),
            "secret_scan_failed_or_unavailable"
        );
    }

    // Timeout kills stalled scanner and fails closed
    let stall_scanner = make_fake_scanner(&tools_dir, "stall-bl", "import time\ntime.sleep(30)\n");
    assert_eq!(
        scan_context_with(
            &snap,
            stall_scanner.to_str().unwrap(),
            &rules,
            &cfg,
            &rules_sha,
            Duration::from_millis(250)
        )
        .unwrap_err()
        .code(),
        "secret_scan_failed_or_unavailable"
    );
    assert_eq!(GITLEAKS_RULES_SHA256.len(), 64);
}

const FABRICATED_GITLEAKS: &str = r#"title = "fabricated"
minVersion = "v8.25.0"

[allowlist]
description = "global"
paths = ['''^vendor/''']
regexes = ['''EXAMPLE''']

[[allowlists]]
condition = "and"
regexTarget = "line"
regexes = ['''example\.invalid''']
stopwords = ["Sample"]

[[rules]]
id = "fab-one"
description = "Fabricated rule's"
regex = '''fab_([a-z0-9]{8})"x'''
entropy = 3.5
secretGroup = 1
keywords = ["fab_", "it's"]

[[rules.allowlists]]
regexTarget = "match"
regexes = ['''fab_test''']
paths = ['''\.md$''']

[[rules.allowlists]]
stopwords = ["DUMMY"]

[[rules]]
id = "fab-two"
description = "a \"q\" and \\ end'"
path = '''\.pem$'''
entropy = 4.0

[[rules]]
id = "fab-three"
regex = '''three'''
entropy = 3

[[rules]]
id = "fab-four"
regex = '''four'''
entropy = 0
keywords = []

[[rules]]
id = "fab-five"
regex = '''five'''
entropy = 0.0
"#;

const FABRICATED_GITLEAKS_V2: &str = r#"# Gitleaks 8.30.1 config/gitleaks.toml (commit 83d9cd684c87d95d656c1458ef04895a7f1cbd8e,
# SHA-256 e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf)
# translated to Betterleaks v2 syntax by migrate-gitleaks.py.
title = '''fabricated (Betterleaks v2 syntax)'''
minVersion = "2.0.0"
filter = '''
((finding.secret != "" && matchesAny(finding.secret, [`EXAMPLE`])) || ((attributes["path"] ?? "") != "" && matchesAny(attributes["path"] ?? "", [`^vendor/`])))
|| ((finding.line != "" && matchesAny(finding.line, [`example\.invalid`])) && containsAny(lower(finding.secret), [`sample`]))
'''

[[rules]]
id = '''fab-one'''
description = '''Fabricated rule's'''
regex = '''fab_([a-z0-9]{8})"x'''
valueGroup = 1
keywords = ['''fab_''', '''it's''']
filter = '''
entropy(finding.secret) <= 3.5
|| ((finding.match != "" && matchesAny(finding.match, [`fab_test`])) || ((attributes["path"] ?? "") != "" && matchesAny(attributes["path"] ?? "", [`\.md$`])))
|| (containsAny(lower(finding.secret), [`dummy`]))
'''

[[rules]]
id = '''fab-two'''
description = "a \"q\" and \\ end'"
path = '''\.pem$'''
filter = '''
entropy(finding.secret) <= 4.0
'''

[[rules]]
id = '''fab-three'''
regex = '''three'''
filter = '''
entropy(finding.secret) <= 3
'''

[[rules]]
id = '''fab-four'''
regex = '''four'''

[[rules]]
id = '''fab-five'''
regex = '''five'''
"#;

#[test]
fn gitleaks_rules_translate_to_betterleaks_v2() {
    assert_eq!(
        translate(FABRICATED_GITLEAKS.as_bytes()).unwrap(),
        FABRICATED_GITLEAKS_V2
    );
    let ampersands = FABRICATED_GITLEAKS.replace("condition = \"and\"", "condition = \"&&\"");
    assert_ne!(ampersands, FABRICATED_GITLEAKS);
    assert_eq!(
        translate(ampersands.as_bytes()).unwrap(),
        FABRICATED_GITLEAKS_V2
    );
    let rule = "title = \"t\"\n[[rules]]\nid = \"r\"\nregex = '''r'''\n";
    let allow = format!("{rule}[[rules.allowlists]]\n");
    for bad in [
        "not = [valid".to_owned(),
        "title = \"t\"\nextra = 1\n".to_owned(),
        "rules = []\n".to_owned(),
        "title = 1\nrules = []\n".to_owned(),
        "title = \"t\"\n".to_owned(),
        "title = \"t\"\nrules = 1\n".to_owned(),
        "title = \"t\"\nrules = [1]\n".to_owned(),
        "title = \"t\"\nallowlist = 1\nrules = []\n".to_owned(),
        "title = \"t\"\nallowlists = 1\nrules = []\n".to_owned(),
        "title = \"t\"\n[[rules]]\nregex = '''r'''\n".to_owned(),
        format!("{rule}tags = []\n"),
        format!("{rule}secretGroup = \"1\"\n"),
        format!("{rule}keywords = \"k\"\n"),
        format!("{rule}keywords = [1]\n"),
        format!("{rule}entropy = \"3\"\n"),
        format!("{allow}regexes = ['''x''']\nextra = 1\n"),
        format!("{allow}commits = [\"abc\"]\n"),
        format!("{allow}regexTarget = \"path\"\nregexes = ['''x''']\n"),
        format!("{allow}regexTarget = 1\nregexes = ['''x''']\n"),
        format!("{allow}regexes = ['''a`b''']\n"),
        format!("{allow}description = \"no criteria\"\n"),
        format!("{allow}condition = 1\nstopwords = [\"s\"]\n"),
        format!("{allow}condition = \"xor\"\nstopwords = [\"s\"]\n"),
    ] {
        assert_eq!(
            translate(bad.as_bytes()).unwrap_err().code(),
            "secret_scan_failed_or_unavailable",
            "{bad}"
        );
    }
    assert!(translate(b"\xff").is_err());
}

/// CI's Linux job sets `PR_REVIEW_GITLEAKS_RULES` to the file
/// `scripts/install_pr_review_scanner.sh` fetched; elsewhere this checks nothing.
#[test]
fn pinned_gitleaks_rules_translate_to_the_pinned_hash() {
    let Some(path) = std::env::var_os("PR_REVIEW_GITLEAKS_RULES").filter(|p| !p.is_empty()) else {
        return;
    };
    let original = fs::read(path).unwrap();
    assert_eq!(sha256(&original), GITLEAKS_RULES_SHA256);
    let translated = translate(&original).unwrap();
    assert_eq!(sha256(translated.as_bytes()), GITLEAKS_RULES_V2_SHA256);
}

#[test]
fn scanner_does_not_inherit_betterleaks_env() {
    let dir = tempfile::tempdir().unwrap();
    let body = "import os, sys\nsys.stdin.buffer.read()\n\
        sys.exit(any(k.startswith('BETTERLEAKS_') for k in os.environ))\n";
    let scanner = make_fake_scanner(dir.path(), "env-bl", body);
    let rules = dir.path().join("gitleaks.toml");
    fs::write(&rules, b"fabricated rules").unwrap();
    let cfg = repo_root().join(DEFAULT_BETTERLEAKS_CONFIG);
    let names = [
        "BETTERLEAKS_IGNORE_FILE",
        "BETTERLEAKS_VALIDATE",
        "BETTERLEAKS_ANALYZE",
        "BETTERLEAKS_CONFIG",
        "BETTERLEAKS_CONFIG_TOML",
        "BETTERLEAKS_FINGERPRINT_HMAC_KEY",
    ];
    let vars: Vec<(&str, Option<&str>)> = names.iter().map(|k| (*k, Some("1"))).collect();
    with_env(&vars, || {
        scan_context_with(
            &sample_snapshot(),
            scanner.to_str().unwrap(),
            &rules,
            &cfg,
            &sha256(b"fabricated rules"),
            Duration::from_secs(15),
        )
        .unwrap();
    });
}

#[test]
fn scan_translates_the_pinned_gitleaks_rules() {
    let dir = tempfile::tempdir().unwrap();
    let (scanner, log) = make_fake_scanner_with_code(dir.path(), "translated-bl", &[0, 0]);
    let scanner = scanner.to_str().unwrap();
    let rules = dir.path().join("gitleaks.toml");
    fs::write(&rules, FABRICATED_GITLEAKS).unwrap();
    let cfg = repo_root().join(DEFAULT_BETTERLEAKS_CONFIG);
    let snap = sample_snapshot();
    let original = sha256(FABRICATED_GITLEAKS.as_bytes());
    let translated = sha256(FABRICATED_GITLEAKS_V2.as_bytes());
    let timeout = Duration::from_secs(15);
    let pinned = (original.as_str(), translated.as_str());
    scan_translated(&snap, scanner, &rules, &cfg, pinned, timeout).unwrap();
    let first = fs::read_to_string(&log).unwrap();
    let first: Value = serde_json::from_str(first.lines().next().unwrap()).unwrap();
    assert!(
        first["args"][2]
            .as_str()
            .unwrap()
            .ends_with("gitleaks-v2.toml")
    );
    for wrong in [(&translated, &translated), (&original, &original)] {
        let wrong = (wrong.0.as_str(), wrong.1.as_str());
        assert_eq!(
            scan_translated(&snap, scanner, &rules, &cfg, wrong, timeout)
                .unwrap_err()
                .code(),
            "secret_scan_failed_or_unavailable"
        );
    }
    let missing = dir.path().join("missing.toml");
    assert!(scan_translated(&snap, scanner, &missing, &cfg, pinned, timeout).is_err());
    fs::write(&rules, b"not toml").unwrap();
    let not_toml = sha256(b"not toml");
    let pinned = (not_toml.as_str(), translated.as_str());
    assert!(scan_translated(&snap, scanner, &rules, &cfg, pinned, timeout).is_err());
    assert_eq!(GITLEAKS_RULES_V2_SHA256.len(), 64);
}

fn assert_snapshot_matches_frozen(actual: &Value, frozen: &Value) {
    let mut act = actual.clone();
    let act_date = act["date"].as_str().unwrap().to_owned();
    assert_eq!(act_date.len(), 10);
    let mut act_check = actual.clone();
    act_check.as_object_mut().unwrap().remove("context_hash");
    assert_eq!(
        actual["context_hash"].as_str().unwrap(),
        digest(&act_check).unwrap()
    );
    act["date"] = frozen["date"].clone();
    act.as_object_mut().unwrap().remove("context_hash");
    assert_eq!(
        digest(&act).unwrap(),
        frozen["context_hash"].as_str().unwrap()
    );
    let mut frz = frozen.clone();
    frz.as_object_mut().unwrap().remove("context_hash");
    assert_eq!(canonical(&act).unwrap(), canonical(&frz).unwrap());
}

fn frozen_outcome(entry: &Value) -> (i32, String, String) {
    (
        i32::try_from(entry["code"].as_i64().unwrap()).unwrap(),
        entry["stdout"].as_str().unwrap().to_owned(),
        entry["stderr"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn frozen_python_parity_capture_publish_fail() {
    let root = repo_root();
    let golden = read_json(&root.join("tests/rust/data/pr_review_core_parity.json")).unwrap();
    let dir = tempdir();
    let policy_path = dir.path().join("policy.json");
    write_json(&policy_path, &load_policy()).unwrap();
    let rules_path = dir.path().join("gitleaks-8.30.1.toml");
    fs::write(&rules_path, b"synthetic gitleaks rules\n").unwrap();
    let rules_sha = sha256(b"synthetic gitleaks rules\n");
    let bl_cfg = root.join(DEFAULT_BETTERLEAKS_CONFIG);
    let (scanner_exe, scanner_log) = make_fake_scanner_with_code(dir.path(), "diff-bl", &[0, 0]);

    let run_rs = |argv: &[&str], env: &[(&str, &str)]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_release-policy"));
        cmd.args(argv).current_dir(dir.path());
        for key in [
            "GITHUB_ACTIONS",
            "GITHUB_RUN_ATTEMPT",
            "GITHUB_REPOSITORY",
            "GITHUB_REPOSITORY_ID",
            "GITHUB_RUN_ID",
            "GITHUB_SERVER_URL",
            "GITHUB_OUTPUT",
            "GITHUB_STEP_SUMMARY",
            "GITHUB_EVENT_PATH",
            "GITHUB_EVENT_NAME",
            "GH_TOKEN",
        ] {
            cmd.env_remove(key);
        }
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

    // 1. Frozen parity capture (open PR, --publish-pending, full snapshot + scanner)
    let rs_srv = MockServer::start(vec![
        http_json("200 OK", &metadata()),
        http_json("201 Created", &json!({"state": "pending"})),
        http_json("200 OK", &metadata()),
        http_json("200 OK", &json!([file_change()])),
        http_json(
            "200 OK",
            &json!({"merge_base_commit": {"sha": merge_base()}}),
        ),
        http_json("200 OK", &source_blob("return False\n")),
        http_json("200 OK", &source_blob("return True\n")),
        http_json("200 OK", &metadata()),
    ]);
    let rs_snap = dir.path().join("rs.snapshot.json");
    let rs_out_file = dir.path().join("rs.output");
    let shared_env_rs = [
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_SERVER_URL", "https://github.com"),
        ("GITHUB_REPOSITORY", REPO),
        ("GITHUB_REPOSITORY_ID", "123"),
        ("GITHUB_RUN_ID", "456"),
        ("GITHUB_RUN_ATTEMPT", "1"),
        ("GH_TOKEN", "synthetic-gh-token"),
        ("GITHUB_OUTPUT", rs_out_file.to_str().unwrap()),
    ];
    let psha = policy_sha();
    let rs_res = run_rs(
        &[
            "pr-review",
            "capture",
            "--publish-pending",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--snapshot",
            rs_snap.to_str().unwrap(),
            "--pr",
            "7",
            "--betterleaks",
            scanner_exe.to_str().unwrap(),
            "--gitleaks-rules",
            rules_path.to_str().unwrap(),
            "--betterleaks-config",
            bl_cfg.to_str().unwrap(),
            "--api-base-url",
            &rs_srv.origin,
            "--gitleaks-rules-sha256",
            &rules_sha,
        ],
        &shared_env_rs,
    );
    let g_open = &golden["open_capture"];
    assert_eq!(rs_res, frozen_outcome(g_open));
    assert_snapshot_matches_frozen(&read_json(&rs_snap).unwrap(), &g_open["snapshot"]);
    assert_eq!(
        read_json(&identity_path(&rs_snap)).unwrap(),
        g_open["identity"]
    );
    assert_eq!(
        fs::read(&rs_out_file).unwrap(),
        text_bytes(g_open["github_output"].as_str().unwrap())
    );
    let rs_reqs = rs_srv.finish();
    let g_reqs = g_open["requests"].as_array().unwrap();
    assert_eq!(rs_reqs.len(), g_reqs.len());
    for (g, r) in g_reqs.iter().zip(&rs_reqs) {
        assert_eq!(g["method"].as_str().unwrap(), r.method);
        assert_eq!(g["target"].as_str().unwrap(), r.target);
        assert_eq!(g["body"].as_str().unwrap().as_bytes(), r.body.as_slice());
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == "Bearer synthetic-gh-token"),
            "missing Bearer auth on {} {}",
            r.method,
            r.target
        );
        assert!(!r.headers.iter().any(|(k, _)| k == "x-api-key"));
        assert!(!r.headers.iter().any(|(k, _)| k == "anthropic-version"));
        assert!(!r.headers.iter().any(|(k, _)| k == "accept-encoding"));
    }
    let scan_entries: Vec<Value> = fs::read_to_string(&scanner_log)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(scan_entries.len(), 2);
    assert_eq!(
        scan_entries[0]["stdin_sha256"],
        g_open["scanner_stdin_sha256"]
    );

    // 2. Closed PR frozen parity capture
    let mut closed = metadata();
    closed["state"] = json!("closed");
    let rs_srv_c = MockServer::start(vec![http_json("200 OK", &closed)]);
    let rs_sum_c = dir.path().join("rs_closed.md");
    let rs_out_c = dir.path().join("rs_closed.out");
    let rs_closed = run_rs(
        &[
            "pr_review",
            "capture",
            "--publish-pending",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--snapshot",
            dir.path().join("rs_closed.json").to_str().unwrap(),
            "--repo",
            REPO,
            "--pr",
            "7",
            "--api-base-url",
            &rs_srv_c.origin,
        ],
        &[
            ("GITHUB_ACTIONS", "false"),
            ("GITHUB_RUN_ATTEMPT", "1"),
            ("GITHUB_OUTPUT", rs_out_c.to_str().unwrap()),
            ("GITHUB_STEP_SUMMARY", rs_sum_c.to_str().unwrap()),
        ],
    );
    let g_closed = &golden["closed_capture"];
    assert_eq!(rs_closed, frozen_outcome(g_closed));
    assert_eq!(
        fs::read(&rs_out_c).unwrap(),
        text_bytes(g_closed["github_output"].as_str().unwrap())
    );
    assert_eq!(
        fs::read(&rs_sum_c).unwrap(),
        text_bytes(g_closed["github_step_summary"].as_str().unwrap())
    );
    let rs_closed_reqs = rs_srv_c.finish();
    assert_eq!(rs_closed_reqs.len(), 1);
    assert!(!rs_closed_reqs[0].headers.iter().any(|(k, _)| matches!(
        k.as_str(),
        "authorization" | "x-api-key" | "anthropic-version" | "accept-encoding"
    )));

    // 3. Unoverridden capture hits scan_context with real GITLEAKS_RULES_SHA256 mismatch
    let bad_rules_srv = MockServer::start(vec![
        http_json("200 OK", &metadata()),
        http_json("200 OK", &metadata()),
        http_json("200 OK", &json!([file_change()])),
        http_json(
            "200 OK",
            &json!({"merge_base_commit": {"sha": merge_base()}}),
        ),
        http_json("200 OK", &source_blob("return False\n")),
        http_json("200 OK", &source_blob("return True\n")),
        http_json("200 OK", &metadata()),
    ]);
    let rs_bad_rules = run_rs(
        &[
            "pr-review",
            "capture",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--snapshot",
            dir.path().join("bad_rules.json").to_str().unwrap(),
            "--repo",
            REPO,
            "--pr",
            "7",
            "--betterleaks",
            scanner_exe.to_str().unwrap(),
            "--gitleaks-rules",
            rules_path.to_str().unwrap(),
            "--betterleaks-config",
            bl_cfg.to_str().unwrap(),
            "--api-base-url",
            &bad_rules_srv.origin,
        ],
        &[("GITHUB_ACTIONS", "false"), ("GITHUB_RUN_ATTEMPT", "1")],
    );
    assert_eq!(
        rs_bad_rules,
        (
            1,
            String::new(),
            "Independent PR review failed: secret_scan_failed_or_unavailable\n".to_owned()
        )
    );
    let _ = bad_rules_srv.finish();

    // 4. Frozen parity publish (clean pass + findings with HTML escaping)
    let snap = read_json(&rs_snap).unwrap();
    let mut findings_rep = model_report(&snap);
    findings_rep["reviews"][0]["results"][0]["key_issues_to_review"] = json!([{
        "relevant_file": "code.py",
        "issue_header": "[P1] XSS test",
        "issue_content": "<img src=x>&'\"",
        "start_line": 1,
        "end_line": 1
    }]);
    for (tag, rep) in [("clear", model_report(&snap)), ("findings", findings_rep)] {
        let rep_path = dir.path().join(format!("{tag}.review.json"));
        write_json(&rep_path, &rep).unwrap();
        let rs_sum = dir.path().join(format!("rs_{tag}.md"));
        let rs_srv_p = MockServer::start(vec![
            http_json("200 OK", &metadata()),
            http_json("201 Created", &json!({"ok": true})),
        ]);
        let rs_pub = run_rs(
            &[
                "pr-review",
                "publish",
                "--jobs-ok",
                "--policy",
                policy_path.to_str().unwrap(),
                "--policy-sha",
                &psha,
                "--snapshot",
                rs_snap.to_str().unwrap(),
                "--report",
                rep_path.to_str().unwrap(),
                "--repo",
                REPO,
                "--api-base-url",
                &rs_srv_p.origin,
            ],
            &[
                ("GITHUB_ACTIONS", "false"),
                ("GITHUB_RUN_ATTEMPT", "1"),
                ("GITHUB_STEP_SUMMARY", rs_sum.to_str().unwrap()),
            ],
        );
        let g_pub = &golden["publish"][tag];
        assert_eq!(rs_pub, frozen_outcome(g_pub), "{tag}");
        assert_eq!(
            fs::read(&rs_sum).unwrap(),
            text_bytes(g_pub["summary_md"].as_str().unwrap()),
            "{tag}"
        );
        let rs_r = rs_srv_p.finish();
        assert_eq!(rs_r[1].target, g_pub["post_target"].as_str().unwrap());
        assert_eq!(
            rs_r[1].body.as_slice(),
            g_pub["post_body"].as_str().unwrap().as_bytes()
        );
    }

    // 5. Frozen parity HTTP 400 error body redaction on publish
    let err_body = b"{\"msg\":\"denied synthetic-secret-tok sk-ant-api03-leak ::error::boom\"}";
    let rs_srv_e = MockServer::start(vec![http_response("400 Bad Request", "", err_body)]);
    let clear_rep = dir.path().join("clear.review.json");
    let rs_err = run_rs(
        &[
            "pr-review",
            "publish",
            "--jobs-ok",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--snapshot",
            rs_snap.to_str().unwrap(),
            "--report",
            clear_rep.to_str().unwrap(),
            "--api-base-url",
            &rs_srv_e.origin,
        ],
        &[
            ("GITHUB_ACTIONS", "false"),
            ("GITHUB_RUN_ATTEMPT", "1"),
            ("GH_TOKEN", "synthetic-secret-tok"),
        ],
    );
    assert_eq!(rs_err, frozen_outcome(&golden["http_400_redaction"]));
    assert!(!rs_err.2.contains("synthetic-secret-tok"));
    assert!(!rs_err.2.contains("sk-ant-api03-leak"));
    assert!(!rs_err.2.contains("::"));
    let rs_err_reqs = rs_srv_e.finish();
    assert_eq!(rs_err_reqs.len(), 1);
    assert!(
        rs_err_reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer synthetic-secret-tok")
    );
    assert!(!rs_err_reqs[0].headers.iter().any(|(k, _)| matches!(
        k.as_str(),
        "x-api-key" | "anthropic-version" | "accept-encoding"
    )));

    // 6. Frozen parity fail (success with Actions target_url + rerun refused before network)
    let rs_srv_f = MockServer::start(vec![http_json("201 Created", &json!({"ok": true}))]);
    let actions_env = [
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_SERVER_URL", "https://github.com"),
        ("GITHUB_REPOSITORY", REPO),
        ("GITHUB_REPOSITORY_ID", "123"),
        ("GITHUB_RUN_ID", "456"),
        ("GITHUB_RUN_ATTEMPT", "1"),
    ];
    let rs_fail = run_rs(
        &[
            "pr-review",
            "fail",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--snapshot",
            rs_snap.to_str().unwrap(),
            "--api-base-url",
            &rs_srv_f.origin,
        ],
        &actions_env,
    );
    let g_fail = &golden["fail"];
    assert_eq!(rs_fail, frozen_outcome(g_fail));
    let rs_fail_reqs = rs_srv_f.finish();
    assert_eq!(
        rs_fail_reqs[0].target,
        g_fail["post_target"].as_str().unwrap()
    );
    assert_eq!(
        rs_fail_reqs[0].body.as_slice(),
        g_fail["post_body"].as_str().unwrap().as_bytes()
    );
    assert!(!rs_fail_reqs[0].headers.iter().any(|(k, _)| matches!(
        k.as_str(),
        "authorization" | "x-api-key" | "anthropic-version" | "accept-encoding"
    )));

    // 7. Rerun refusal without --api-base-url (covers HttpClient::production() path in CLI too)
    let rerun_out = cli_env(
        dir.path(),
        &[
            "pr-review",
            "fail",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--snapshot",
            rs_snap.to_str().unwrap(),
        ],
        "",
        &[("GITHUB_ACTIONS", "true"), ("GITHUB_RUN_ATTEMPT", "2")],
    );
    assert_eq!(rerun_out.code, 1);
    assert_eq!(
        rerun_out.stderr,
        "Independent PR review failed: workflow_rerun_requires_fresh_dispatch\n"
    );

    // 8. CLI guardrails: untrusted --api-base-url & --gitleaks-rules-sha256 without loopback
    let bad_origin = cli_env(
        dir.path(),
        &[
            "pr-review",
            "publish",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--api-base-url",
            "https://attacker.example/",
        ],
        "",
        &[("GITHUB_ACTIONS", "false"), ("GITHUB_RUN_ATTEMPT", "1")],
    );
    assert_eq!(bad_origin.code, 1);
    assert_eq!(
        bad_origin.stderr,
        "Independent PR review failed: untrusted_api_origin\n"
    );
    let bad_override = cli_env(
        dir.path(),
        &[
            "pr-review",
            "capture",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--gitleaks-rules-sha256",
            &rules_sha,
        ],
        "",
        &[("GITHUB_ACTIONS", "false"), ("GITHUB_RUN_ATTEMPT", "1")],
    );
    assert_eq!(bad_override.code, 1);
    assert_eq!(
        bad_override.stderr,
        "Independent PR review failed: untrusted_api_origin\n"
    );
}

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
    let policy = load_policy();
    let two_bytes = canonical(&Value::Array(files[..2].to_vec())).unwrap().len();
    let mut exact_policy = policy.clone();
    exact_policy["chunk_bytes"] = json!(two_bytes);
    assert_eq!(
        chunks(&snap, &exact_policy).unwrap(),
        vec![
            files[..2].to_vec(),
            files[2..4].to_vec(),
            files[4..].to_vec()
        ]
    );
    let mut tight_policy = policy.clone();
    tight_policy["chunk_bytes"] = json!(two_bytes - 1);
    assert_eq!(
        chunks(&snap, &tight_policy).unwrap(),
        files.iter().cloned().map(|f| vec![f]).collect::<Vec<_>>()
    );
    let total_bytes = canonical(&Value::Array(files.clone())).unwrap().len();
    let mut one_policy = policy;
    one_policy["chunk_bytes"] = json!(total_bytes);
    assert_eq!(chunks(&snap, &one_policy).unwrap(), vec![files]);
}

#[test]
fn http_client_reuses_keep_alive_connection_and_handles_faults() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}/", listener.local_addr().unwrap());
    let accepts = Arc::new(Mutex::new(0usize));
    let accepts_srv = Arc::clone(&accepts);
    let server = thread::spawn(move || {
        let mut req_idx = 0usize;
        while req_idx < 6 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            *accepts_srv.lock().unwrap() += 1;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            loop {
                let mut header = Vec::new();
                let mut byte = [0u8; 1];
                while !header.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(1) => header.push(byte[0]),
                        _ => break,
                    }
                }
                if !header.ends_with(b"\r\n\r\n") {
                    break;
                }
                req_idx += 1;
                match req_idx {
                    1..=3 => {
                        let body = format!(r#"{{"n":{req_idx}}}"#);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                            body.len()
                        );
                        stream.write_all(resp.as_bytes()).unwrap();
                    }
                    4 => {
                        stream
                            .write_all(
                                b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nLocation: https://evil.example/\r\nConnection: keep-alive\r\n\r\n",
                            )
                            .unwrap();
                    }
                    5 => {
                        let body = br#"{"message":"unavailable"}"#;
                        let resp = format!(
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        );
                        stream.write_all(resp.as_bytes()).unwrap();
                        stream.write_all(body).unwrap();
                    }
                    _ => {
                        break;
                    }
                }
            }
        }
    });
    let client = HttpClient::loopback_github(&origin, Duration::from_secs(5)).unwrap();
    for expected in 1..=3 {
        assert_eq!(
            client
                .request_json(&client.github_url("ok"), "", None, None)
                .unwrap(),
            json!({ "n": expected })
        );
    }
    assert_eq!(
        client
            .request_json(&client.github_url("redir"), "", None, None)
            .unwrap_err()
            .code(),
        "http_redirect_refused"
    );
    let mut logged = String::new();
    assert_eq!(
        client
            .request_json_with_stderr(&client.github_url("err"), "k", None, None, &mut |s| logged
                .push_str(s),)
            .unwrap_err()
            .code(),
        "http_503"
    );
    assert!(logged.contains("unavailable"));
    assert_eq!(*accepts.lock().unwrap(), 1);
    assert_eq!(
        client
            .request_json(&client.github_url("drop"), "", None, None)
            .unwrap_err()
            .code(),
        "api_transport_or_json_error"
    );
    server.join().unwrap();
}

#[test]
fn collect_parallel_matches_serial_order_and_propagates_earliest_error() {
    let policy = load_policy();
    let psha = policy_sha();
    let mb = merge_base();
    let hd = head();
    let make_files = |n: usize| -> (Vec<Value>, std::collections::HashMap<String, Value>) {
        let mut entries = Vec::with_capacity(n);
        let mut contents = std::collections::HashMap::new();
        for i in (0..n).rev() {
            let name = format!("src/f{i:02}.txt");
            let before = format!("a\nold{i}\n");
            let after = format!("a\nnew{i}\n");
            let patch = format!("@@ -1,2 +1,2 @@\n a\n-old{i}\n+new{i}");
            entries.push(json!({
                "filename": name,
                "status": "modified",
                "additions": 1,
                "deletions": 1,
                "patch": patch,
            }));
            for (sha, text) in [(&mb, before), (&hd, after)] {
                let raw = text.as_bytes();
                contents.insert(
                    format!("repos/{REPO}/contents/{name}?ref={sha}"),
                    json!({
                        "type": "file",
                        "encoding": "base64",
                        "size": raw.len(),
                        "content": encode_base64(raw),
                    }),
                );
            }
        }
        (entries, contents)
    };
    for count in [1usize, 16usize] {
        let (entries, contents) = make_files(count);
        let mut meta = metadata();
        meta["changed_files"] = json!(count);
        let sync_fetch = |path: &str| -> Result<Value, ReviewError> {
            if path == format!("repos/{REPO}/pulls/{PR}") {
                return Ok(meta.clone());
            }
            if path == format!("repos/{REPO}/pulls/{PR}/files?per_page=100&page=1") {
                return Ok(Value::Array(entries.clone()));
            }
            if path.contains("/compare/") {
                return Ok(json!({ "merge_base_commit": { "sha": mb } }));
            }
            contents
                .get(path)
                .cloned()
                .ok_or_else(|| ReviewError::new("http_404"))
        };
        let mut serial_fetch = |path: &str| sync_fetch(path);
        let serial_snap = collect(&mut serial_fetch, REPO, PR, &psha, &policy).unwrap();
        let par_snap = collect_parallel(&sync_fetch, REPO, PR, &psha, &policy).unwrap();
        assert_eq!(par_snap["files"], serial_snap["files"]);
        assert_eq!(par_snap["context_hash"], serial_snap["context_hash"]);
    }

    // Fail-fast and deterministic earliest-index error precedence.
    let (entries, contents) = make_files(12);
    let mut meta = metadata();
    meta["changed_files"] = json!(12);
    let err_fetch = |path: &str| -> Result<Value, ReviewError> {
        if path == format!("repos/{REPO}/pulls/{PR}") {
            return Ok(meta.clone());
        }
        if path == format!("repos/{REPO}/pulls/{PR}/files?per_page=100&page=1") {
            return Ok(Value::Array(entries.clone()));
        }
        if path.contains("/compare/") {
            return Ok(json!({ "merge_base_commit": { "sha": mb } }));
        }
        if path.contains("src/f03.txt") {
            thread::sleep(Duration::from_millis(20));
            return Err(ReviewError::new("http_503"));
        }
        if path.contains("src/f05.txt") {
            return Err(ReviewError::new("http_500"));
        }
        contents
            .get(path)
            .cloned()
            .ok_or_else(|| ReviewError::new("http_404"))
    };
    assert_eq!(
        collect_parallel(&err_fetch, REPO, PR, &psha, &policy)
            .unwrap_err()
            .code(),
        "http_503"
    );

    // run_capture_parallel covers the parallel capture entrypoint directly.
    let dir = tempdir();
    let policy_path = dir.path().join("policy.json");
    let snap_path = dir.path().join("snapshot.json");
    write_json(&policy_path, &policy).unwrap();
    let opts = CaptureOptions {
        policy_path: &policy_path,
        policy_sha: &psha,
        snapshot_path: &snap_path,
        repo: REPO,
        pr: Some(PR),
        betterleaks: "betterleaks",
        gitleaks_rules: Path::new("rules"),
        betterleaks_config: Path::new("cfg"),
        publish_pending: false,
    };
    let (single, single_contents) = make_files(1);
    let mut single_meta = metadata();
    single_meta["changed_files"] = json!(1);
    let cap_fetch = |path: &str| -> Result<Value, ReviewError> {
        if path == format!("repos/{REPO}/pulls/{PR}") {
            return Ok(single_meta.clone());
        }
        if path == format!("repos/{REPO}/pulls/{PR}/files?per_page=100&page=1") {
            return Ok(Value::Array(single.clone()));
        }
        if path.contains("/compare/") {
            return Ok(json!({ "merge_base_commit": { "sha": mb } }));
        }
        single_contents
            .get(path)
            .cloned()
            .ok_or_else(|| ReviewError::new("http_404"))
    };
    let mut no_post = |_: &str, _: &Value| Err(ReviewError::new("unexpected_post"));
    let mut no_scan = |_: &Value, _: &str, _: &Path, _: &Path| Ok(());
    with_env(&[("GITHUB_RUN_ATTEMPT", Some("1"))], || {
        run_capture_parallel(&opts, &cap_fetch, &mut no_post, &mut no_scan).unwrap();
    });
    assert!(snap_path.exists());
}

#[test]
#[should_panic(expected = "boom")]
fn collect_parallel_propagates_worker_panic() {
    let policy = load_policy();
    let psha = policy_sha();
    let mb = merge_base();
    let mut meta = metadata();
    meta["changed_files"] = json!(2);
    let entries: Vec<Value> = (0..2)
        .map(|i| {
            json!({
                "filename": format!("src/p{i}.txt"),
                "status": "modified",
                "additions": 1,
                "deletions": 1,
                "patch": "@@ -1 +1 @@\n-old\n+new",
            })
        })
        .collect();
    let panicking_fetch = |path: &str| -> Result<Value, ReviewError> {
        if path == format!("repos/{REPO}/pulls/{PR}") {
            return Ok(meta.clone());
        }
        if path == format!("repos/{REPO}/pulls/{PR}/files?per_page=100&page=1") {
            return Ok(Value::Array(entries.clone()));
        }
        if path.contains("/compare/") {
            return Ok(json!({ "merge_base_commit": { "sha": mb } }));
        }
        panic!("boom");
    };
    let _ = collect_parallel(&panicking_fetch, REPO, PR, &psha, &policy);
}
