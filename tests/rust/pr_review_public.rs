// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit, integration and live differential parity tests for `release-policy pr-review public`
//! (`gate`, `capture`, `summary` and `verify_live`).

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

use release_policy::common::sha256;
use release_policy::pr_review::http::HttpClient;
use release_policy::pr_review::json::{canonical, digest};
use release_policy::pr_review::policy::chunks;
use release_policy::pr_review::public::{
    MODE, OWNER_ID, POLICY_REPOSITORY, POLICY_REPOSITORY_ID, PUBLICATION_CAPABILITY_REPORT_ONLY,
    PublicCaptureOptions, PublicCliOptions, PublicCommandKind, WORKFLOW_REF, anonymous,
    caller_context, capture, parse_url, public_identity, run_public, summary, verify_live,
};
use release_policy::pr_review::publish::{failed_status, publish};
use release_policy::pr_review::{
    DEFAULT_BETTERLEAKS_CONFIG, MODELS, PR_AGENT_SHA, ReviewError, read_json, write_json,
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

fn pr_url() -> String {
    format!("https://github.com/{REPO}/pull/{PR}")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn load_policy() -> Value {
    read_json(&repo_root().join(".github/pr-review-policy.json")).unwrap()
}

fn caller_env_pairs(sha: &str) -> Vec<(&'static str, String)> {
    vec![
        ("GITHUB_ACTIONS", "true".into()),
        ("GITHUB_EVENT_NAME", "workflow_dispatch".into()),
        ("GITHUB_REPOSITORY", POLICY_REPOSITORY.into()),
        ("GITHUB_REPOSITORY_ID", POLICY_REPOSITORY_ID.to_string()),
        ("GITHUB_REPOSITORY_OWNER_ID", OWNER_ID.to_string()),
        ("GITHUB_ACTOR_ID", OWNER_ID.to_string()),
        ("GITHUB_REF", "refs/heads/main".into()),
        ("GITHUB_RUN_ATTEMPT", "1".into()),
        ("GITHUB_WORKFLOW_REF", WORKFLOW_REF.into()),
        ("GITHUB_WORKFLOW_SHA", sha.into()),
        ("GITHUB_RUN_ID", "123".into()),
    ]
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

fn with_caller<T>(overrides: &[(&str, Option<&str>)], body: impl FnOnce() -> T) -> T {
    let sha = policy_sha();
    let base_pairs = caller_env_pairs(&sha);
    let mut vars: Vec<(&str, Option<&str>)> = base_pairs
        .iter()
        .map(|(k, v)| (*k, Some(v.as_str())))
        .collect();
    vars.extend_from_slice(overrides);
    with_env(&vars, body)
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

fn default_repo() -> Value {
    json!({"id": 123, "full_name": REPO, "private": false})
}

fn default_pr(repo: &Value) -> Value {
    json!({
        "number": PR,
        "state": "open",
        "draft": false,
        "changed_files": 1,
        "head": {"sha": head(), "repo": {"id": 124, "private": false}},
        "base": {"sha": base(), "repo": repo.clone()},
        "user": {"id": OWNER_ID, "type": "User"}
    })
}

fn public_fetch(repo: Value, pr: Value) -> impl FnMut(&str) -> Result<Value, ReviewError> {
    let mb = merge_base();
    move |path: &str| {
        if path == format!("repos/{REPO}") || path.eq_ignore_ascii_case(&format!("repos/{REPO}")) {
            return Ok(repo.clone());
        }
        if path.contains("/files?") {
            return Ok(if path.ends_with("page=1") {
                json!([file_change()])
            } else {
                json!([])
            });
        }
        if path.contains("/contents/") {
            let text = if path.ends_with(&mb) {
                "return False\n"
            } else {
                "return True\n"
            };
            return Ok(source_blob(text));
        }
        if path.contains("/compare/") {
            return Ok(json!({"merge_base_commit": {"sha": mb}}));
        }
        Ok(pr.clone())
    }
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

fn central_snapshot() -> Value {
    let policy = load_policy();
    let psha = policy_sha();
    let url = pr_url();
    with_caller(&[], || {
        let mut fetch = public_fetch(default_repo(), default_pr(&default_repo()));
        let mut noop_scan = |_: &Value, _: &str, _: &Path, _: &Path| Ok(());
        let opts = PublicCaptureOptions {
            url: &url,
            policy: &policy,
            policy_sha: &psha,
            betterleaks: "scanner",
            gitleaks_rules: Path::new("rules"),
            betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
        };
        capture(&opts, &mut fetch, &mut noop_scan).unwrap()
    })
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

fn make_fake_scanner_with_code(dir: &Path, name: &str, codes: &[i32]) -> (PathBuf, PathBuf) {
    let log = dir.join(format!("{name}.log"));
    let count = dir.join(format!("{name}.count"));
    let codes_py = format!(
        "[{}]",
        codes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
    let body = format!(
        "import hashlib, json, os, pathlib, sys\n\
         data = sys.stdin.buffer.read()\n\
         log = pathlib.Path({log:?})\n\
         cnt_p = pathlib.Path({count:?})\n\
         idx = int(cnt_p.read_text()) if cnt_p.exists() else 0\n\
         cnt_p.write_text(str(idx + 1))\n\
         entry = {{'args': sys.argv[1:], 'cwd': os.getcwd(), 'stdin_sha256': hashlib.sha256(data).hexdigest()}}\n\
         with log.open('a', encoding='utf-8') as f: f.write(json.dumps(entry) + '\\n')\n\
         codes = {codes_py}\n\
         sys.exit(codes[idx] if idx < len(codes) else 0)\n",
        log = log.to_string_lossy().to_string(),
        count = count.to_string_lossy().to_string(),
        codes_py = codes_py,
    );
    let py_script = dir.join(format!("{name}.py"));
    fs::write(&py_script, body).unwrap();
    let py = find_python();
    #[cfg(unix)]
    let exe = {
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
    };
    #[cfg(windows)]
    let exe = {
        let path = dir.join(format!("{name}.cmd"));
        fs::write(
            &path,
            format!("@echo off\r\n\"{py}\" \"{}\" %*\r\n", py_script.display()),
        )
        .unwrap();
        path
    };
    (exe, log)
}

#[test]
fn parse_url_accepts_only_bounded_ascii_github_prs() {
    let url = pr_url();
    assert_eq!(parse_url(&url).unwrap(), (REPO.to_owned(), PR));
    assert_eq!(
        parse_url("https://github.com/a/r.e-p_o/pull/2147483647").unwrap(),
        ("a/r.e-p_o".to_owned(), 2_147_483_647)
    );
    let too_long = "x".repeat(513);
    let trailing_slash = format!("{url}/");
    let with_query = format!("{url}?x=1");
    let with_frag = format!("{url}#x");
    let with_port = url.replace("github.com", "github.com:443");
    let with_user = url.replace("github.com", "x@github.com");
    let api_host = url.replace("github.com", "api.github.com");
    let with_nl = format!("{url}\n");
    for bad in [
        "",
        too_long.as_str(),
        trailing_slash.as_str(),
        with_query.as_str(),
        with_frag.as_str(),
        with_port.as_str(),
        with_user.as_str(),
        api_host.as_str(),
        "https://github.com/a/../pull/1",
        "https://github.com/a/./pull/1",
        "https://github.com/a/r/pull/0",
        "https://github.com/a/r/pull/01",
        "https://github.com/a/r/pull/2147483648",
        "https://github.com/a/r/pull/+1",
        "https://github.com/-a/r/pull/1",
        "https://github.com/a-/r/pull/1",
        "https://github.com/a/r%2f/pull/1",
        "https://github.com/a/r\\z/pull/1",
        "https://github.com/ä/r/pull/1",
        with_nl.as_str(),
    ] {
        assert_eq!(
            parse_url(bad).unwrap_err().code(),
            "invalid_public_pr_url",
            "url={bad:?}"
        );
    }
}

#[test]
fn dispatch_identity_is_checked_before_source_or_spend_and_anonymous_never_uses_token() {
    let psha = policy_sha();
    let url = pr_url();
    let policy = load_policy();
    with_caller(&[], || {
        let ctx = caller_context().unwrap();
        assert_eq!(ctx["workflow_sha"], json!(psha));
        assert_eq!(ctx["workflow_ref"], json!(WORKFLOW_REF));
        assert_eq!(ctx["run_id"], json!("123"));
    });
    for (field, expected_err) in [
        ("GITHUB_ACTIONS", "untrusted_central_dispatch"),
        ("GITHUB_EVENT_NAME", "untrusted_central_dispatch"),
        ("GITHUB_REPOSITORY", "untrusted_central_dispatch"),
        ("GITHUB_REPOSITORY_ID", "untrusted_central_dispatch"),
        ("GITHUB_REPOSITORY_OWNER_ID", "untrusted_central_dispatch"),
        ("GITHUB_ACTOR_ID", "untrusted_central_dispatch"),
        ("GITHUB_REF", "untrusted_central_dispatch"),
        ("GITHUB_RUN_ATTEMPT", "untrusted_central_dispatch"),
        ("GITHUB_WORKFLOW_REF", "untrusted_central_dispatch"),
        ("GITHUB_WORKFLOW_SHA", "invalid_caller_identity"),
        ("GITHUB_RUN_ID", "invalid_caller_identity"),
    ] {
        with_caller(&[(field, Some("invalid"))], || {
            assert_eq!(
                caller_context().unwrap_err().code(),
                expected_err,
                "field={field}"
            );
        });
    }
    with_caller(&[("GITHUB_REF", Some("refs/heads/feature"))], || {
        let mut fetch_called = false;
        let mut fetch = |_: &str| {
            fetch_called = true;
            Ok(json!({}))
        };
        let mut noop_scan = |_: &Value, _: &str, _: &Path, _: &Path| Ok(());
        let opts = PublicCaptureOptions {
            url: &url,
            policy: &policy,
            policy_sha: &psha,
            betterleaks: "scanner",
            gitleaks_rules: Path::new("rules"),
            betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
        };
        assert_eq!(
            capture(&opts, &mut fetch, &mut noop_scan)
                .unwrap_err()
                .code(),
            "untrusted_central_dispatch"
        );
        assert!(!fetch_called);
    });

    // anonymous() ignores GH_TOKEN completely
    let srv = MockServer::start(vec![http_json("200 OK", &json!({"ok": true}))]);
    let client = HttpClient::loopback_github(&srv.origin, Duration::from_secs(10)).unwrap();
    with_env(
        &[("GH_TOKEN", Some("synthetic-token-must-not-be-used"))],
        || {
            let val = anonymous(&client, "repos/example/repository").unwrap();
            assert_eq!(val["ok"], json!(true));
        },
    );
    let reqs = srv.finish();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].target, "/repos/example/repository");
    assert!(!reqs[0].headers.iter().any(|(k, _)| matches!(
        k.as_str(),
        "authorization" | "x-api-key" | "anthropic-version" | "accept-encoding"
    )));
}

#[test]
fn private_wrong_author_and_missing_repositories_stop_before_blobs() {
    let policy = load_policy();
    let psha = policy_sha();
    let url = pr_url();
    let base_repo = default_repo();
    let valid_pr = default_pr(&base_repo);

    let mut cases: Vec<(Value, Value, &str)> = Vec::new();
    for (field, val) in [
        ("private", json!(true)),
        ("id", json!(POLICY_REPOSITORY_ID)),
        ("id", json!(true)),
        ("id", json!(0)),
        ("full_name", json!("other/repository")),
    ] {
        let mut r = base_repo.clone();
        r[field] = val;
        cases.push((r, valid_pr.clone(), "public_target_required"));
    }
    let mut bad_url_repo = base_repo.clone();
    bad_url_repo["full_name"] = json!("a/..");
    cases.push((bad_url_repo, valid_pr.clone(), "invalid_public_pr_url"));

    for (field, val, code) in [
        ("state", json!("closed"), "pr_not_ready"),
        ("draft", json!(true), "pr_not_ready"),
        ("number", json!(PR + 1), "central_author_required"),
        ("changed_files", json!(3001), "unsupported_file_count"),
        ("changed_files", json!(0), "unsupported_file_count"),
        ("changed_files", json!(true), "unsupported_file_count"),
        (
            "user",
            json!({"id": 1, "type": "User"}),
            "central_author_required",
        ),
        (
            "user",
            json!({"id": true, "type": "User"}),
            "central_author_required",
        ),
        (
            "user",
            json!({"id": OWNER_ID, "type": "Bot"}),
            "central_author_required",
        ),
    ] {
        let mut p = valid_pr.clone();
        p[field] = val;
        cases.push((base_repo.clone(), p, code));
    }

    for side in ["head", "base"] {
        for (repo_val, expected_head, expected_base) in [
            (
                Value::Null,
                "public_source_repository_required",
                "invalid_input_or_runtime",
            ),
            (
                json!({}),
                "public_source_repository_required",
                "invalid_input_or_runtime",
            ),
            (
                json!({"private": true, "id": 124, "full_name": REPO}),
                "public_source_repository_required",
                "private_routes_not_qualified",
            ),
            (
                json!({"private": false, "id": true, "full_name": REPO}),
                "public_source_repository_required",
                "public_source_repository_required",
            ),
            (
                json!({"private": false, "id": 0, "full_name": REPO}),
                "public_source_repository_required",
                "public_source_repository_required",
            ),
            (
                json!({"private": false, "id": 456, "full_name": REPO}),
                "",
                "target_repository_mismatch",
            ),
        ] {
            if side == "head" && expected_head.is_empty() {
                continue;
            }
            let mut p = valid_pr.clone();
            p[side]["repo"] = repo_val;
            let code = if side == "head" {
                expected_head
            } else {
                expected_base
            };
            cases.push((base_repo.clone(), p, code));
        }
    }

    with_caller(&[], || {
        let mut scan_calls = 0usize;
        for (idx, (r, p, expected)) in cases.into_iter().enumerate() {
            let mut inner = public_fetch(r, p);
            let mut saw_contents = false;
            let mut fetch = |path: &str| {
                if path.contains("/contents/") {
                    saw_contents = true;
                }
                inner(path)
            };
            let mut scan = |_: &Value, _: &str, _: &Path, _: &Path| {
                scan_calls += 1;
                Ok(())
            };
            let opts = PublicCaptureOptions {
                url: &url,
                policy: &policy,
                policy_sha: &psha,
                betterleaks: "scanner",
                gitleaks_rules: Path::new("rules"),
                betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
            };
            let err = capture(&opts, &mut fetch, &mut scan).unwrap_err();
            assert_eq!(err.code(), expected, "case {idx}");
            assert!(!saw_contents, "case {idx} fetched /contents/");
        }
        assert_eq!(scan_calls, 0);

        // Legitimate fork head repository with different ID and mixed-case URL canonicalisation
        let mut fork_pr = valid_pr.clone();
        fork_pr["head"]["repo"] = json!({"id": 456, "private": false});
        let mut fetch = public_fetch(base_repo.clone(), fork_pr);
        let bound = public_identity(&mut fetch, "Example/Repository", PR).unwrap();
        assert_eq!(bound["repository"], json!(REPO));
        assert_eq!(bound["head_repository_id"], json!(456));
        assert_eq!(bound["base_repository_id"], json!(123));
    });
}

#[test]
fn capture_verify_live_capability_isolation_and_summary_escaping() {
    let policy = load_policy();
    let psha = policy_sha();
    let url = pr_url();
    let snap = central_snapshot();
    assert_eq!(snap["snapshot_kind"], json!(MODE));
    assert_eq!(
        snap["publication_capability"],
        json!(PUBLICATION_CAPABILITY_REPORT_ONLY)
    );
    assert_eq!(snap["caller_repository"], json!(POLICY_REPOSITORY));
    assert_eq!(snap["caller_repository_id"], json!(POLICY_REPOSITORY_ID));
    assert_eq!(snap["repository_id"], json!(123));

    with_caller(&[], || {
        // verify_live succeeds on unchanged PR
        let mut fetch = public_fetch(default_repo(), default_pr(&default_repo()));
        verify_live(&snap, &policy, &psha, &mut fetch).unwrap();

        // verify_live refuses changed head repo id
        let mut changed_pr = default_pr(&default_repo());
        changed_pr["head"]["repo"]["id"] = json!(125);
        let mut fetch_changed = public_fetch(default_repo(), changed_pr);
        assert_eq!(
            verify_live(&snap, &policy, &psha, &mut fetch_changed)
                .unwrap_err()
                .code(),
            "central_identity_changed"
        );

        // verify_live refuses invalid capability fields
        for (field, val) in [
            ("snapshot_kind", json!("unknown")),
            ("publication_capability", json!("status")),
            ("caller_repository", json!("other/repo")),
            ("caller_repository_id", json!(999)),
        ] {
            let mut bad = snap.clone();
            bad[field] = val;
            let mut f = public_fetch(default_repo(), default_pr(&default_repo()));
            assert_eq!(
                verify_live(&bad, &policy, &psha, &mut f)
                    .unwrap_err()
                    .code(),
                "central_report_capability_required"
            );
        }

        // capture refuses repository id drift between initial check and recheck
        let mut base_f = public_fetch(default_repo(), default_pr(&default_repo()));
        let mut repo_reads = 0usize;
        let mut moving_repo = |path: &str| {
            if path == format!("repos/{REPO}") {
                repo_reads += 1;
                return Ok(json!({
                    "id": if repo_reads == 1 { 123 } else { 456 },
                    "full_name": REPO,
                    "private": false
                }));
            }
            base_f(path)
        };
        let mut noop_scan = |_: &Value, _: &str, _: &Path, _: &Path| Ok(());
        let opts = PublicCaptureOptions {
            url: &url,
            policy: &policy,
            policy_sha: &psha,
            betterleaks: "scanner",
            gitleaks_rules: Path::new("rules"),
            betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
        };
        assert_eq!(
            capture(&opts, &mut moving_repo, &mut noop_scan)
                .unwrap_err()
                .code(),
            "target_repository_mismatch"
        );

        // capture refuses head repo id drift between initial check and recheck
        let mut base_f2 = public_fetch(default_repo(), default_pr(&default_repo()));
        let mut pr_reads = 0usize;
        let mut moving_head = |path: &str| {
            if path == format!("repos/{REPO}/pulls/{PR}") {
                pr_reads += 1;
                let mut pr = default_pr(&default_repo());
                if pr_reads >= 4 {
                    pr["head"]["repo"]["id"] = json!(999);
                }
                return Ok(pr);
            }
            base_f2(path)
        };
        assert_eq!(
            capture(&opts, &mut moving_head, &mut noop_scan)
                .unwrap_err()
                .code(),
            "central_identity_changed"
        );

        // Central snapshot cannot publish advisory status or failure status
        let mut post_called = false;
        let mut post = |_: &str, _: &Value| {
            post_called = true;
            Ok(json!({}))
        };
        let mut f_pub = public_fetch(default_repo(), default_pr(&default_repo()));
        assert_eq!(
            publish(
                &snap,
                Some(&model_report(&snap)),
                release_policy::pr_review::publish::PolicyRef {
                    policy: &policy,
                    sha: &psha,
                },
                &mut f_pub,
                &mut post,
                true,
                None,
            )
            .unwrap_err()
            .code(),
            "status_capability_required"
        );
        assert_eq!(
            failed_status(&snap, REPO, &mut post).unwrap_err().code(),
            "invalid_failure_identity"
        );
        assert!(!post_called);

        // summary: incomplete, clean, and findings with HTML escaping
        let mut f_s1 = public_fetch(default_repo(), default_pr(&default_repo()));
        let inc = summary(&snap, None, &policy, &psha, &mut f_s1).unwrap();
        assert!(inc.contains("Review incomplete. No verdict is available."));
        assert!(inc.contains("Missing bills remain unknown."));

        let mut report = model_report(&snap);
        let mut f_s2 = public_fetch(default_repo(), default_pr(&default_repo()));
        let clean = summary(&snap, Some(&report), &policy, &psha, &mut f_s2).unwrap();
        assert!(clean.contains("Both reviews completed with no findings."));

        report["reviews"][0]["results"][0]["key_issues_to_review"] = json!([{
            "relevant_file": "code.py",
            "issue_header": "[P1] Wrong result",
            "issue_content": "<script>alert(1)</script>",
            "start_line": 1,
            "end_line": 1
        }]);
        let mut f_s3 = public_fetch(default_repo(), default_pr(&default_repo()));
        let with_findings = summary(&snap, Some(&report), &policy, &psha, &mut f_s3).unwrap();
        assert!(with_findings.contains("Inspect findings and cautious verdicts."));
        assert!(with_findings.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!with_findings.contains("<script>"));
    });

    // verify_live refuses changed caller run id
    with_caller(&[("GITHUB_RUN_ID", Some("124"))], || {
        let mut f = public_fetch(default_repo(), default_pr(&default_repo()));
        assert_eq!(
            verify_live(&snap, &policy, &psha, &mut f)
                .unwrap_err()
                .code(),
            "central_caller_changed"
        );
    });
}

#[test]
fn run_public_library_api_exercises_gate_capture_summary_and_errors() {
    let dir = tempdir();
    let policy_path = dir.path().join("policy.json");
    let snap_path = dir.path().join("snapshot.json");
    let report_path = dir.path().join("review.json");
    let summary_path = dir.path().join("summary.md");
    write_json(&policy_path, &load_policy()).unwrap();
    let psha = policy_sha();
    let url = pr_url();

    with_caller(
        &[("GITHUB_STEP_SUMMARY", Some(summary_path.to_str().unwrap()))],
        || {
            let mut fetch = public_fetch(default_repo(), default_pr(&default_repo()));
            let mut noop_scan = |_: &Value, _: &str, _: &Path, _: &Path| Ok(());
            let mut opts = PublicCliOptions {
                command: PublicCommandKind::Gate,
                mode: MODE,
                url: &url,
                policy_path: &policy_path,
                policy_sha: &psha,
                snapshot_path: &snap_path,
                report_path: &report_path,
                betterleaks: "betterleaks",
                gitleaks_rules: Path::new("gitleaks-8.30.1.toml"),
                betterleaks_config: Path::new(DEFAULT_BETTERLEAKS_CONFIG),
            };
            run_public(&opts, &mut fetch, &mut noop_scan).unwrap();

            opts.mode = "unknown";
            assert_eq!(
                run_public(&opts, &mut fetch, &mut noop_scan)
                    .unwrap_err()
                    .code(),
                "unknown_review_mode"
            );
            opts.mode = MODE;

            opts.policy_sha = "invalid";
            assert_eq!(
                run_public(&opts, &mut fetch, &mut noop_scan)
                    .unwrap_err()
                    .code(),
                "invalid_policy_sha"
            );
            opts.policy_sha = &psha;

            opts.command = PublicCommandKind::Capture;
            run_public(&opts, &mut fetch, &mut noop_scan).unwrap();
            assert!(snap_path.exists());

            opts.command = PublicCommandKind::Summary;
            run_public(&opts, &mut fetch, &mut noop_scan).unwrap();
            assert!(
                fs::read_to_string(&summary_path)
                    .unwrap()
                    .contains("Review incomplete.")
            );

            let snap = read_json(&snap_path).unwrap();
            write_json(&report_path, &model_report(&snap)).unwrap();
            run_public(&opts, &mut fetch, &mut noop_scan).unwrap();
            assert!(
                fs::read_to_string(&summary_path)
                    .unwrap()
                    .contains("no findings")
            );
        },
    );
}

#[test]
fn live_differential_parity_python_vs_rust_public_gate_capture_summary() {
    let py = find_python();
    let root = repo_root();
    let dir = tempdir();
    let policy_path = dir.path().join("policy.json");
    write_json(&policy_path, &load_policy()).unwrap();
    let rules_path = dir.path().join("gitleaks-8.30.1.toml");
    fs::write(&rules_path, b"synthetic gitleaks rules\n").unwrap();
    let rules_sha = sha256(b"synthetic gitleaks rules\n");
    let bl_cfg = root.join(DEFAULT_BETTERLEAKS_CONFIG);
    let (scanner_exe, scanner_log) =
        make_fake_scanner_with_code(dir.path(), "pub-diff-bl", &[0, 0, 0, 0]);
    let psha = policy_sha();
    let url = pr_url();

    let clean_keys = [
        "GITHUB_ACTIONS",
        "GITHUB_EVENT_NAME",
        "GITHUB_REPOSITORY",
        "GITHUB_REPOSITORY_ID",
        "GITHUB_REPOSITORY_OWNER_ID",
        "GITHUB_ACTOR_ID",
        "GITHUB_REF",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_WORKFLOW_REF",
        "GITHUB_WORKFLOW_SHA",
        "GITHUB_RUN_ID",
        "GITHUB_STEP_SUMMARY",
        "GH_TOKEN",
    ];

    let run_py = |api_origin: &str, patch_sha: bool, argv: &[&str], env: &[(&str, &str)]| {
        let script = format!(
            r#"import sys, urllib.request
sys.path.insert(0, {scripts:?})
import pr_review as r
import pr_review_public as pub
origin = {origin:?}
if {patch_sha}:
    r.GITLEAKS_RULES_SHA256 = {rules_sha:?}
def _req(url, key, payload=None, **kw):
    assert url.startswith("https://api.github.com/"), url
    assert key == "", f"unexpected auth key: {{key!r}}"
    local = origin + url.removeprefix("https://api.github.com/")
    headers = {{"Accept": "application/json", "User-Agent": "independent-pr-review/1"}}
    req = urllib.request.Request(local, headers=headers)
    try:
        with urllib.request.build_opener(r.NoRedirect()).open(req, timeout=30) as resp:
            body = resp.read(r.MAX_RESPONSE_BYTES + 1)
        r.require(len(body) <= r.MAX_RESPONSE_BYTES, "oversized_api_response")
        return r.json.loads(body)
    except r.HTTPError as err:
        try:
            detail = r._sanitised_api_error(err, key)
            if detail:
                print(f"API error body: {{detail}}", file=sys.stderr)
            raise r.ReviewError(f"http_{{err.code}}") from None
        finally:
            err.close()
r.request_json = _req
pub.request_json = _req
sys.exit(pub.main(sys.argv[1:]))
"#,
            scripts = root.join("scripts").to_string_lossy().to_string(),
            origin = api_origin,
            patch_sha = if patch_sha { "True" } else { "False" },
            rules_sha = rules_sha,
        );
        let mut cmd = Command::new(&py);
        cmd.arg("-c").arg(script).args(argv).current_dir(dir.path());
        for key in clean_keys {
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

    let run_rs = |argv: &[&str], env: &[(&str, &str)]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_release-policy"));
        cmd.args(argv).current_dir(dir.path());
        for key in clean_keys {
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

    let caller_owned = caller_env_pairs(&psha);
    let make_env = |extra: &[(&'static str, &str)]| -> Vec<(&'static str, String)> {
        let mut v: Vec<(&'static str, String)> = caller_owned.clone();
        v.push(("GH_TOKEN", "synthetic-must-never-be-sent".into()));
        for &(k, val) in extra {
            if let Some(slot) = v.iter_mut().find(|(ek, _)| *ek == k) {
                slot.1 = val.to_owned();
            } else {
                v.push((k, val.to_owned()));
            }
        }
        v
    };

    // 1. Differential gate (valid + refusal paths)
    let env_ok = make_env(&[]);
    let env_ok_ref: Vec<(&str, &str)> = env_ok.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let common_args = [
        "--policy",
        policy_path.to_str().unwrap(),
        "--policy-sha",
        &psha,
        "--url",
        &url,
    ];
    let py_gate = run_py(
        "http://127.0.0.1:9/",
        false,
        &[
            "gate",
            "--policy",
            common_args[1],
            "--policy-sha",
            &psha,
            "--url",
            &url,
        ],
        &env_ok_ref,
    );
    let rs_gate = run_rs(
        &[
            "pr-review",
            "public",
            "gate",
            "--policy",
            common_args[1],
            "--policy-sha",
            &psha,
            "--url",
            &url,
        ],
        &env_ok_ref,
    );
    assert_eq!(rs_gate, (0, String::new(), String::new()));
    assert_eq!(py_gate, rs_gate);

    for (tag, extra_args, env_override) in [
        ("bad_mode", vec!["--mode", "unknown"], vec![]),
        ("bad_sha", vec!["--policy-sha", "invalid"], vec![]),
        (
            "bad_url",
            vec!["--url", "https://attacker.example/o/r/pull/1"],
            vec![],
        ),
        (
            "bad_ref",
            vec![],
            vec![("GITHUB_REF", "refs/heads/feature")],
        ),
        ("bad_run", vec![], vec![("GITHUB_RUN_ID", "0")]),
    ] {
        let env_case = make_env(&env_override);
        let env_ref: Vec<(&str, &str)> = env_case.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let mut py_argv = vec![
            "gate",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--url",
            &url,
        ];
        py_argv.extend_from_slice(&extra_args);
        let mut rs_argv = vec!["pr-review", "public"];
        rs_argv.extend_from_slice(&py_argv);
        // Keep only the last value of overridden flags for clap compatibility
        if tag == "bad_sha" {
            py_argv = vec![
                "gate",
                "--policy",
                policy_path.to_str().unwrap(),
                "--policy-sha",
                "invalid",
                "--url",
                &url,
            ];
            rs_argv = vec![
                "pr-review",
                "public",
                "gate",
                "--policy",
                policy_path.to_str().unwrap(),
                "--policy-sha",
                "invalid",
                "--url",
                &url,
            ];
        } else if tag == "bad_url" {
            py_argv = vec![
                "gate",
                "--policy",
                policy_path.to_str().unwrap(),
                "--policy-sha",
                &psha,
                "--url",
                "https://attacker.example/o/r/pull/1",
            ];
            rs_argv = vec![
                "pr-review",
                "public",
                "gate",
                "--policy",
                policy_path.to_str().unwrap(),
                "--policy-sha",
                &psha,
                "--url",
                "https://attacker.example/o/r/pull/1",
            ];
        }
        let py_r = run_py("http://127.0.0.1:9/", false, &py_argv, &env_ref);
        let rs_r = run_rs(&rs_argv, &env_ref);
        assert_eq!(rs_r.0, 1, "{tag}");
        assert_eq!(py_r, rs_r, "{tag}");
    }

    // 2. Differential capture (10 unauthenticated GETs, identical snapshot JSON & scanner stdin)
    let repo_json = default_repo();
    let pr_json = default_pr(&repo_json);
    let capture_resps = || {
        vec![
            http_json("200 OK", &repo_json),
            http_json("200 OK", &pr_json),
            http_json("200 OK", &pr_json),
            http_json("200 OK", &json!([file_change()])),
            http_json(
                "200 OK",
                &json!({"merge_base_commit": {"sha": merge_base()}}),
            ),
            http_json("200 OK", &source_blob("return False\n")),
            http_json("200 OK", &source_blob("return True\n")),
            http_json("200 OK", &pr_json),
            http_json("200 OK", &repo_json),
            http_json("200 OK", &pr_json),
        ]
    };
    let py_srv = MockServer::start(capture_resps());
    let rs_srv = MockServer::start(capture_resps());
    let py_snap = dir.path().join("py.snapshot.json");
    let rs_snap = dir.path().join("rs.snapshot.json");
    let py_cap = run_py(
        &py_srv.origin,
        true,
        &[
            "capture",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--url",
            &url,
            "--snapshot",
            py_snap.to_str().unwrap(),
            "--betterleaks",
            scanner_exe.to_str().unwrap(),
            "--gitleaks-rules",
            rules_path.to_str().unwrap(),
        ],
        &env_ok_ref,
    );
    let rs_cap = run_rs(
        &[
            "pr-review",
            "public",
            "capture",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--url",
            &url,
            "--snapshot",
            rs_snap.to_str().unwrap(),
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
        &env_ok_ref,
    );
    assert_eq!(rs_cap, (0, String::new(), String::new()));
    assert_eq!(py_cap, rs_cap);
    assert_eq!(fs::read(&py_snap).unwrap(), fs::read(&rs_snap).unwrap());
    let py_reqs = py_srv.finish();
    let rs_reqs = rs_srv.finish();
    assert_eq!(py_reqs.len(), 10);
    assert_eq!(py_reqs.len(), rs_reqs.len());
    for (p, r) in py_reqs.iter().zip(&rs_reqs) {
        assert_eq!(p.method, r.method);
        assert_eq!(p.target, r.target);
        assert_eq!(p.body, r.body);
        assert!(!r.headers.iter().any(|(k, _)| matches!(
            k.as_str(),
            "authorization" | "x-api-key" | "anthropic-version" | "accept-encoding"
        )));
    }
    let scan_entries: Vec<Value> = fs::read_to_string(&scanner_log)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(scan_entries.len(), 4);
    assert_eq!(
        scan_entries[0]["stdin_sha256"],
        scan_entries[2]["stdin_sha256"]
    );

    // 3. Differential summary: incomplete (missing report), clean report, and findings report
    let snap = read_json(&rs_snap).unwrap();
    let mut findings_rep = model_report(&snap);
    findings_rep["reviews"][0]["results"][0]["key_issues_to_review"] = json!([{
        "relevant_file": "code.py",
        "issue_header": "[P1] XSS test",
        "issue_content": "<script>&'\"",
        "start_line": 1,
        "end_line": 1
    }]);
    let missing_report = dir.path().join("missing.review.json");
    let clean_report = dir.path().join("clean.review.json");
    let findings_report = dir.path().join("findings.review.json");
    write_json(&clean_report, &model_report(&snap)).unwrap();
    write_json(&findings_report, &findings_rep).unwrap();

    for (tag, rep_path, has_rep) in [
        ("incomplete", &missing_report, false),
        ("clean", &clean_report, true),
        ("findings", &findings_report, true),
    ] {
        let sum_resps = || {
            let mut v = vec![
                http_json("200 OK", &repo_json),
                http_json("200 OK", &pr_json),
            ];
            if has_rep {
                v.push(http_json("200 OK", &pr_json));
            }
            v
        };
        let py_srv_s = MockServer::start(sum_resps());
        let rs_srv_s = MockServer::start(sum_resps());
        let py_sum_f = dir.path().join(format!("py_{tag}.md"));
        let rs_sum_f = dir.path().join(format!("rs_{tag}.md"));
        let py_env = make_env(&[("GITHUB_STEP_SUMMARY", py_sum_f.to_str().unwrap())]);
        let rs_env = make_env(&[("GITHUB_STEP_SUMMARY", rs_sum_f.to_str().unwrap())]);
        let py_env_ref: Vec<(&str, &str)> = py_env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let rs_env_ref: Vec<(&str, &str)> = rs_env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let py_s = run_py(
            &py_srv_s.origin,
            false,
            &[
                "summary",
                "--policy",
                policy_path.to_str().unwrap(),
                "--policy-sha",
                &psha,
                "--snapshot",
                rs_snap.to_str().unwrap(),
                "--report",
                rep_path.to_str().unwrap(),
            ],
            &py_env_ref,
        );
        let rs_s = run_rs(
            &[
                "pr-review",
                "public",
                "summary",
                "--policy",
                policy_path.to_str().unwrap(),
                "--policy-sha",
                &psha,
                "--snapshot",
                rs_snap.to_str().unwrap(),
                "--report",
                rep_path.to_str().unwrap(),
                "--api-base-url",
                &rs_srv_s.origin,
            ],
            &rs_env_ref,
        );
        assert_eq!(rs_s, (0, String::new(), String::new()), "{tag}");
        assert_eq!(py_s, rs_s, "{tag}");
        assert_eq!(
            fs::read(&py_sum_f).unwrap(),
            fs::read(&rs_sum_f).unwrap(),
            "{tag}"
        );
        let py_r = py_srv_s.finish();
        let rs_r = rs_srv_s.finish();
        assert_eq!(py_r.len(), rs_r.len(), "{tag}");
        for req in &rs_r {
            assert!(!req.headers.iter().any(|(k, _)| matches!(
                k.as_str(),
                "authorization" | "x-api-key" | "anthropic-version" | "accept-encoding"
            )));
        }
    }

    // 4. Missing GITHUB_STEP_SUMMARY fails with invalid_input_or_runtime in both
    let py_srv_m = MockServer::start(vec![
        http_json("200 OK", &repo_json),
        http_json("200 OK", &pr_json),
    ]);
    let rs_srv_m = MockServer::start(vec![
        http_json("200 OK", &repo_json),
        http_json("200 OK", &pr_json),
    ]);
    let py_no_sum = run_py(
        &py_srv_m.origin,
        false,
        &[
            "summary",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--snapshot",
            rs_snap.to_str().unwrap(),
            "--report",
            missing_report.to_str().unwrap(),
        ],
        &env_ok_ref,
    );
    let rs_no_sum = run_rs(
        &[
            "pr-review",
            "public",
            "summary",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--snapshot",
            rs_snap.to_str().unwrap(),
            "--report",
            missing_report.to_str().unwrap(),
            "--api-base-url",
            &rs_srv_m.origin,
        ],
        &env_ok_ref,
    );
    assert_eq!(rs_no_sum.0, 1);
    assert_eq!(py_no_sum, rs_no_sum);
    let _ = py_srv_m.finish();
    let _ = rs_srv_m.finish();

    // 5. Differential HTTP 400 error redaction on capture
    let err_body = b"{\"msg\":\"denied sk-ant-api03-leak ::error::boom\"}";
    let py_srv_e = MockServer::start(vec![http_response("400 Bad Request", "", err_body)]);
    let rs_srv_e = MockServer::start(vec![http_response("400 Bad Request", "", err_body)]);
    let py_err = run_py(
        &py_srv_e.origin,
        false,
        &[
            "capture",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--url",
            &url,
            "--snapshot",
            dir.path().join("e1.json").to_str().unwrap(),
        ],
        &env_ok_ref,
    );
    let rs_err = run_rs(
        &[
            "pr-review",
            "public",
            "capture",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--url",
            &url,
            "--snapshot",
            dir.path().join("e2.json").to_str().unwrap(),
            "--api-base-url",
            &rs_srv_e.origin,
        ],
        &env_ok_ref,
    );
    assert_eq!(rs_err.0, 1);
    assert_eq!(py_err, rs_err);
    assert!(!rs_err.2.contains("sk-ant-api03-leak"));
    assert!(!rs_err.2.contains("::"));
    let _ = py_srv_e.finish();
    let _ = rs_srv_e.finish();

    // 6. CLI guardrails: untrusted --api-base-url & --gitleaks-rules-sha256 without loopback
    let bad_origin = cli_env(
        dir.path(),
        &[
            "pr-review",
            "public",
            "gate",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--url",
            &url,
            "--api-base-url",
            "https://attacker.example/",
        ],
        "",
        &env_ok_ref,
    );
    assert_eq!(bad_origin.code, 1);
    assert_eq!(
        bad_origin.stderr,
        "Public PR review failed: untrusted_api_origin\n"
    );

    let bad_override = cli_env(
        dir.path(),
        &[
            "pr-review",
            "public",
            "capture",
            "--policy",
            policy_path.to_str().unwrap(),
            "--policy-sha",
            &psha,
            "--url",
            &url,
            "--gitleaks-rules-sha256",
            &rules_sha,
        ],
        "",
        &env_ok_ref,
    );
    assert_eq!(bad_override.code, 1);
    assert_eq!(
        bad_override.stderr,
        "Public PR review failed: untrusted_api_origin\n"
    );
}
