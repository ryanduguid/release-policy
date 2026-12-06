// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `release-policy pr-review-public gate` against `scripts/pr_review_public.py
//! gate`. Each case states the answer; on Unix the script runs on the same
//! arguments, environment and files and must give the same exit status,
//! stdout and stderr byte for byte. Neither may write a file.

use sha2::Digest;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const URL: &str = "https://github.com/ryanduguid/release-policy/pull/375";
const SECRET: &str = "ghp_SENTINELsecretVALUE0123456789abcdef";
const POLICY: &str = concat!(
    r#"{"schema":1,"mode":"advisory","models":["claude-opus-5-5","claude-sonnet-5-5"],"#,
    r#""prices":{"claude-opus-5-5":{"input":4,"output":20},"claude-sonnet-5-5":{"input":2,"output":10}},"#,
    r#""private_repositories":false,"max_review_usd":3,"max_chunks":12,"chunk_bytes":180000,"#,
    r#""output_tokens":16000,"instructions":"Review.""#
);

/// The dispatch identity the script requires, as `(name, value)` pairs.
fn caller() -> Vec<(String, String)> {
    [
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_EVENT_NAME", "workflow_dispatch"),
        ("GITHUB_REPOSITORY", "ryanduguid/release-policy"),
        ("GITHUB_REPOSITORY_ID", "1336599635"),
        ("GITHUB_REPOSITORY_OWNER_ID", "152749594"),
        ("GITHUB_ACTOR_ID", "152749594"),
        ("GITHUB_REF", "refs/heads/main"),
        ("GITHUB_RUN_ATTEMPT", "1"),
        (
            "GITHUB_WORKFLOW_REF",
            "ryanduguid/release-policy/.github/workflows/pr-review-central.yml@refs/heads/main",
        ),
        (
            "GITHUB_WORKFLOW_SHA",
            "0123456789abcdef0123456789abcdef01234567",
        ),
        ("GITHUB_RUN_ID", "98765"),
        ("GH_TOKEN", SECRET),
        ("GITHUB_TOKEN", SECRET),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// A working directory holding `policy.json` with `text`.
fn workspace(text: &[u8]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("policy.json"), text).unwrap();
    dir
}

/// The base policy with `field` set again to the raw JSON `value`: a
/// repeated key keeps its first place and its last value, as in Python.
fn policy_with(field: &str, value: &str) -> Vec<u8> {
    format!(r#"{POLICY},"{field}":{value}}}"#).into_bytes()
}

fn gate_args(extra: &[&str]) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "gate",
        "--url",
        URL,
        "--policy",
        "policy.json",
        "--policy-sha",
    ]
    .map(OsString::from)
    .to_vec();
    args.push("a".repeat(40).into());
    args.extend(extra.iter().map(OsString::from));
    args
}

/// Every file under `root` with a digest of its contents, to show nothing
/// was written.
fn tree(root: &Path) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            match std::fs::symlink_metadata(&path).unwrap() {
                m if m.is_dir() => pending.push(path),
                // An unreadable file stands for itself by its size.
                m if m.is_file() => {
                    let bytes =
                        std::fs::read(&path).unwrap_or_else(|_| m.len().to_le_bytes().into());
                    found.push((path, format!("{:x}", sha2::Sha256::digest(bytes))));
                }
                _ => found.push((path, String::new())),
            }
        }
    }
    found.sort();
    found
}

/// Status, stdout and stderr of `program args` in `cwd` with only `env`,
/// PATH and the coverage profile path.
fn run(program: &[OsString], cwd: &Path, env: &[(String, String)]) -> (i32, String, String) {
    let mut command = Command::new(&program[0]);
    command.args(&program[1..]).current_dir(cwd).env_clear();
    for key in ["PATH", "SYSTEMROOT", "LLVM_PROFILE_FILE"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let out = command
        .envs(env.iter().map(|(k, v)| (k, v)))
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = |raw: Vec<u8>| String::from_utf8(raw).unwrap().replace("\r\n", "\n");
    (
        out.status.code().unwrap_or(-1),
        text(out.stdout),
        text(out.stderr),
    )
}

fn binary() -> OsString {
    env!("CARGO_BIN_EXE_release-policy").into()
}

/// The binary's answer must be `code` (`""` for success); on Unix the
/// script's must equal it. Neither run may change the working directory.
fn case(dir: &Path, args: &[OsString], env: &[(String, String)], code: &str) {
    let before = tree(dir);
    let mut program = vec![binary(), "pr-review-public".into()];
    program.extend(args.iter().cloned());
    let got = run(&program, dir, env);
    let stderr = if code.is_empty() {
        String::new()
    } else {
        format!("Public PR review failed: {code}\n")
    };
    assert_eq!(
        got,
        (i32::from(!code.is_empty()), String::new(), stderr),
        "{args:?}"
    );
    assert!(!got.2.contains(SECRET));
    assert_eq!(tree(dir), before, "{args:?} wrote a file");
    #[cfg(unix)]
    {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/pr_review_public.py");
        let mut python = vec!["python3".into(), script.into_os_string()];
        python.extend(args.iter().cloned());
        assert_eq!(run(&python, dir, env), got, "script differs: {args:?}");
        assert_eq!(tree(dir), before, "{args:?}: the script wrote a file");
    }
}

/// Run the gate with the base arguments and environment on `policy`.
fn policy_case(policy: &[u8], code: &str) {
    let dir = workspace(policy);
    case(dir.path(), &gate_args(&[]), &caller(), code);
}

#[test]
fn a_valid_dispatch_passes_silently() {
    policy_case(format!("{POLICY}}}").as_bytes(), "");
    let real =
        std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/pr-review-policy.json"));
    policy_case(&real.unwrap(), "");
}

#[test]
fn policy_values_follow_python_equality_and_types() {
    // Python's int-to-float conversion overflows from 2**1024 - 2**970.
    let edge =
        (num_bigint::BigUint::from(1u8) << 1024u32) - (num_bigint::BigUint::from(1u8) << 970u32);
    let below = (&edge - 1u8).to_string();
    let edge = edge.to_string();
    for (field, value, code) in [
        ("schema", "true", ""),
        ("schema", "1.0", ""),
        ("schema", "1e0", ""),
        ("schema", "2", "unsupported_policy"),
        ("schema", r#""1""#, "unsupported_policy"),
        ("mode", r#""Advisory""#, "unsupported_policy"),
        (
            "models",
            r#"["claude-sonnet-5-5","claude-opus-5-5"]"#,
            "forbidden_model_or_fallback",
        ),
        (
            "models",
            r#"{"claude-opus-5-5":1,"claude-sonnet-5-5":2}"#,
            "",
        ),
        (
            "models",
            r#""claude-opus-5-5""#,
            "forbidden_model_or_fallback",
        ),
        ("models", "null", "invalid_input_or_runtime"),
        ("models", "[]", "forbidden_model_or_fallback"),
        ("private_repositories", "0", "private_routes_not_qualified"),
        ("max_review_usd", "3.0", ""),
        (
            "max_review_usd",
            "3.0000000001",
            "invalid_budget_or_size_limit",
        ),
        ("max_review_usd", "0", "invalid_budget_or_size_limit"),
        ("max_review_usd", "true", "invalid_budget_or_size_limit"),
        ("max_review_usd", r#""3""#, "invalid_budget_or_size_limit"),
        ("max_review_usd", "1e400", "invalid_budget_or_size_limit"),
        ("max_review_usd", "NaN", "invalid_budget_or_size_limit"),
        (
            "max_review_usd",
            "-Infinity",
            "invalid_budget_or_size_limit",
        ),
        ("max_review_usd", edge.as_str(), "invalid_input_or_runtime"),
        (
            "max_review_usd",
            below.as_str(),
            "invalid_budget_or_size_limit",
        ),
        ("max_chunks", "12.0", "non_integer_size_limit"),
        ("max_chunks", "13", "invalid_budget_or_size_limit"),
        ("chunk_bytes", "180001", "invalid_budget_or_size_limit"),
        ("output_tokens", "1", ""),
        ("output_tokens", "16000.0", "non_integer_size_limit"),
        ("instructions", "null", "invalid_review_instructions"),
    ] {
        policy_case(&policy_with(field, value), code);
    }
    let long = |c: &str, n: usize| policy_with("instructions", &format!(r#""{}""#, c.repeat(n)));
    policy_case(&long("é", 8000), "");
    policy_case(&long("x", 8001), "invalid_review_instructions");
    policy_case(
        &policy_with("max_chunks", &"9".repeat(5000)),
        "invalid_input_or_runtime",
    );
}

#[test]
fn prices_need_both_models_with_bounded_input_and_output() {
    let entry = r#"{"input":25,"output":0.5}"#;
    let pair = |a: &str, b: &str| format!(r#"{{"claude-opus-5-5":{a},"claude-sonnet-5-5":{b}}}"#);
    for (value, code) in [
        (pair(entry, entry), ""),
        (r#""claude-opus-5-5""#.into(), "invalid_price_ceiling"),
        (
            r#"["claude-opus-5-5","claude-sonnet-5-5"]"#.into(),
            "invalid_input_or_runtime",
        ),
        (
            r#"["claude-opus-5-5",null]"#.into(),
            "invalid_price_ceiling",
        ),
        (
            r#"[["claude-opus-5-5"]]"#.into(),
            "invalid_input_or_runtime",
        ),
        ("1".into(), "invalid_input_or_runtime"),
        (pair(r#"{"input":4}"#, entry), "invalid_price_ceiling"),
        (
            pair(r#"{"input":4,"output":25.5}"#, entry),
            "invalid_price_ceiling",
        ),
        (
            pair(r#"{"input":0,"output":1}"#, entry),
            "invalid_price_ceiling",
        ),
        (
            pair(r#"["input","output"]"#, entry),
            "invalid_input_or_runtime",
        ),
        (
            pair(entry, r#"{"input":1,"output":1,"cache":1}"#),
            "invalid_price_ceiling",
        ),
        (
            format!(r#"{{"x":{entry},{}"#, &pair(entry, entry)[1..]),
            "invalid_price_ceiling",
        ),
    ] {
        policy_case(&policy_with("prices", &value), code);
    }
}

#[test]
fn malformed_oversized_and_encoded_policies() {
    let runtime = "invalid_input_or_runtime";
    for (text, code) in [
        (b"[]".to_vec(), runtime),
        (b"{}".to_vec(), runtime),
        (br#"{"schema":2}"#.to_vec(), "unsupported_policy"),
        (br#"{"schema":1,"mode":"advisory"}"#.to_vec(), runtime),
        (b"{".to_vec(), runtime),
        (Vec::new(), runtime),
        (b"\xff{}".to_vec(), runtime),
        (
            [b"\xef\xbb\xbf", format!("{POLICY}}}").as_bytes()].concat(),
            "",
        ),
    ] {
        policy_case(&text, code);
    }
    let utf16: Vec<u8> = [0xff, 0xfe]
        .into_iter()
        .chain(
            format!("{POLICY}}}")
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect();
    policy_case(&utf16, "");
    let mut padded = format!("{POLICY}}}").into_bytes();
    padded.resize(12_000_000, b' ');
    policy_case(&padded, "");
    padded.push(b' ');
    policy_case(&padded, "oversized_json");
}

#[test]
fn the_caller_must_be_the_central_main_dispatch() {
    let dir = workspace(format!("{POLICY}}}").as_bytes());
    let names: Vec<String> = caller().into_iter().map(|(k, _)| k).take(11).collect();
    for (i, name) in names.iter().enumerate() {
        let code = if i < 9 {
            "untrusted_central_dispatch"
        } else {
            "invalid_caller_identity"
        };
        for value in [None, Some("x")] {
            let mut env = caller();
            env.retain(|(k, _)| k != name);
            env.extend(value.map(|v| (name.clone(), v.to_string())));
            case(dir.path(), &gate_args(&[]), &env, code);
        }
    }
    for (name, value, code) in [
        (
            "GITHUB_WORKFLOW_SHA",
            "0123456789ABCDEF0123456789abcdef01234567",
            "invalid_caller_identity",
        ),
        ("GITHUB_RUN_ID", "0", "invalid_caller_identity"),
        (
            "GITHUB_RUN_ID",
            "123456789012345678901",
            "invalid_caller_identity",
        ),
        ("GITHUB_RUN_ID", "12345678901234567890", ""),
    ] {
        let mut env = caller();
        env.retain(|(k, _)| k != name);
        env.push((name.into(), value.into()));
        case(dir.path(), &gate_args(&[]), &env, code);
    }
}

#[test]
fn urls_follow_the_script_pattern_and_bounds() {
    let dir = workspace(format!("{POLICY}}}").as_bytes());
    let long_name = format!("https://github.com/a/{}/pull/1", "x".repeat(100));
    let too_long = format!("https://github.com/a/b/pull/1?{}", "x".repeat(500));
    for (url, code) in [
        ("https://github.com/a/.../pull/2147483647", ""),
        (long_name.as_str(), ""),
        (
            "https://github.com/a/b/pull/2147483648",
            "invalid_public_pr_url",
        ),
        ("https://github.com/a/b/pull/0", "invalid_public_pr_url"),
        ("https://github.com/a/b/pull/1/", "invalid_public_pr_url"),
        ("https://github.com/a/../pull/1", "invalid_public_pr_url"),
        ("https://github.com/a/./pull/1", "invalid_public_pr_url"),
        ("https://github.com/-a/b/pull/1", "invalid_public_pr_url"),
        ("http://github.com/a/b/pull/1", "invalid_public_pr_url"),
        ("https://GitHub.com/a/b/pull/1", "invalid_public_pr_url"),
        (
            "https://github.com/a/b/pull/\u{663}",
            "invalid_public_pr_url",
        ),
        (too_long.as_str(), "invalid_public_pr_url"),
        ("", "invalid_public_pr_url"),
    ] {
        let mut args = gate_args(&[]);
        args[2] = url.into();
        case(dir.path(), &args, &caller(), code);
    }
}

#[test]
fn arguments_are_read_in_the_script_order() {
    let dir = workspace(format!("{POLICY}}}").as_bytes());
    let env = caller();
    let sha = "a".repeat(40);
    let with = |args: &[&str]| args.iter().map(OsString::from).collect::<Vec<_>>();
    for (args, code) in [
        (
            with(&["gate", "--policy", "policy.json", "--policy-sha", &sha]),
            "invalid_public_pr_url",
        ),
        (
            with(&[
                "--policy=policy.json",
                "--url",
                URL,
                "--policy-sha",
                &sha,
                "gate",
            ]),
            "",
        ),
        (
            gate_args(&["--mode", "x", "--mode", "central_public_report_v1"]),
            "",
        ),
        (gate_args(&["--mode", "other"]), "unknown_review_mode"),
        (
            gate_args(&["--policy-sha", &sha.to_uppercase()]),
            "invalid_policy_sha",
        ),
        (
            gate_args(&["--policy-sha", &format!("{SECRET}{sha}")]),
            "invalid_policy_sha",
        ),
        (
            gate_args(&[
                "--snapshot",
                "missing/s.json",
                "--report",
                "r.json",
                "--betterleaks",
                "/none",
                "--gitleaks-rules",
                "x",
            ]),
            "",
        ),
    ] {
        case(dir.path(), &args, &env, code);
    }
    // The mode is checked before the caller, the policy before its commit.
    case(
        dir.path(),
        &gate_args(&["--mode", SECRET]),
        &[],
        "unknown_review_mode",
    );
    let bad = workspace(&policy_with("schema", "2"));
    case(
        bad.path(),
        &gate_args(&["--policy-sha", "x", "--url", SECRET]),
        &env,
        "unsupported_policy",
    );
}

#[test]
fn the_policy_path_is_read_as_pathlib_reads_it() {
    let dir = workspace(format!("{POLICY}}}").as_bytes());
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    let env = caller();
    for (path, code) in [
        ("policy.json/", ""),
        ("./policy.json", ""),
        ("sub/../policy.json", ""),
        ("sub", "invalid_input_or_runtime"),
        ("missing.json", "invalid_input_or_runtime"),
        ("", "invalid_input_or_runtime"),
    ] {
        let mut args = gate_args(&[]);
        args[4] = path.into();
        case(dir.path(), &args, &env, code);
    }
}

/// A symlinked policy is followed, as the script followed it; a loop or a
/// dangling link fails; options the gate does not read are never opened.
#[cfg(unix)]
#[test]
fn symlinks_are_followed_and_unread_options_are_never_opened() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let outside = workspace(format!("{POLICY}}}").as_bytes());
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    symlink(outside.path().join("policy.json"), root.join("policy.json")).unwrap();
    symlink(root.join("loop"), root.join("loop")).unwrap();
    symlink(root.join("gone"), root.join("dangling")).unwrap();
    std::fs::write(root.join("locked.json"), "{}").unwrap();
    std::fs::set_permissions(
        root.join("locked.json"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let env = caller();
    let unread = [
        "--snapshot",
        "locked.json",
        "--report",
        "loop",
        "--gitleaks-rules",
        "dangling",
    ];
    case(root, &gate_args(&unread), &env, "");
    for path in ["loop", "dangling"] {
        let mut args = gate_args(&[]);
        args[4] = path.into();
        case(root, &args, &env, "invalid_input_or_runtime");
    }
}

/// A closed stdout changes nothing: the gate writes only to stderr.
#[cfg(unix)]
#[test]
fn a_closed_stdout_changes_nothing() {
    let dir = workspace(format!("{POLICY}}}").as_bytes());
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/pr_review_public.py");
    for (mode, code) in [("central_public_report_v1", 0), ("other", 1)] {
        let mut args: Vec<OsString> = vec![
            "sh".into(),
            "-c".into(),
            r#"exec "$@" >&-"#.into(),
            "sh".into(),
        ];
        let tail = gate_args(&["--mode", mode]);
        let mut rust = args.clone();
        rust.extend([binary(), "pr-review-public".into()]);
        rust.extend(tail.iter().cloned());
        args.extend(["python3".into(), script.clone().into_os_string()]);
        args.extend(tail);
        let got = run(&rust, dir.path(), &caller());
        assert_eq!(got.0, code);
        assert_eq!(run(&args, dir.path(), &caller()), got);
    }
}

#[test]
fn capture_and_summary_are_not_ported() {
    let dir = workspace(format!("{POLICY}}}").as_bytes());
    for command in ["capture", "summary"] {
        let mut args = gate_args(&[]);
        args[0] = command.into();
        let mut program = vec![binary(), "pr-review-public".into()];
        program.extend(args);
        let (code, stdout, stderr) = run(&program, dir.path(), &caller());
        assert_eq!((code, stdout.as_str()), (2, ""));
        assert!(
            stderr.contains("invalid value") && !stderr.contains(SECRET),
            "{stderr}"
        );
    }
}
