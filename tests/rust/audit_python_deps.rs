// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit, CLI and differential parity tests for `audit-python-deps`
//! (`scripts/audit_python_deps.sh`).
mod support;

use release_policy::audit::{
    AuditError, AuditResult, CmdOutput, CommandRunner, Io,
    python_deps::{
        PythonAuditConfig, audit_python_deps_with, find_executable, resolve_uv_lock,
        workspace_glob_match,
    },
};
use serde_json::json;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use support::{FakeGh, cli, cli_env, rule, symlink, tempdir};

type Responder = Box<dyn FnMut(&Path, &str, &[&str]) -> AuditResult<CmdOutput>>;

struct ScriptedRunner {
    calls: Vec<(PathBuf, String, Vec<String>)>,
    responder: Responder,
}

impl ScriptedRunner {
    fn new(
        responder: impl FnMut(&Path, &str, &[&str]) -> AuditResult<CmdOutput> + 'static,
    ) -> Self {
        Self {
            calls: Vec::new(),
            responder: Box::new(responder),
        }
    }
}

impl CommandRunner for ScriptedRunner {
    fn run(&mut self, cwd: &Path, program: &OsStr, args: &[&OsStr]) -> AuditResult<CmdOutput> {
        let prog = program.to_string_lossy().into_owned();
        let owned: Vec<String> = args
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        self.calls
            .push((cwd.to_path_buf(), prog.clone(), owned.clone()));
        (self.responder)(cwd, &prog, &refs)
    }
}

fn test_config(max_attempts: &str, retry_delay: &str) -> PythonAuditConfig {
    PythonAuditConfig {
        scanner: "osv-scanner".into(),
        max_attempts: max_attempts.into(),
        retry_delay: retry_delay.into(),
    }
}

#[test]
fn workspace_glob_matcher_covers_stars_question_double_star_and_char_classes() {
    assert!(workspace_glob_match("packages/demo-member", "packages/*"));
    assert_eq!(
        workspace_glob_match("packages/demo-member", "packages/Demo*"),
        cfg!(windows)
    );
    assert!(workspace_glob_match("packages/a/b/c", "packages/**"));
    assert!(workspace_glob_match("packages/demo", "./packages/demo/"));
    assert!(workspace_glob_match("packages/demo", "packages/./demo"));
    assert!(workspace_glob_match("pkg/a1", "pkg/a?"));
    assert!(workspace_glob_match("pkg/b", "pkg/[a-c]"));
    assert!(!workspace_glob_match("pkg/d", "pkg/[a-c]"));
    assert!(workspace_glob_match("pkg/x", "pkg/[!a-c]"));
    // fnmatch/glob only negates with [!...] — ^ is literal inside [...].
    assert!(workspace_glob_match("pkg/^", "pkg/[^a]"));
    assert!(!workspace_glob_match("pkg/b", "pkg/[^a]"));
    assert!(workspace_glob_match("pkg/a", "pkg/[abc]"));
    assert!(workspace_glob_match("pkg/[unclosed", "pkg/[unclosed"));
    assert!(!workspace_glob_match("pkg/a", "pkg/["));
    assert!(workspace_glob_match("a/b", "**/b"));
    assert!(!workspace_glob_match("a/b/c", "a/*"));
    // Exercise memoisation cache hits in both segment and path matchers.
    assert!(!workspace_glob_match("aaaaab", "*a*a*c"));
    assert!(!workspace_glob_match("a/b/c/d", "**/**/**/z"));
}

#[test]
fn resolve_uv_lock_matches_workspace_rules_and_rejects_ambiguous_or_escaped_paths() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let demo_ws = repo_root.join("fixtures").join("demo-workspace");
    let resolved_ws = resolve_uv_lock(&demo_ws, "packages/demo-member").unwrap();
    assert_eq!(
        release_policy::py::resolve(Path::new(&resolved_ws)),
        release_policy::py::resolve(&demo_ws.join("uv.lock"))
    );
    let demo_pkg = repo_root.join("fixtures").join("demo-pkg");
    let resolved_pkg = resolve_uv_lock(&demo_pkg, ".").unwrap();
    assert_eq!(
        release_policy::py::resolve(Path::new(&resolved_pkg)),
        release_policy::py::resolve(&demo_pkg.join("uv.lock"))
    );

    // Workspace member ignores decoy clean member-local uv.lock.
    let dir = tempdir();
    let ws = dir.path().join("ws");
    let member = ws.join("packages").join("demo");
    let excluded = ws.join("packages").join("standalone");
    let unlisted = ws.join("other").join("unlisted");
    std::fs::create_dir_all(&member).unwrap();
    std::fs::create_dir_all(&excluded).unwrap();
    std::fs::create_dir_all(&unlisted).unwrap();
    std::fs::write(
        ws.join("pyproject.toml"),
        "[tool.uv.workspace]\nmembers = [\"packages/*\"]\nexclude = [\"packages/standalone\"]\n",
    )
    .unwrap();
    std::fs::write(ws.join("uv.lock"), "version = 1\n").unwrap();
    std::fs::write(member.join("uv.lock"), "version = 1\n").unwrap();
    std::fs::write(excluded.join("uv.lock"), "version = 1\n").unwrap();

    let got_member = resolve_uv_lock(&ws, "packages/demo").unwrap();
    assert_eq!(
        release_policy::py::resolve(Path::new(&got_member)),
        release_policy::py::resolve(&ws.join("uv.lock"))
    );
    let got_excluded = resolve_uv_lock(&ws, "packages/standalone").unwrap();
    assert_eq!(
        release_policy::py::resolve(Path::new(&got_excluded)),
        release_policy::py::resolve(&excluded.join("uv.lock"))
    );
    #[cfg(windows)]
    {
        std::fs::write(
            ws.join("pyproject.toml"),
            "[tool.uv.workspace]\nmembers = [\"packages/Demo*\"]\n",
        )
        .unwrap();
        assert_eq!(resolve_uv_lock(&ws, "packages/demo").unwrap(), got_member);
    }
    let err_amb = resolve_uv_lock(&ws, "other/unlisted").unwrap_err();
    assert_eq!(err_amb.code, 1);
    assert!(err_amb.message.contains("ambiguous uv workspace layout"));
    assert!(err_amb.message.contains("workspace root '.'"));

    // Nested workspace root reports relative workspace root path in ambiguous error.
    let nested_ws = ws.join("subws");
    let nested_unlisted = nested_ws.join("misc");
    std::fs::create_dir_all(&nested_unlisted).unwrap();
    std::fs::write(
        nested_ws.join("pyproject.toml"),
        "[tool.uv.workspace]\nmembers = [\"apps/*\"]\n",
    )
    .unwrap();
    let err_nested = resolve_uv_lock(&ws, "subws/misc").unwrap_err();
    assert!(err_nested.message.contains("workspace root 'subws'"));

    // Missing workspace uv.lock fails.
    std::fs::remove_file(ws.join("uv.lock")).unwrap();
    assert!(
        resolve_uv_lock(&ws, "packages/demo")
            .unwrap_err()
            .message
            .contains("missing or non-regular workspace uv.lock")
    );

    // Standalone nested package must not fall back to repo root uv.lock.
    let plain = dir.path().join("plain");
    let sub = plain.join("packages").join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(plain.join("pyproject.toml"), "[project]\nname = \"root\"\n").unwrap();
    std::fs::write(plain.join("uv.lock"), "version = 1\n").unwrap();
    assert!(
        resolve_uv_lock(&plain, "packages/sub")
            .unwrap_err()
            .message
            .contains("no regular uv.lock found")
    );

    // Escape (both relative `..` and absolute) and missing dir refusals.
    assert!(
        resolve_uv_lock(&plain, "../outside")
            .unwrap_err()
            .message
            .contains("escapes repository root")
    );
    assert!(
        resolve_uv_lock(&plain, &dir.path().to_string_lossy())
            .unwrap_err()
            .message
            .contains("escapes repository root")
    );
    assert!(
        resolve_uv_lock(&plain, "./does-not-exist")
            .unwrap_err()
            .message
            .contains("does not exist")
    );

    // Malformed UTF-8, malformed TOML, malformed workspace table, non-string glob pattern.
    let bad = dir.path().join("bad-toml");
    std::fs::create_dir_all(bad.join("pkg")).unwrap();
    std::fs::write(bad.join("pyproject.toml"), [0xFFu8, 0xFE]).unwrap();
    assert!(
        resolve_uv_lock(&bad, "pkg")
            .unwrap_err()
            .message
            .contains("failed to parse")
    );
    std::fs::write(bad.join("pyproject.toml"), "not = = toml").unwrap();
    assert!(
        resolve_uv_lock(&bad, "pkg")
            .unwrap_err()
            .message
            .contains("failed to parse")
    );

    std::fs::write(
        bad.join("pyproject.toml"),
        "[tool.uv]\nworkspace = \"not-a-table\"\n",
    )
    .unwrap();
    assert!(
        resolve_uv_lock(&bad, "pkg")
            .unwrap_err()
            .message
            .contains("malformed")
    );

    std::fs::write(
        bad.join("pyproject.toml"),
        "[tool.uv.workspace]\nmembers = \"not-a-list\"\n",
    )
    .unwrap();
    assert!(
        resolve_uv_lock(&bad, "pkg")
            .unwrap_err()
            .message
            .contains("malformed")
    );

    std::fs::write(
        bad.join("pyproject.toml"),
        "[tool.uv.workspace]\nmembers = [123]\n",
    )
    .unwrap();
    assert!(
        resolve_uv_lock(&bad, "pkg")
            .unwrap_err()
            .message
            .contains("invalid workspace glob")
    );

    // Symlinked component or ancestor pyproject.toml refused (when host permits symlinks).
    let sym_repo = dir.path().join("sym-repo");
    let sym_sub = sym_repo.join("sub");
    std::fs::create_dir_all(&sym_sub).unwrap();
    let target = dir.path().join("outside.toml");
    std::fs::write(&target, "[project]\nname = \"x\"\n").unwrap();
    std::fs::write(sym_sub.join("uv.lock"), "version = 1\n").unwrap();
    if symlink(&target, &sym_sub.join("pyproject.toml")) {
        assert!(
            resolve_uv_lock(&sym_repo, "sub")
                .unwrap_err()
                .message
                .contains("refusing symlinked pyproject.toml")
        );
        std::fs::remove_file(sym_sub.join("pyproject.toml")).unwrap();
        assert!(symlink(&target, &sym_repo.join("pyproject.toml")));
        assert!(
            resolve_uv_lock(&sym_repo, "sub")
                .unwrap_err()
                .message
                .contains("refusing symlinked pyproject.toml")
        );
    }

    // Intra-repo symlinked workspace member (packages/link -> ../real-pkg) matches members glob.
    let link_ws = dir.path().join("link-ws");
    let real_pkg = link_ws.join("real-pkg");
    std::fs::create_dir_all(&real_pkg).unwrap();
    std::fs::create_dir_all(link_ws.join("packages")).unwrap();
    std::fs::write(
        link_ws.join("pyproject.toml"),
        "[tool.uv.workspace]\nmembers = [\"packages/*\"]\n",
    )
    .unwrap();
    std::fs::write(link_ws.join("uv.lock"), "version = 1\n").unwrap();
    let linked = symlink(&real_pkg, &link_ws.join("packages").join("link"));
    #[cfg(unix)]
    assert!(linked, "Unix fixture must create the workspace alias");
    if linked {
        let got = resolve_uv_lock(&link_ws, "packages/link").unwrap();
        assert_eq!(resolve_uv_lock(&link_ws, "real-pkg").unwrap(), got);
        assert_eq!(
            release_policy::py::resolve(Path::new(&got)),
            release_policy::py::resolve(&link_ws.join("uv.lock"))
        );
    }
}

#[test]
fn resolve_uv_lock_covers_curdir_recursive_and_absolute_workspace_globs() {
    let dir = tempdir();

    // Non-Normal component (`./`) and recursive `**` matching both 0 and 1 intermediate dirs.
    let rec_ws = dir.path().join("rec-ws");
    std::fs::create_dir_all(rec_ws.join("packages").join("demo")).unwrap();
    std::fs::create_dir_all(rec_ws.join("packages").join("nested").join("demo")).unwrap();
    std::fs::write(
        rec_ws.join("pyproject.toml"),
        "[tool.uv.workspace]\nmembers = [\"./packages/**/demo\"]\n",
    )
    .unwrap();
    std::fs::write(rec_ws.join("uv.lock"), "version = 1\n").unwrap();
    let expected = release_policy::py::resolve(&rec_ws.join("uv.lock"));
    for rel in ["packages/demo", "packages/nested/demo"] {
        let got = resolve_uv_lock(&rec_ws, rel).unwrap();
        assert_eq!(release_policy::py::resolve(Path::new(&got)), expected);
    }

    // Absolute workspace glob pattern is refused.
    let abs_ws = dir.path().join("abs-ws");
    std::fs::create_dir_all(abs_ws.join("pkg")).unwrap();
    std::fs::write(
        abs_ws.join("pyproject.toml"),
        "[tool.uv.workspace]\nmembers = [\"/abs/pkg\"]\n",
    )
    .unwrap();
    assert!(
        resolve_uv_lock(&abs_ws, "pkg")
            .unwrap_err()
            .message
            .contains("workspace glob must be relative")
    );
}

#[test]
fn audit_python_deps_covers_all_orchestration_and_retry_cases() {
    let dir = tempdir();
    let req = dir.path().join("requirements-clean.txt");
    let req2 = dir.path().join("requirements-second.txt");
    let uv = dir.path().join("uv.lock");
    let bad = dir.path().join("pyproject.toml");
    std::fs::write(&req, "packaging==26.3\n").unwrap();
    std::fs::write(&req2, "build==1.2.2\n").unwrap();
    std::fs::write(&uv, "version = 1\n").unwrap();
    std::fs::write(&bad, "[project]\nname = \"x\"\n").unwrap();
    // Decoy consumer ignore config must never be used.
    std::fs::write(
        dir.path().join("osv-scanner.toml"),
        "[[IgnoredVulns]]\nid = \"GHSA-0000-0000-0000\"\n",
    )
    .unwrap();

    let req_s = req.to_string_lossy().into_owned();
    let req2_s = req2.to_string_lossy().into_owned();
    let uv_s = uv.to_string_lossy().into_owned();
    let bad_s = bad.to_string_lossy().into_owned();
    let missing_s = dir
        .path()
        .join("missing")
        .join("uv.lock")
        .to_string_lossy()
        .into_owned();

    // 1. Clean multi-file inventory with empty config isolation.
    let mut out = String::new();
    let mut err = String::new();
    let caller = dir.path().to_path_buf();
    let mut runner = ScriptedRunner::new(move |cwd, _prog, args| {
        assert_ne!(cwd, caller);
        let cfg_idx = args.iter().position(|&a| a == "--config").unwrap();
        let cfg_path = Path::new(args[cfg_idx + 1]);
        assert_eq!(std::fs::read(cfg_path).unwrap().len(), 0);
        assert!(args.contains(&"--no-resolve"));
        assert!(args.contains(&"--no-call-analysis=all"));
        assert!(args.contains(&"--all-vulns"));
        Ok(CmdOutput::from_streams(
            0,
            "Scanned lockfile and found 4 packages\n".into(),
            String::new(),
        ))
    });
    let mut slept = Vec::new();
    let mut sleep_fn = |d: Duration| slept.push(d);
    let mut out_fn = |s: &str| out.push_str(s);
    let mut err_fn = |s: &str| err.push_str(s);
    let mut io = Io {
        out: &mut out_fn,
        err: &mut err_fn,
    };
    audit_python_deps_with(
        &[req_s.clone(), uv_s.clone()],
        &test_config("1", "0"),
        false,
        &mut runner,
        &mut sleep_fn,
        &mut io,
    )
    .unwrap();
    assert_eq!(runner.calls.len(), 2);
    assert!(
        runner.calls[0]
            .2
            .iter()
            .any(|a| a.starts_with("requirements.txt:"))
    );
    assert!(runner.calls[1].2.iter().any(|a| a.starts_with("uv.lock:")));

    // 2. Known vulnerability (exit 1) does NOT retry and audits remaining files.
    let mut err2 = String::new();
    let mut out2 = String::new();
    let mut r_vuln = ScriptedRunner::new(|_, _, args| {
        let lock = args.last().unwrap();
        if lock.contains("requirements-clean.txt") {
            Ok(CmdOutput::from_streams(
                1,
                "Scanned lockfile and found 1 package\n".into(),
                String::new(),
            ))
        } else {
            Ok(CmdOutput::from_streams(
                0,
                "Scanned lockfile and found 1 package\n".into(),
                String::new(),
            ))
        }
    });
    let mut o2 = |s: &str| out2.push_str(s);
    let mut e2 = |s: &str| err2.push_str(s);
    let mut io2 = Io {
        out: &mut o2,
        err: &mut e2,
    };
    let mut slept2 = Vec::new();
    let mut sleep2 = |d| slept2.push(d);
    let res = audit_python_deps_with(
        &[req_s.clone(), req2_s.clone()],
        &test_config("3", "2"),
        false,
        &mut r_vuln,
        &mut sleep2,
        &mut io2,
    )
    .unwrap_err();
    assert_eq!(res.code, 1);
    assert_eq!(r_vuln.calls.len(), 2);
    assert!(slept2.is_empty());
    assert!(err2.contains("Python dependency audit failed for "));

    // 3. Transient error (exit 2) retries max_attempts times with delay.
    let run_case =
        |files: &[String], cfg: &PythonAuditConfig, check: bool, runner: &mut ScriptedRunner| {
            let mut out_s = String::new();
            let mut err_s = String::new();
            let mut slept = Vec::new();
            let res = {
                let mut o = |s: &str| out_s.push_str(s);
                let mut e = |s: &str| err_s.push_str(s);
                let mut io = Io {
                    out: &mut o,
                    err: &mut e,
                };
                let mut sl = |d| slept.push(d);
                audit_python_deps_with(files, cfg, check, runner, &mut sl, &mut io)
            };
            (res, out_s, err_s, slept)
        };

    let mut r_trans = ScriptedRunner::new(|_, _, _| {
        Ok(CmdOutput::from_streams(
            2,
            String::new(),
            "timeout\n".into(),
        ))
    });
    let (res3, _, err3, slept3) = run_case(
        std::slice::from_ref(&req_s),
        &test_config("2", "5"),
        false,
        &mut r_trans,
    );
    assert_eq!(res3.unwrap_err().code, 1);
    assert_eq!(r_trans.calls.len(), 2);
    assert_eq!(slept3, vec![Duration::from_secs(5)]);
    assert!(err3.contains("Transient OSV-Scanner error (exit 2)"));

    // 4. Exit 128 (zero sources) does not retry; exit 0 with 0 packages fails closed.
    let mut r_128 = ScriptedRunner::new(|_, _, _| {
        Ok(CmdOutput::from_streams(
            128,
            "found 0 packages\n".into(),
            String::new(),
        ))
    });
    let (res_128, _, _, slept_128) = run_case(
        std::slice::from_ref(&req_s),
        &test_config("3", "1"),
        false,
        &mut r_128,
    );
    assert_eq!(res_128.unwrap_err().code, 1);
    assert_eq!(r_128.calls.len(), 1);
    assert!(slept_128.is_empty());

    let mut r_zero = ScriptedRunner::new(|_, _, _| {
        Ok(CmdOutput::from_streams(
            0,
            "found 0 packages\n".into(),
            String::new(),
        ))
    });
    let (res_zero, _, err_zero, _) = run_case(
        std::slice::from_ref(&req_s),
        &test_config("1", "0"),
        false,
        &mut r_zero,
    );
    assert_eq!(res_zero.unwrap_err().code, 1);
    assert!(err_zero.contains("extracted zero packages"));

    // 5. Unsupported format, missing file and spawn error are reported cleanly.
    let mut r_spawn = ScriptedRunner::new(|_, _, _| Err(AuditError::fail("spawn boom")));
    let (res_sp, _, err_sp, _) = run_case(
        &[bad_s, missing_s, req_s.clone()],
        &test_config("1", "0"),
        false,
        &mut r_spawn,
    );
    assert_eq!(res_sp.unwrap_err().code, 1);
    assert!(err_sp.contains("unsupported Python lockfile format"));
    assert!(err_sp.contains("missing or non-regular lockfile"));
    assert!(err_sp.contains("spawn boom"));

    // 6. Empty args (64), missing scanner (127), invalid retry env (64).
    assert_eq!(
        run_case(&[], &test_config("1", "0"), false, &mut r_spawn)
            .0
            .unwrap_err()
            .code,
        64
    );
    let missing_scanner = PythonAuditConfig {
        scanner: dir
            .path()
            .join("no-such-scanner")
            .to_string_lossy()
            .into_owned(),
        max_attempts: "1".into(),
        retry_delay: "0".into(),
    };
    let err_127 = run_case(
        std::slice::from_ref(&req_s),
        &missing_scanner,
        true,
        &mut r_spawn,
    )
    .0
    .unwrap_err();
    assert_eq!(err_127.code, 127);
    assert!(err_127.message.contains("OSV-Scanner executable not found"));

    for (a, d) in [
        ("0", "0"),
        ("abc", "0"),
        ("1", "-1"),
        ("9999999999999999999999999", "0"),
        ("1", "9999999999999999999999999"),
    ] {
        let err_64 = run_case(
            std::slice::from_ref(&req_s),
            &test_config(a, d),
            false,
            &mut r_spawn,
        )
        .0
        .unwrap_err();
        assert_eq!(err_64.code, 64);
        assert!(err_64.message.contains("invalid retry configuration"));
    }

    // find_executable finds a real executable on PATH (both bare and exact filename) and rejects missing names.
    assert!(find_executable("git").is_some());
    assert!(find_executable(&format!("git{}", std::env::consts::EXE_SUFFIX)).is_some());
    assert!(find_executable("release-policy-no-such-exe-xyz").is_none());
    let fake_direct = FakeGh::program("osv-scanner", json!([]));
    let direct_exe = fake_direct
        .bin()
        .join(format!("osv-scanner{}", std::env::consts::EXE_SUFFIX));
    assert!(find_executable(&direct_exe.to_string_lossy()).is_some());
    // Explicit path without .exe suffix also resolves on Windows via find_candidate.
    assert!(find_executable(&fake_direct.bin().join("osv-scanner").to_string_lossy()).is_some());
}

#[test]
fn cli_audit_python_deps_covers_both_modes_and_exit_127() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let demo_ws = repo_root.join("fixtures").join("demo-workspace");
    let out = cli(
        repo_root,
        &[
            "audit_python_deps",
            "--resolve-uv-lock",
            &demo_ws.to_string_lossy(),
            "packages/demo-member",
        ],
        "",
    );
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.trim().ends_with("demo-workspace/uv.lock"));

    // Wrong arg count with --resolve-uv-lock -> 64.
    let bad_args = cli(
        repo_root,
        &["audit-python-deps", "--resolve-uv-lock", "."],
        "",
    );
    assert_eq!(bad_args.code, 64);

    // Missing scanner via OSV_SCANNER_BIN -> 127.
    let dir = tempdir();
    let req = dir.path().join("requirements-test.txt");
    std::fs::write(&req, "packaging==26.3\n").unwrap();
    let not_found = cli_env(
        dir.path(),
        &["audit-python-deps", &req.to_string_lossy()],
        "",
        &[(
            "OSV_SCANNER_BIN",
            &dir.path().join("missing-osv").to_string_lossy(),
        )],
    );
    assert_eq!(not_found.code, 127);
    assert!(
        not_found
            .stderr
            .contains("OSV-Scanner executable not found")
    );

    // Clean CLI run with fake scanner on PATH (exercises from_env + audit_python_deps).
    let fake_osv = FakeGh::program("osv-scanner", json!([]));
    let scanner_path = fake_osv
        .bin()
        .join(format!("osv-scanner{}", std::env::consts::EXE_SUFFIX));
    // Run with an unmatched rule so fake-gh exits 99, verifying SystemRunner invokes it
    // and retry logic runs cleanly with OSV_AUDIT_MAX_ATTEMPTS=1.
    let scenario = dir.path().join("scenario.json");
    std::fs::write(
        &scenario,
        json!({"rules": [], "log": dir.path().join("log")}).to_string(),
    )
    .unwrap();
    let ran = cli_env(
        dir.path(),
        &["audit-python-deps", &req.to_string_lossy()],
        "",
        &[
            ("OSV_SCANNER_BIN", &scanner_path.to_string_lossy()),
            ("OSV_AUDIT_MAX_ATTEMPTS", "1"),
            ("OSV_AUDIT_RETRY_DELAY", "0"),
            ("FAKE_GH_SCENARIO", &scenario.to_string_lossy()),
        ],
    );
    assert_eq!(ran.code, 1);
    assert!(ran.stderr.contains("Python dependency audit failed for "));
    let _ = rule;
}

/// Differential parity against the retained Stage 1 shell scripts when bash is
/// available: compares exit codes and key diagnostics across identical inputs.
#[test]
fn differential_parity_against_shell_scripts() {
    let bash = if cfg!(windows) {
        let git_bash = Path::new(r"C:\Program Files\Git\bin\bash.exe");
        if git_bash.is_file() {
            git_bash.to_path_buf()
        } else {
            return;
        }
    } else {
        PathBuf::from("bash")
    };
    if Command::new(&bash).arg("--version").output().is_err() {
        return;
    }
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let to_bash = |p: &Path| -> String {
        let s = p.to_string_lossy();
        if cfg!(windows) && s.len() >= 2 && s.as_bytes()[1] == b':' {
            let drive = (s.as_bytes()[0] as char).to_ascii_lowercase();
            format!("/{drive}{}", s[2..].replace('\\', "/"))
        } else {
            s.into_owned()
        }
    };

    // 1. audit_python_deps.sh --resolve-uv-lock parity on demo-workspace & demo-pkg.
    for (rel_root, src_dir) in [
        ("fixtures/demo-workspace", "packages/demo-member"),
        ("fixtures/demo-pkg", "."),
    ] {
        let root = repo_root.join(rel_root);
        let sh = Command::new(&bash)
            .args([
                &to_bash(&repo_root.join("scripts/audit_python_deps.sh")),
                "--resolve-uv-lock",
                &to_bash(&root),
                src_dir,
            ])
            .output()
            .unwrap();
        let rs = cli(
            repo_root,
            &[
                "audit-python-deps",
                "--resolve-uv-lock",
                &root.to_string_lossy(),
                src_dir,
            ],
            "",
        );
        assert_eq!(rs.code, sh.status.code().unwrap_or(-1));
        assert_eq!(
            release_policy::py::resolve(Path::new(rs.stdout.trim())),
            release_policy::py::resolve(Path::new(String::from_utf8_lossy(&sh.stdout).trim()))
        );
    }

    // 2. Exit-code parity for refusal cases across all 5 shell scripts.
    let dir = tempdir();
    let req = dir.path().join("requirements-x.txt");
    std::fs::write(&req, "packaging==26.3\n").unwrap();
    struct ParityCase<'a> {
        script: &'a str,
        sh_args: Vec<String>,
        rs_args: Vec<String>,
        extra_env: Vec<(&'a str, String)>,
    }
    let cases = [
        ParityCase {
            script: "scripts/audit_lockfiles.sh",
            sh_args: vec![
                "release".into(),
                to_bash(&dir.path().join("db")),
                to_bash(&req),
            ],
            rs_args: vec![
                "audit-lockfiles".into(),
                "release".into(),
                dir.path().join("db").to_string_lossy().into(),
                req.to_string_lossy().into(),
            ],
            extra_env: vec![],
        },
        ParityCase {
            script: "scripts/audit_binaries.sh",
            sh_args: vec![
                "change".into(),
                to_bash(&dir.path().join("db")),
                to_bash(&req),
            ],
            rs_args: vec![
                "audit-binaries".into(),
                "change".into(),
                dir.path().join("db").to_string_lossy().into(),
                req.to_string_lossy().into(),
            ],
            extra_env: vec![],
        },
        ParityCase {
            script: "scripts/audit_binary_canaries.sh",
            sh_args: vec![
                to_bash(&repo_root.join("canaries.json")),
                "relative-work".into(),
                to_bash(&dir.path().join("db")),
            ],
            rs_args: vec![
                "audit-binary-canaries".into(),
                repo_root.join("canaries.json").to_string_lossy().into(),
                "relative-work".into(),
                dir.path().join("db").to_string_lossy().into(),
            ],
            extra_env: vec![],
        },
        ParityCase {
            script: "scripts/audit_python_deps.sh",
            sh_args: vec![to_bash(&req)],
            rs_args: vec!["audit-python-deps".into(), req.to_string_lossy().into()],
            extra_env: vec![(
                "OSV_SCANNER_BIN",
                dir.path().join("no-scanner").to_string_lossy().into(),
            )],
        },
    ];
    for case in &cases {
        let mut sh_cmd = Command::new(&bash);
        sh_cmd
            .arg(to_bash(&repo_root.join(case.script)))
            .args(&case.sh_args);
        for (k, v) in &case.extra_env {
            sh_cmd.env(k, v);
        }
        let sh = sh_cmd.output().unwrap();
        let rs_refs: Vec<&str> = case.rs_args.iter().map(String::as_str).collect();
        let env_refs: Vec<(&str, &str)> = case
            .extra_env
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();
        let rs = cli_env(dir.path(), &rs_refs, "", &env_refs);
        assert_eq!(
            rs.code,
            sh.status.code().unwrap_or(-1),
            "parity mismatch on {}: sh stderr={}, rs stderr={}",
            case.script,
            String::from_utf8_lossy(&sh.stderr),
            rs.stderr
        );
    }
}
