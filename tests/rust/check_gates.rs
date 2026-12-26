// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `check-gates` against the consumers' gate test cases frozen in
//! `tests/rust/data/check_gates.json` (retired `tests/parity/check_gates.py`).

mod support;

use release_policy::check_gates::{
    Git, Names, base_jobs, job_ids, job_key, literal_name, matrix_values, parse_jobs,
    possible_context, workflow_modes,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

const CORPUS: &str = include_str!("data/check_gates.json");
const IDENTITY: [&str; 6] = [
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=fixture@example.invalid",
    "-c",
    "commit.gpgsign=false",
];

/// HEAD^1 and HEAD trees held in memory, answering the calls the check makes.
struct FakeGit {
    base: Map<String, Value>,
    head: Map<String, Value>,
}

impl Git for FakeGit {
    fn text(&self, args: &[&str]) -> Result<String, String> {
        let tree = |revision: &str| {
            if revision == "HEAD^1" {
                &self.base
            } else {
                &self.head
            }
        };
        if args[0] == "ls-tree" {
            let path = args[args.len() - 1];
            let found = tree(args[2]).contains_key(path);
            return Ok(if found {
                path.to_string()
            } else {
                String::new()
            });
        }
        let (revision, path) = args[1].split_once(':').unwrap();
        Ok(tree(revision)[path].as_str().unwrap().to_string())
    }

    fn base_paths(&self) -> Result<Vec<String>, String> {
        Ok(self.base.keys().cloned().chain([String::new()]).collect())
    }
}

fn listed(names: Names) -> Value {
    names.map_or(Value::Null, |names| json!(names))
}

fn names_of(value: &Value) -> Names {
    value.as_array().map(|names| {
        names
            .iter()
            .map(|n| n.as_str().unwrap().to_string())
            .collect()
    })
}

fn outcome(result: Result<BTreeSet<String>, String>) -> Value {
    match result {
        Ok(ids) => json!({ "ok": ids }),
        Err(message) => json!({ "error": message }),
    }
}

/// The Rust library's answer to one reader case.
fn reader(case: &Value) -> Value {
    let text = |key: &str| case[key].as_str().unwrap();
    match text("kind") {
        "names" => parse_jobs(text("text")).map_or(Value::Null, |(jobs, unreadable)| {
            let jobs: Map<String, Value> = jobs
                .into_iter()
                .map(|(job, names)| (job, listed(names)))
                .collect();
            json!({ "jobs": jobs, "unreadable": unreadable })
        }),
        "possible" => {
            let names = match case.get("text") {
                Some(_) => parse_jobs(text("text")).unwrap().0[text("job")].clone(),
                None => names_of(&case["names"]),
            };
            json!(possible_context(&names, text("context")))
        }
        "literal" => json!(literal_name(text("text"))),
        "job_key" => json!(job_key(text("text"))),
        "matrix" => {
            let lines = release_policy::py::splitlines(text("text"));
            listed(matrix_values(&lines, text("key")))
        }
        "modes" => listed(workflow_modes(text("text"))),
        "job_ids" => outcome(job_ids(text("text"))),
        "base" => {
            let tree = |key: &str| {
                case.get(key)
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default()
            };
            let git = FakeGit {
                base: tree("base"),
                head: tree("head_tree"),
            };
            outcome(base_jobs(
                &git,
                text("workflow"),
                text("gate"),
                text("head"),
            ))
        }
        kind => panic!("unknown case kind {kind}"),
    }
}

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

/// The isolated environment a fixture and the binary run in; coverage runs
/// keep the profile path so the binary's runs are measured.
fn environment(home: &Path) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = ["PATH", "SystemRoot", "TEMP", "TMP", "LLVM_PROFILE_FILE"]
        .into_iter()
        .filter_map(|key| {
            std::env::var(key)
                .ok()
                .map(|value| (key.to_string(), value))
        })
        .collect();
    let home = home.to_string_lossy().into_owned();
    for (key, value) in [
        ("HOME", home.as_str()),
        ("USERPROFILE", home.as_str()),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", null_device()),
        ("GIT_CEILING_DIRECTORIES", home.as_str()),
    ] {
        env.push((key.to_string(), value.to_string()));
    }
    env
}

fn git(root: &Path, env: &[(String, String)], args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(root)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}

fn write_tree(root: &Path, files: &Map<String, Value>) {
    for (name, text) in files {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text.as_str().unwrap()).unwrap();
    }
}

/// Build the checkout: no Git, or a merge commit whose first parent holds `base`.
fn fixture(
    home: &Path,
    base: Option<&Map<String, Value>>,
    head: &Map<String, Value>,
) -> std::path::PathBuf {
    let root = home.join("repo");
    std::fs::create_dir(&root).unwrap();
    let env = environment(home);
    let Some(base) = base else {
        write_tree(&root, head);
        return root;
    };
    let commit = |message: &str| {
        let args = [
            &IDENTITY[..],
            &["commit", "--quiet", "--allow-empty", "-m", message],
        ]
        .concat();
        git(&root, &env, &args);
    };
    git(&root, &env, &["init", "--quiet", "--initial-branch=main"]);
    git(&root, &env, &["config", "core.autocrlf", "false"]);
    write_tree(&root, base);
    git(&root, &env, &["add", "--all"]);
    commit("Base fixture");
    git(&root, &env, &["checkout", "--quiet", "-b", "change"]);
    for name in base.keys() {
        std::fs::remove_file(root.join(name)).unwrap();
    }
    write_tree(&root, head);
    git(&root, &env, &["add", "--all"]);
    commit("Head fixture");
    git(&root, &env, &["checkout", "--quiet", "main"]);
    commit("Advance fixture");
    git(
        &root,
        &env,
        &[
            &IDENTITY[..],
            &[
                "merge",
                "--quiet",
                "--no-ff",
                "change",
                "-m",
                "Merge fixture",
            ],
        ]
        .concat(),
    );
    root
}

/// Run the binary in `root` with the isolated environment plus `extra`.
fn run(home: &Path, root: &Path, args: &[&str], extra: &[(String, String)]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .args(args)
        .current_dir(root)
        .env_clear()
        .envs(environment(home).iter().chain(extra).map(|(k, v)| (k, v)))
        .output()
        .unwrap();
    let text = |raw: Vec<u8>| String::from_utf8(raw).unwrap().replace("\r\n", "\n");
    json!({ "code": out.status.code().unwrap(), "stdout": text(out.stdout), "stderr": text(out.stderr) })
}

fn cli(case: &Value) -> Value {
    let home = support::tempdir();
    let root = fixture(
        home.path(),
        case["base"].as_object(),
        case["head"].as_object().unwrap(),
    );
    let mut args = vec!["check-gates"];
    args.extend(
        case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap()),
    );
    let env: Vec<(String, String)> = case["env"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect();
    let mut answer = run(home.path(), &root, &args, &env);
    if let Some(prefix) = case.get("stderr_prefix").and_then(Value::as_str)
        && answer["stderr"].as_str().unwrap().starts_with(prefix)
    {
        answer["stderr"] = json!(prefix);
    }
    answer
}

fn cases() -> Vec<Value> {
    serde_json::from_str(CORPUS).unwrap()
}

#[test]
fn reader_cases_match_the_python_answers() {
    let mut compared = 0;
    for case in cases().iter().filter(|case| case["kind"] != "cli") {
        assert_eq!(reader(case), case["expected"], "{}", case["name"]);
        compared += 1;
    }
    assert!(compared > 100, "{compared} reader cases");
}

#[test]
fn cli_cases_match_the_python_answers() {
    for case in cases().iter().filter(|case| case["kind"] == "cli") {
        if case.get("posix").and_then(Value::as_bool) == Some(true) && cfg!(windows) {
            continue;
        }
        assert_eq!(cli(case), case["expected"], "{}", case["name"]);
    }
}

#[test]
fn fails_closed_with_a_non_zero_exit() {
    // A missing file, an unreadable configuration and an unknown gate never pass.
    let gate = "name: fixture\n\non: pull_request\n\njobs:\n  gate:\n    runs-on: linux\n";
    let results = |value: &str| vec![("RESULTS".to_string(), value.to_string())];
    for (files, args, env) in [
        (
            json!({}),
            vec![".github/workflows/ci.yml", "gate"],
            results("{}"),
        ),
        (
            json!({ ".github/workflows/ci.yml": gate }),
            vec![".github/workflows/gone.yml", "gate"],
            results("{}"),
        ),
        (
            json!({ ".github/workflows/ci.yml": gate }),
            vec![".github/workflows/ci.yml", "gate"],
            results("{"),
        ),
        (
            json!({ ".github/workflows/ci.yml": gate }),
            vec![".github/workflows/ci.yml", "gate"],
            vec![],
        ),
        (
            json!({ ".github/workflows/ci.yml": gate }),
            vec![".github/workflows/ci.yml", "unknown"],
            results("{}"),
        ),
        (
            json!({ ".github/workflows/ci.yml": "jobs: {}\n" }),
            vec![".github/workflows/ci.yml", "gate"],
            results("{}"),
        ),
    ] {
        let home = support::tempdir();
        let root = fixture(home.path(), None, files.as_object().unwrap());
        let answer = run(
            home.path(),
            &root,
            &[&["check-gates"][..], &args].concat(),
            &env,
        );
        assert_eq!(answer["code"], 1, "{args:?}: {answer}");
        assert_eq!(
            answer["stderr"].as_str().unwrap().matches('\n').count(),
            1,
            "{answer}"
        );
    }
}

/// A quoted value may continue at column 0, where it once ended the jobs block
/// and hid every later job from the gate.
#[test]
fn a_value_continued_at_column_0_cannot_hide_a_job() {
    let workflow = |step: &str, after: &str| {
        format!(
            "on: push\njobs:\n  gate:\n    steps:\n      - run: {step}\n  hidden:\n    runs-on: x\n{after}"
        )
    };
    for step in [
        "\"echo a\nall\"",
        "'echo a\nall'",
        "\"echo a\n\tall\"",
        "\"echo a\u{2028}all\"",
        "\"echo a\nkey: all\"",
    ] {
        let error = job_ids(&workflow(step, "")).unwrap_err();
        assert!(
            error.starts_with("Cannot read the job key"),
            "{step}: {error}"
        );
    }
    let both = BTreeSet::from(["gate".to_string(), "hidden".to_string()]);
    for key in [
        "name",
        "run-name",
        "on",
        "permissions",
        "env",
        "defaults",
        "concurrency",
        "'env'",
    ] {
        let after = format!("{key}: x\n  ignored:\n");
        assert_eq!(
            job_ids(&workflow("exit 0", &after)),
            Ok(both.clone()),
            "{key}"
        );
    }
}

#[test]
fn undecodable_files_fail_with_one_line() {
    let home = support::tempdir();
    let root = home.path().join("repo");
    std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
    std::fs::write(root.join(".github/workflows/ci.yml"), b"\xffjobs:\n").unwrap();
    let env = [("RESULTS".to_string(), "{}".to_string())];
    let answer = run(
        home.path(),
        &root,
        &["check-gates", ".github/workflows/ci.yml", "gate"],
        &env,
    );
    assert_eq!(
        answer["stderr"],
        "UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff in position 0: invalid start byte\n"
    );

    // A base workflow Git cannot hand over as UTF-8 fails the same way.
    let answer = base_with(b"bad.yml", b"\xfe");
    assert_eq!(
        answer["stderr"],
        "UnicodeDecodeError: 'utf-8' codec can't decode byte 0xfe in position 0: invalid start byte\n"
    );
}

/// A pull request whose base also holds `.github/workflows/NAME` with CONTENTS.
fn base_with(name: &[u8], contents: &[u8]) -> Value {
    let gate = "name: fixture\n\non: pull_request\n\njobs:\n  gate:\n    runs-on: linux\n";
    let mut files = Map::new();
    files.insert(".github/workflows/ci.yml".into(), json!(gate));
    let home = support::tempdir();
    let root = fixture(home.path(), None, &files);
    let env = environment(home.path());
    git(&root, &env, &["init", "--quiet", "--initial-branch=main"]);
    #[cfg(unix)]
    let name = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name);
    #[cfg(not(unix))]
    let name = std::str::from_utf8(name).unwrap();
    std::fs::write(root.join(".github/workflows").join(name), contents).unwrap();
    git(&root, &env, &["add", "--all"]);
    git(
        &root,
        &env,
        &[&IDENTITY[..], &["commit", "--quiet", "-m", "Base"]].concat(),
    );
    git(
        &root,
        &env,
        &[
            &IDENTITY[..],
            &["commit", "--quiet", "--allow-empty", "-m", "Head"],
        ]
        .concat(),
    );
    let pr = [
        ("RESULTS".to_string(), "{}".to_string()),
        ("GITHUB_EVENT_NAME".to_string(), "pull_request".to_string()),
    ];
    run(
        home.path(),
        &root,
        &["check-gates", ".github/workflows/ci.yml", "gate"],
        &pr,
    )
}

// Linux file systems keep any bytes in a name; APFS and NTFS refuse these.
#[cfg(target_os = "linux")]
#[test]
fn undecodable_base_paths_fail_with_one_line() {
    let answer = base_with(b"\xff.yml", b"name: x\n");
    assert!(
        answer["stderr"]
            .as_str()
            .unwrap()
            .starts_with("UnicodeDecodeError"),
        "{answer}"
    );
}

#[test]
fn the_underscored_alias_and_help_reach_the_check() {
    let home = support::tempdir();
    let root = fixture(home.path(), None, &Map::new());
    let env = [("RESULTS".to_string(), "{}".to_string())];
    for args in [&["check_gates"][..], &["check-gates", "--help"]] {
        let answer = run(home.path(), &root, args, &env);
        assert_eq!(
            answer["stderr"],
            "ValueError: expected WORKFLOW GATE [--exempt JOB ...] [--no-results]\n"
        );
    }
}

/// A repository whose only workflow has the jobs `test` and `gate`, and a
/// `check-gates` command on it that passes the arguments and `RESULTS` as bytes.
fn run_raw(args: &[&std::ffi::OsStr], results: &std::ffi::OsStr) -> (i32, String) {
    let jobs = "on: push\njobs:\n  test:\n    runs-on: linux\n  gate:\n    runs-on: linux\n";
    let mut files = Map::new();
    files.insert(".github/workflows/ci.yml".into(), json!(jobs));
    let home = support::tempdir();
    let root = fixture(home.path(), None, &files);
    let out = Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .arg("check-gates")
        .args(args)
        .current_dir(&root)
        .env_clear()
        .envs(environment(home.path()))
        .env("RESULTS", results)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n");
    (out.status.code().unwrap(), stderr)
}

#[test]
fn a_leading_double_dash_is_an_argument_as_in_the_script() {
    let args = ["--", ".github/workflows/ci.yml", "gate"].map(std::ffi::OsStr::new);
    let results = std::ffi::OsStr::new(r#"{"test":{"result":"success"}}"#);
    // The control: without the `--` the fixture passes.
    assert_eq!(run_raw(&args[1..], results), (0, String::new()));
    let (code, stderr) = run_raw(&args, results);
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(
        stderr,
        "ValueError: expected WORKFLOW GATE [--exempt JOB ...] [--no-results]\n"
    );
}

// Linux file systems, arguments and environments carry any bytes.
#[cfg(target_os = "linux")]
#[test]
fn non_unicode_input_never_passes() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let args = [".github/workflows/ci.yml", "gate"].map(OsStr::new);
    // The script kept these keys apart as lone surrogates and failed on the
    // first; a lossy read here would merge them and let the last, a success, win.
    let results = b"{\"test\":{\"result\":\"success\"},\"a\xff\":{\"result\":\"failure\"},\"a\xfe\":{\"result\":\"success\"}}";
    let (code, stderr) = run_raw(&args, OsStr::from_bytes(results));
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(stderr, "release-policy: RESULTS is not valid Unicode\n");

    // An argument that is not UTF-8 is clap's usage error, exit 2.
    let args = [
        OsStr::from_bytes(b".github/workflows/ci\xff.yml"),
        OsStr::new("gate"),
    ];
    let (code, stderr) = run_raw(&args, OsStr::new("{}"));
    assert_eq!(code, 2, "{stderr}");
}
