// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `release-policy gates release`, `archive-release` and `release-inputs`
//! against `run_release_gates`, `run_archive_release_gates` and
//! `write_release_input_outputs` of `scripts/gates.sh`. A fake `gh` answers
//! both; on Unix the sourced shell function must give the same exit status,
//! stdout, gh calls and `GITHUB_OUTPUT` contents, and the same stderr unless a
//! case says otherwise.

mod support;

use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use support::{FakeGh, Repo};

const VERSION: &str = "X-GitHub-Api-Version: 2026-03-10";
const REPO: &str = "ryanduguid/example";
const OLD: &str = "1111111111111111111111111111111111111111";
const WORKFLOW_REF: &str = "ryanduguid/example/.github/workflows/release.yml@refs/tags/v1.2.3";

/// A failing run: arguments, gh answers, environment, stderr and gh calls.
type Case<'a> = (
    Vec<&'a str>,
    Value,
    Vec<(&'a str, Option<&'a str>)>,
    String,
    usize,
);

/// What one run gave: status, stdout, stderr, the output file and gh calls.
#[derive(Debug, PartialEq)]
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
    outputs: String,
    calls: Vec<Vec<String>>,
}

/// The shell function a composite ports.
fn function(gate: &str) -> &'static str {
    match gate {
        "release" => "run_release_gates",
        "archive-release" => "run_archive_release_gates",
        _ => "write_release_input_outputs",
    }
}

/// `gates <gate...>` in `root`, by the binary or (`shell`) the sourced shell
/// function, against `rules`. `GITHUB_OUTPUT` names a fresh file, read back
/// afterwards; `env` then sets a variable, or with `None` removes it.
fn run(
    root: &Path,
    gate: &[&str],
    rules: &Value,
    env: &[(&str, Option<&str>)],
    shell: bool,
) -> Run {
    let fake = FakeGh::new(rules.clone());
    let dir = support::tempdir();
    let outputs = dir.path().join("output");
    let mut command = if shell {
        let mut command = Command::new("bash");
        command
            .arg("-c")
            .arg(r#". "$0"; "$@""#)
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/gates.sh"))
            .arg(function(gate[0]))
            .args(&gate[1..])
            .env("RELEASE_POLICY_BIN", env!("CARGO_BIN_EXE_release-policy"));
        command
    } else {
        let mut command = Command::new(env!("CARGO_BIN_EXE_release-policy"));
        command.arg("gates").args(gate);
        command
    };
    command
        .current_dir(root)
        .env_remove("GH")
        .envs(fake.env())
        .env("GITHUB_OUTPUT", &outputs)
        .env("GITHUB_WORKSPACE", "/workspace")
        .env("GITHUB_WORKFLOW_REF", WORKFLOW_REF);
    for (name, value) in env {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    let out = command.output().unwrap();
    let text = |raw: &[u8]| String::from_utf8_lossy(raw).replace("\r\n", "\n");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: text(&out.stdout),
        stderr: text(&out.stderr),
        outputs: std::fs::read_to_string(&outputs).unwrap_or_default(),
        calls: fake.calls(),
    }
}

/// The binary gives `expected` (status, stderr, outputs written) and prints
/// nothing; on Unix the shell gives the same status, stdout, outputs and gh
/// calls, and where `same_stderr` the same stderr.
fn check(
    root: &Path,
    gate: &[&str],
    rules: &Value,
    env: &[(&str, Option<&str>)],
    expected: (i32, &str, &str),
    same_stderr: bool,
) -> Run {
    let out = run(root, gate, rules, env, false);
    assert_eq!(
        (
            out.code,
            out.stdout.as_str(),
            out.stderr.as_str(),
            out.outputs.as_str()
        ),
        (expected.0, "", expected.1, expected.2),
        "{gate:?}"
    );
    #[cfg(unix)]
    {
        let shell = run(root, gate, rules, env, true);
        assert_eq!(
            (shell.code, &shell.stdout, &shell.outputs, &shell.calls),
            (out.code, &out.stdout, &out.outputs, &out.calls),
            "{gate:?}: {}",
            shell.stderr
        );
        if same_stderr {
            assert_eq!(shell.stderr, out.stderr, "{gate:?}");
        }
    }
    let _ = same_stderr;
    out
}

fn answer(args: &[&str], stdout: &str, stderr: &str, code: i32) -> Value {
    json!({"args": args, "stdout": stdout, "stderr": stderr, "code": code})
}

/// gh's answer for main's head, as `gate_main_contains` asks.
fn main_ref(stdout: &str, stderr: &str, code: i32) -> Value {
    let endpoint = format!("repos/{REPO}/git/ref/heads/main");
    let jq = r#"select(.ref == "refs/heads/main" and .object.type == "commit") | .object.sha"#;
    answer(
        &["api", "-H", VERSION, &endpoint, "--jq", jq],
        stdout,
        stderr,
        code,
    )
}

/// gh's answer for the releases named `tag`.
fn releases(tag: &str, stdout: &str) -> Value {
    let endpoint = format!("repos/{REPO}/releases?per_page=100");
    let jq = format!(r#".[] | select(.tag_name == "{tag}") | .id"#);
    answer(
        &["api", "--paginate", "-H", VERSION, &endpoint, "--jq", &jq],
        stdout,
        "",
        0,
    )
}

/// main at `head` and no release for any of `tags`.
fn clear(head: &str, tags: &[&str]) -> Value {
    let mut rules = vec![main_ref(&format!("{head}\n"), "", 0)];
    rules.extend(tags.iter().map(|tag| releases(tag, "")));
    json!(rules)
}

/// A Python project and source archive at the root and in 4 nested
/// directories: `example-tool` releases cleanly, `other-tool` is named
/// `different`, `bumped` is at 1.2.4 and `both` is named `different` at
/// 1.2.4. Every release tag below is annotated
/// on the head; `v9.9.9` is lightweight and `v1.2.5` has no notes.
fn fixture() -> (Repo, String) {
    let repo = Repo::new();
    let project = |dir: &str, name: &str, version: &str| {
        let pyproject = format!("[project]\nname = \"{name}\"\nversion = \"{version}\"\n");
        repo.write(&format!("{dir}pyproject.toml"), pyproject);
        repo.write(&format!("{dir}VERSION"), format!("{version}\n"));
        repo.write(
            &format!("{dir}RELEASE_NOTES.md"),
            "# v1.2.3\n\nRehabilitated.\n",
        );
    };
    project("", "Example.Tool", "1.2.3");
    project("packages/example-tool/", "example_tool", "1.2.3");
    project("packages/other-tool/", "different", "1.2.3");
    project("packages/bumped/", "bumped", "1.2.4");
    project("packages/both/", "different", "1.2.4");
    let head = repo.commit("init");
    for tag in [
        "v1.2.3",
        "v1.2.5",
        "example-tool/v1.2.3",
        "other-tool/v1.2.3",
        "bumped/v1.2.3",
        "both/v1.2.3",
    ] {
        repo.git(&["tag", "-a", tag, "-m", tag]);
    }
    repo.git(&["tag", "v9.9.9"]);
    (repo, head)
}

/// The arguments of `gate` for a release of `source` with `prefix`.
fn args<'a>(
    gate: &'a str,
    tag: &'a str,
    head: &'a str,
    source: &'a str,
    prefix: &'a str,
) -> Vec<&'a str> {
    let (kind, file) = if gate == "release" {
        ("pyproject", "pyproject.toml")
    } else {
        let stem = if prefix.is_empty() {
            "example-toolkit"
        } else {
            prefix
        };
        (stem, "VERSION")
    };
    vec![gate, tag, head, REPO, kind, file, source, prefix]
}

fn outputs(lines: &[(&str, &str)]) -> String {
    lines
        .iter()
        .map(|(name, value)| format!("{name}={value}\n"))
        .collect()
}

#[test]
fn the_release_gates_pass_and_write_their_outputs() {
    let (repo, head) = fixture();
    let root = repo.root();
    for (gate, stem) in [
        ("release", "example_tool"),
        ("archive-release", "example-toolkit"),
    ] {
        let mut lines = vec![
            ("tag", "v1.2.3"),
            ("version-tag", "v1.2.3"),
            ("artifact-tag", "v1.2.3"),
            ("source-directory", "."),
            ("tag-prefix", ""),
            ("version", "1.2.3"),
            ("stem", stem),
        ];
        let prefix = format!("{stem}-1.2.3/");
        if gate == "archive-release" {
            lines.push(("prefix", &prefix));
        }
        lines.push(("commit", &head));
        let rules = clear(&head, &["v1.2.3"]);
        let expected = (0, "", outputs(&lines));
        // The source directory and prefix are optional; "" means the root.
        for gate in [
            args(gate, "v1.2.3", &head, ".", ""),
            args(gate, "v1.2.3", &head, "", ""),
            args(gate, "v1.2.3", &head, ".", "")[..6].to_vec(),
        ] {
            let out = check(
                root,
                &gate,
                &rules,
                &[],
                (expected.0, expected.1, &expected.2),
                true,
            );
            assert_eq!(out.calls.len(), 2);
        }
        // Without GITHUB_OUTPUT the gates still run and nothing is written.
        for unset in [None, Some("")] {
            let gate = args(gate, "v1.2.3", &head, ".", "");
            check(
                root,
                &gate,
                &rules,
                &[("GITHUB_OUTPUT", unset)],
                (0, "", ""),
                true,
            );
        }
    }
    let nested = |gate: &str, stem: &str| {
        let mut lines = vec![
            ("tag", "example-tool/v1.2.3"),
            ("version-tag", "v1.2.3"),
            ("artifact-tag", "example-tool-v1.2.3"),
            ("source-directory", "packages/example-tool"),
            ("tag-prefix", "example-tool"),
            ("version", "1.2.3"),
            ("stem", stem),
        ];
        if gate == "archive-release" {
            lines.push(("prefix", "example-tool-1.2.3/"));
        }
        lines.push(("commit", &head));
        let gate = args(
            gate,
            "example-tool/v1.2.3",
            &head,
            "packages/example-tool",
            "example-tool",
        );
        let rules = clear(&head, &["example-tool/v1.2.3"]);
        check(root, &gate, &rules, &[], (0, "", &outputs(&lines)), true);
    };
    nested("release", "example_tool");
    nested("archive-release", "example-tool");
}

/// Each gate of both composites failing in turn: the run stops there with
/// the gate's message, asks gh nothing more and writes no output.
#[test]
fn the_release_gates_stop_at_the_first_that_fails() {
    let (repo, head) = fixture();
    let root = repo.root();
    let unannotated = "gate_annotated_tag: 'v9.9.9' is not an annotated tag object\n";
    let moved = format!("gate_tag_commit_matches: tag commit {head} != expected {OLD}\n");
    let no_caller =
        "gate_main_contains: GITHUB_WORKFLOW_REF does not name a workflow in ryanduguid/example\n";
    let unread = "HTTP 404: Not Found\ngate_main_contains: origin main is not a readable commit\n";
    let notes = "gate_notes_header: first line '# v1.2.3' != '# v1.2.5'\n";
    let released =
        "gate_no_existing_release: a release for v1.2.3 already exists; refusing to replace it\n";
    for gate in ["release", "archive-release"] {
        let ok = clear(
            &head,
            &["v1.2.3", "v1.2.5", "other-tool/v1.2.3", "bumped/v1.2.3"],
        );
        let root_args = |tag| args(gate, tag, &head, ".", "");
        let cases: Vec<Case> = vec![
            (
                args(gate, "v1.2.3", &head, "missing", ""),
                ok.clone(),
                vec![],
                "release-policy: source-directory is missing: missing\n".into(),
                0,
            ),
            (
                args(gate, "v1.2.3", &head, ".", "Bad"),
                ok.clone(),
                vec![],
                "release-policy: tag-prefix must be empty or lower-case and hyphenated\n".into(),
                0,
            ),
            (
                root_args("v1.2"),
                ok.clone(),
                vec![],
                "release-policy: version must be canonical MAJOR.MINOR.PATCH\ngate_tag_format: 'v1.2' is not the canonical tag for prefix ''\n".into(),
                0,
            ),
            (root_args("v9.9.9"), ok.clone(), vec![], unannotated.into(), 0),
            (
                vec![gate, "v1.2.3", OLD, REPO, "x", "VERSION", ".", ""],
                ok.clone(),
                vec![],
                moved.clone(),
                0,
            ),
            (
                root_args("v1.2.3"),
                ok.clone(),
                vec![("GITHUB_WORKFLOW_REF", None)],
                no_caller.into(),
                0,
            ),
            (
                root_args("v1.2.3"),
                json!([main_ref("", "HTTP 404: Not Found\n", 1)]),
                vec![],
                unread.into(),
                1,
            ),
            (root_args("v1.2.5"), ok.clone(), vec![], notes.into(), 1),
            (
                root_args("v1.2.3"),
                json!([main_ref(&format!("{head}\n"), "", 0), releases("v1.2.3", "101\n")]),
                vec![],
                released.into(),
                2,
            ),
        ];
        for (gate, rules, env, stderr, calls) in cases {
            let out = check(root, &gate, &rules, &env, (1, &stderr, ""), true);
            assert_eq!(out.calls.len(), calls, "{gate:?}");
        }
    }
}

/// The gates after GitHub's: the project or archive metadata, the component
/// identity and the version, each refused after both GitHub gates passed.
#[test]
fn the_release_gates_check_the_release_against_its_tag() {
    let (repo, head) = fixture();
    let root = repo.root();
    let other = "other-tool/v1.2.3";
    let bumped = "bumped/v1.2.3";
    let rules = clear(&head, &["v1.2.3", other, bumped]);
    let cases = [
        (
            vec!["release", "v1.2.3", &head, REPO, "toml", "pyproject.toml"],
            "release-policy: version-parser must be 'pyproject' or 'python-literal'\n",
        ),
        (
            vec![
                "release",
                "v1.2.3",
                &head,
                REPO,
                "pyproject",
                "missing.toml",
            ],
            "release-policy: version-file is missing: missing.toml\n",
        ),
        (
            vec!["archive-release", "v1.2.3", &head, REPO, "Bad", "VERSION"],
            "derive_archive_metadata: artifact-stem must be lower-case and hyphenated\n",
        ),
        (
            args("release", other, &head, "packages/other-tool", "other-tool"),
            "gate_component_identity: distribution identity 'different' != tag-prefix 'other-tool'\n",
        ),
        (
            vec![
                "archive-release",
                other,
                &head,
                REPO,
                "example-tool",
                "VERSION",
                "packages/other-tool",
                "other-tool",
            ],
            "gate_component_identity: artifact-stem 'example-tool' != tag-prefix 'other-tool'\n",
        ),
        (
            args("release", bumped, &head, "packages/bumped", "bumped"),
            "run_release_gates: tag version 1.2.3 != 1.2.4 from project metadata\n",
        ),
        (
            args(
                "archive-release",
                bumped,
                &head,
                "packages/bumped",
                "bumped",
            ),
            "run_archive_release_gates: tag version 1.2.3 != 1.2.4 from VERSION\n",
        ),
    ];
    for (gate, stderr) in cases {
        // The shell's python-release refuses an unknown parser in its own words.
        let same = gate[4] != "toml";
        let out = check(root, &gate, &rules, &[], (1, stderr, ""), same);
        assert_eq!(out.calls.len(), 2, "{gate:?}");
    }
    // A tracked change fails the clean-tree gate, before the release list.
    repo.write("VERSION", "9.9.9\n");
    for gate in ["release", "archive-release"] {
        let gate = args(gate, "v1.2.3", &head, ".", "");
        let stderr = "gate_clean_tree: working tree has tracked modifications\n";
        let out = check(root, &gate, &rules, &[], (1, stderr, ""), true);
        assert_eq!(out.calls.len(), 1);
    }
}

/// A release that fails 2 adjacent gates prints the first one's message, as
/// the shell does: the order of `release` is pinned pair by pair, which the
/// single failures above cannot do.
#[test]
fn a_release_failing_two_adjacent_gates_reports_the_first() {
    let (repo, head) = fixture();
    let root = repo.root();
    let rules = clear(&head, &["v1.2.3", "v1.2.5", "both/v1.2.3"]);
    for gate in ["release", "archive-release"] {
        // A lightweight tag on the wrong commit: not annotated, and moved.
        let stderr = "gate_annotated_tag: 'v9.9.9' is not an annotated tag object\n";
        let wrong = args(gate, "v9.9.9", OLD, ".", "");
        let out = check(root, &wrong, &rules, &[], (1, stderr, ""), true);
        assert_eq!(out.calls.len(), 0, "{gate:?}");
        // Identity and version both wrong in a nested project.
        let kind = if gate == "release" {
            "pyproject"
        } else {
            "wrong"
        };
        let file = if gate == "release" {
            "pyproject.toml"
        } else {
            "VERSION"
        };
        let both = vec![
            gate,
            "both/v1.2.3",
            &head,
            REPO,
            kind,
            file,
            "packages/both",
            "both",
        ];
        let stderr = if gate == "release" {
            "gate_component_identity: distribution identity 'different' != tag-prefix 'both'\n"
        } else {
            "gate_component_identity: artifact-stem 'wrong' != tag-prefix 'both'\n"
        };
        let out = check(root, &both, &rules, &[], (1, stderr, ""), true);
        assert_eq!(out.calls.len(), 2, "{gate:?}");
    }
    // Notes for another version and a dirty tree: the notes come first.
    repo.write("VERSION", "9.9.9\n");
    for gate in ["release", "archive-release"] {
        let gate = args(gate, "v1.2.5", &head, ".", "");
        let stderr = "gate_notes_header: first line '# v1.2.3' != '# v1.2.5'\n";
        let out = check(root, &gate, &rules, &[], (1, stderr, ""), true);
        assert_eq!(out.calls.len(), 1, "{gate:?}");
    }
}

#[test]
fn release_inputs_write_where_the_source_sits() {
    let (repo, _) = fixture();
    let root = repo.root();
    let none = json!([]);
    let lines = |source: &str, prefix: &str, at: &str| {
        let path = format!("/workspace/{at}");
        outputs(&[
            ("source-directory", source),
            ("tag-prefix", prefix),
            ("source-root", at),
            ("source-path", &path),
        ])
    };
    for (gate, expected) in [
        (
            ["release-inputs", ".", "", "consumer"],
            lines(".", "", "consumer"),
        ),
        (
            [
                "release-inputs",
                "packages/example-tool",
                "example-tool",
                "source",
            ],
            lines(
                "packages/example-tool",
                "example-tool",
                "source/packages/example-tool",
            ),
        ),
        (["release-inputs", ".", "", ""], lines(".", "", "")),
    ] {
        check(root, &gate, &none, &[], (0, "", &expected), true);
    }
    let gate = ["release-inputs", ".", "", "consumer"];
    let workspace = outputs(&[
        ("source-directory", "."),
        ("tag-prefix", ""),
        ("source-root", "consumer"),
        ("source-path", "/consumer"),
    ]);
    check(
        root,
        &gate,
        &none,
        &[("GITHUB_WORKSPACE", Some(""))],
        (0, "", &workspace),
        true,
    );
    for (gate, stderr) in [
        (
            ["release-inputs", "", "", "consumer"],
            "release-policy: source-directory must be a relative POSIX directory\n",
        ),
        (
            ["release-inputs", ".", "Bad", "consumer"],
            "release-policy: tag-prefix must be empty or lower-case and hyphenated\n",
        ),
        (
            ["release-inputs", "missing", "", "consumer"],
            "release-policy: source-directory is missing: missing\n",
        ),
    ] {
        check(root, &gate, &none, &[], (1, stderr, ""), true);
    }
    // bash stopped on an unbound variable or an empty file name.
    for (env, stderr) in [
        (("GITHUB_WORKSPACE", None), "GITHUB_WORKSPACE is not set"),
        (("GITHUB_OUTPUT", None), "GITHUB_OUTPUT is not set"),
        (("GITHUB_OUTPUT", Some("")), "GITHUB_OUTPUT is not set"),
    ] {
        let stderr = format!("write_release_input_outputs: {stderr}\n");
        check(root, &gate, &none, &[env], (1, &stderr, ""), false);
    }
}

/// The output file: appended to, refused where it cannot be written, and
/// never handed a line that adds an output or a link to follow.
#[test]
fn outputs_go_only_where_the_step_reads_them() {
    let (repo, head) = fixture();
    let root = repo.root();
    let dir = support::tempdir();
    let none = json!([]);
    let file = dir.path().join("kept");
    std::fs::write(&file, "earlier=1\n").unwrap();
    let file = file.to_string_lossy().into_owned();
    let inputs = ["release-inputs", ".", "", "consumer"];
    let out = run(
        root,
        &inputs,
        &none,
        &[("GITHUB_OUTPUT", Some(&file))],
        false,
    );
    assert_eq!((out.code, out.stderr.as_str()), (0, ""));
    let written = std::fs::read_to_string(&file).unwrap();
    assert_eq!(
        written,
        "earlier=1\nsource-directory=.\ntag-prefix=\nsource-root=consumer\nsource-path=/workspace/consumer\n"
    );
    // A directory, or a file in a missing one, cannot be written.
    let rules = clear(&head, &["v1.2.3"]);
    let unwritable = [
        dir.path().to_string_lossy().into_owned(),
        dir.path()
            .join("missing/output")
            .to_string_lossy()
            .into_owned(),
    ];
    for path in &unwritable {
        for gate in [
            inputs.to_vec(),
            args("release", "v1.2.3", &head, ".", ""),
            args("archive-release", "v1.2.3", &head, ".", ""),
        ] {
            let env = [("GITHUB_OUTPUT", Some(path.as_str()))];
            let out = run(root, &gate, &rules, &env, false);
            let start = format!("{}: cannot write GITHUB_OUTPUT {path}: ", function(gate[0]));
            assert_eq!(out.code, 1, "{gate:?}");
            assert!(out.stderr.starts_with(&start), "{gate:?}: {}", out.stderr);
            #[cfg(unix)]
            assert_eq!(run(root, &gate, &rules, &env, true).code, 1, "{gate:?}");
        }
    }
    // A line break in the checkout directory would add an output line.
    for checkout in ["consumer\nsource-path=/elsewhere", "consumer\r"] {
        let gate = ["release-inputs", ".", "", checkout];
        let out = run(root, &gate, &none, &[], false);
        assert_eq!(
            (out.code, out.stderr.as_str(), out.outputs.as_str()),
            (
                1,
                "write_release_input_outputs: output source-root must not hold a line break\n",
                ""
            )
        );
        // The earlier shell wrote it; the function now runs the binary.
        #[cfg(unix)]
        {
            let shell = run(root, &gate, &none, &[], true);
            assert_eq!((shell.code, shell.outputs.as_str()), (1, ""));
        }
    }
    let gate = ["release-inputs", ".", "", "consumer"];
    let out = run(
        root,
        &gate,
        &none,
        &[("GITHUB_WORKSPACE", Some("/w\nx=y"))],
        false,
    );
    assert_eq!(
        (out.code, out.stderr.as_str(), out.outputs.as_str()),
        (
            1,
            "write_release_input_outputs: output source-path must not hold a line break\n",
            ""
        )
    );
    #[cfg(unix)]
    {
        // The earlier shell followed a link; the binary, which the function
        // now runs, refuses it.
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let link = link.to_string_lossy().into_owned();
        let env = [("GITHUB_OUTPUT", Some(link.as_str()))];
        let out = run(root, &gate, &none, &env, false);
        assert_eq!(
            (out.code, out.stderr),
            (
                1,
                format!("write_release_input_outputs: GITHUB_OUTPUT {link} is a symbolic link\n")
            )
        );
        assert!(!target.exists());
        assert_eq!(run(root, &gate, &none, &env, true).code, 1);
        assert!(!target.exists());
    }
}

/// No hyphen-led value lets a composite pass where the shell, which hands
/// some values to `python-release`'s option parser, fails.
#[test]
fn no_hyphen_led_value_passes_where_the_shell_fails() {
    let (repo, head) = fixture();
    let root = repo.root();
    repo.write("-x/VERSION", "1.2.3\n");
    repo.write("-x/RELEASE_NOTES.md", "# v1.2.3\n");
    repo.write(
        "-x/pyproject.toml",
        "[project]\nname = \"x\"\nversion = \"1.2.3\"\n",
    );
    repo.write("-", "1.2.3\n");
    let head_now = repo.commit("hyphens");
    assert_ne!(head, head_now);
    repo.git(&["tag", "-f", "-a", "v1.2.3", "-m", "v1.2.3"]);
    let rules = clear(&head_now, &["v1.2.3"]);
    let base: [Vec<&str>; 3] = [
        args("release", "v1.2.3", &head_now, ".", ""),
        args("archive-release", "v1.2.3", &head_now, ".", ""),
        vec!["release-inputs", ".", "", "consumer"],
    ];
    for gate in &base {
        for position in 1..gate.len() {
            for value in ["-x", "--help", "-h", "--", "-"] {
                let mut gate = gate.clone();
                gate[position] = value;
                let out = run(root, &gate, &rules, &[], false);
                #[cfg(unix)]
                {
                    let shell = run(root, &gate, &rules, &[], true);
                    assert!(
                        out.code != 0 || shell.code == 0,
                        "{gate:?}: {} / {}",
                        out.stderr,
                        shell.stderr
                    );
                }
                let _ = out;
            }
        }
    }
    let refused = [
        (
            vec!["release-inputs", "-x", "", "consumer"],
            "write_release_input_outputs: source-directory must not begin with '-'\n",
        ),
        (
            args("release", "v1.2.3", &head_now, "-x", ""),
            "run_release_gates: source-directory must not begin with '-'\n",
        ),
        (
            vec!["release", "v1.2.3", &head_now, REPO, "pyproject", "-"],
            "run_release_gates: version-file must not begin with '-'\n",
        ),
    ];
    for (gate, stderr) in refused {
        let out = run(root, &gate, &rules, &[], false);
        assert_eq!((out.code, out.stderr.as_str()), (1, stderr), "{gate:?}");
    }
}
