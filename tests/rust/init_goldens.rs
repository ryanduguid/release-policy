// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! The callers `release-policy init` writes pass the policy's own caller checks.
//!
//! Replaces `tests/test_init_goldens.py`.

mod support;

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use regex::Regex;
use serde_json::json;
use tempfile::TempDir;

const EXPECTED: &[(&str, &str, &str)] = &[
    ("archive", "release-archive.yml", "example-archive\n2.0.0\n"),
    ("binary", "release-binary.yml", "example-tool\n0.1.0\n"),
    ("python", "release-python.yml", "example_pkg\n1.2.3\n"),
    (
        "python-literal",
        "release-python.yml",
        "example_pkg\n0.4.1\n",
    ),
];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn shapes_dir() -> PathBuf {
    root().join("tests/data/init")
}

fn git_stdout(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf-8 git output")
}

fn parse_uses(text: &str) -> (String, String, String) {
    let re = Regex::new(concat!(
        r"(?m)^    uses: ryanduguid/release-policy/",
        r"(\.github/workflows/release-[a-z]+\.yml)@",
        r"([0-9a-f]{40}) # (v[0-9]+\.[0-9]+\.[0-9]+)$",
    ))
    .expect("valid uses regex");
    let norm = text.replace("\r\n", "\n");
    let cap = re.captures(&norm).expect("uses line");
    (cap[1].to_owned(), cap[2].to_owned(), cap[3].to_owned())
}

fn caller_inputs(text: &str) -> BTreeMap<String, String> {
    let norm = text.replace("\r\n", "\n");
    let (_, rest) = norm.split_once("    with:\n").expect("with block");
    let mut inputs: BTreeMap<String, String> = BTreeMap::new();
    let mut block: Option<String> = None;
    for line in rest.lines() {
        if let Some(ref key) = block
            && let Some(stripped) = line.strip_prefix("        ")
        {
            inputs.entry(key.clone()).or_default().push_str(stripped);
            inputs.entry(key.clone()).or_default().push('\n');
            continue;
        }
        let (key, value) = line.trim().split_once(": ").expect("key: value");
        if value == "|" {
            block = Some(key.to_owned());
            inputs.insert(key.to_owned(), String::new());
        } else {
            block = None;
            let parsed: String = serde_json::from_str(value).expect("quoted JSON string");
            inputs.insert(key.to_owned(), parsed);
        }
    }
    inputs
}

fn declared_inputs(workflow: &str) -> BTreeMap<String, bool> {
    let norm = workflow.replace("\r\n", "\n");
    let (_, block) = norm
        .split_once("\n  workflow_call:\n    inputs:\n")
        .expect("workflow_call inputs");
    let key_re = Regex::new(r"^      ([a-z-]+):$").expect("valid input key regex");
    let mut declared = BTreeMap::new();
    let mut current = String::new();
    for line in block.lines() {
        if !line.trim().is_empty() && !line.starts_with("      ") {
            break;
        }
        if let Some(cap) = key_re.captures(line) {
            current = cap[1].to_owned();
            declared.insert(current.clone(), false);
        } else if line == "        required: true" {
            declared.insert(current.clone(), true);
        }
    }
    declared
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir");
    for entry in fs::read_dir(src).expect("read_dir") {
        let path = entry.expect("entry").path();
        let target = dst.join(path.file_name().expect("name"));
        if path.is_dir() {
            copy_tree(&path, &target);
        } else {
            fs::copy(&path, &target).expect("copy");
        }
    }
}

fn find_bash() -> PathBuf {
    if cfg!(windows)
        && let Ok(out) = Command::new("where").arg("git").output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            for parent in Path::new(line.trim()).ancestors().skip(1) {
                let candidate = parent.join("bin/bash.exe");
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from("bash")
}

fn gate_command(workflow: &str) -> &'static str {
    match workflow {
        "release-python.yml" => concat!(
            r#""$RP" python-release metadata --root . "#,
            r#"--version-parser "$VERSION_PARSER" "#,
            r#"--version-file "$VERSION_FILE" --format lines"#,
        ),
        "release-archive.yml" => r#""$RP" gates archive-metadata "$ARTIFACT_STEM" VERSION ."#,
        "release-binary.yml" => concat!(
            r#"{ read -r stem; read -r version; } < <("$RP" gates archive-metadata "#,
            r#""$ARTIFACT_STEM" VERSION . | tr -d '\r')"#,
            "\n",
            r#"test -n "$version""#,
            "\n",
            r#""$RP" binary-release cargo-package --manifest Cargo.toml "#,
            r#"--version "$version" --binary "${BINARY:-$stem}" >/dev/null"#,
            "\n",
            r#"printf "%s\n%s\n" "$stem" "$version""#,
        ),
        other => panic!("unexpected workflow {other}"),
    }
}

fn run_golden_gate_case(bin: &str, name: &str, workflow: &str, expected: &str) {
    let temp = TempDir::new().expect("tempdir");
    let consumer = temp.path().join("consumer");
    copy_tree(&shapes_dir().join(name).join("input"), &consumer);
    git_stdout(&consumer, &["init", "-q"]);
    git_stdout(&consumer, &["add", "-A"]);
    let text = fs::read_to_string(shapes_dir().join(name).join("release.yml"))
        .expect("read golden release.yml");
    let given = caller_inputs(&text);
    let gate_cmd = gate_command(workflow);
    let endpoint = concat!(
        "repos/ryanduguid/example/actions/runs?",
        "head_sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&per_page=100&page=1",
    );
    let fake = support::FakeGh::new(json!([{
        "args": ["api", "-H", "X-GitHub-Api-Version: 2026-03-10", endpoint],
        "stdout": "{\"workflow_runs\":[],\"total_count\":0}\n",
        "stderr": "",
        "code": 0
    }]));
    let script = format!(
        concat!(
            ". \"$POLICY/gates.sh\"\n",
            "RP=\"$(release_policy_bin)\"\n",
            "if rc_err=\"$(\"$RP\" required-checks --repository ryanduguid/example ",
            "--commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 2>&1 <<<\"$REQUIRED_CHECKS\")\"; ",
            "then\n  echo \"expected required-checks refusal from empty run list\" >&2; exit 1\n",
            "fi\n",
            "[[ \"$rc_err\" == *\"no push or workflow_dispatch run\"* ]] || ",
            "{{ echo \"$rc_err\" >&2; exit 1; }}\n",
            "validate_release_inputs \"$SOURCE_DIRECTORY\" \"$TAG_PREFIX\" >/dev/null\n",
            "{}\n"
        ),
        gate_cmd
    );
    let get = |k: &str, default: &'static str| given.get(k).map_or(default, String::as_str);
    let out = Command::new(find_bash())
        .args(["-c", &script])
        .current_dir(&consumer)
        .envs(fake.env())
        .env("RELEASE_POLICY_BIN", bin)
        .env("POLICY", root().join("scripts"))
        .env("SOURCE_DIRECTORY", get("source-directory", "."))
        .env("TAG_PREFIX", get("tag-prefix", ""))
        .env("VERSION_PARSER", get("version-parser", "pyproject"))
        .env("VERSION_FILE", get("version-file", "pyproject.toml"))
        .env("ARTIFACT_STEM", get("artifact-stem", ""))
        .env("BINARY", get("binary", ""))
        .env("REQUIRED_CHECKS", &given["required-checks"])
        .output()
        .expect("run bash");
    assert!(
        out.status.success(),
        "{name}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
        expected,
        "{name}"
    );
}

#[test]
fn every_shape_has_a_golden_and_an_expectation() {
    let mut dirs: Vec<String> = fs::read_dir(shapes_dir())
        .expect("shapes")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    dirs.sort();
    let expected: Vec<String> = EXPECTED.iter().map(|(n, _, _)| (*n).to_owned()).collect();
    assert_eq!(dirs, expected);
}

#[test]
fn each_caller_pins_the_commit_of_the_release_it_names() {
    for &(name, workflow, _) in EXPECTED {
        let text = fs::read_to_string(shapes_dir().join(name).join("release.yml"))
            .expect("read golden release.yml");
        let (wf, sha, tag) = parse_uses(&text);
        assert_eq!(wf, format!(".github/workflows/{workflow}"), "{name}");
        let rev = git_stdout(
            root(),
            &[
                "rev-parse",
                "--verify",
                &format!("refs/tags/{tag}^{{commit}}"),
            ],
        );
        assert_eq!(rev.trim(), sha, "{name}");
    }
}

#[test]
fn each_caller_names_only_inputs_its_pinned_workflow_declares() {
    for &(name, _, _) in EXPECTED {
        let text = fs::read_to_string(shapes_dir().join(name).join("release.yml"))
            .expect("read golden release.yml");
        let (wf, sha, _) = parse_uses(&text);
        let declared = declared_inputs(&git_stdout(root(), &["show", &format!("{sha}:{wf}")]));
        let given = caller_inputs(&text);
        let given_keys: BTreeSet<&String> = given.keys().collect();
        let declared_keys: BTreeSet<&String> = declared.keys().collect();
        assert!(
            given_keys.is_subset(&declared_keys),
            "{name}: unknown inputs"
        );
        let required: BTreeSet<&String> = declared
            .iter()
            .filter_map(|(k, &req)| req.then_some(k))
            .collect();
        assert!(
            required.is_subset(&given_keys),
            "{name}: missing required inputs"
        );
    }
}

#[test]
fn each_caller_passes_the_gates_its_release_runs() {
    let bin = env!("CARGO_BIN_EXE_release-policy");
    for &(name, workflow, expected) in EXPECTED {
        run_golden_gate_case(bin, name, workflow, expected);
    }
}
