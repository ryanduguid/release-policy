// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! The closed skill-pack release mode. Ported from tests/test_verify_skills.py.
mod support;

use release_policy::verify_skills::*;
use support::{Repo, cli};

const PYTHON: &str = "fixture-python";

fn pack() -> Repo {
    let repo = Repo::new();
    repo.write("VERSION", "1.2.3\n");
    repo.write("requirements-test.txt", "");
    repo.write("scripts/validate_validation.py", "pass\n");
    repo.write("tests/verify_skills_cli.py", "pass\n");
    repo.write("tests/test_example.py", "pass\n");
    repo.git(&["add", "."]);
    repo
}

fn expected_commands() -> Vec<Vec<String>> {
    let pip = "-m pip install --isolated --disable-pip-version-check --no-input --no-deps \
               --only-binary :all: --requirement requirements-test.txt";
    [
        pip,
        "-B -m unittest discover -s tests -v",
        "scripts/validate_validation.py",
        "tests/verify_skills_cli.py",
    ]
    .iter()
    .map(|args| {
        std::iter::once(PYTHON.to_owned())
            .chain(args.split(' ').map(str::to_owned))
            .collect()
    })
    .collect()
}

#[test]
fn guard_accepts_supported_mode_and_rejects_empty_unknown_and_frozen_v010() {
    guard_skill_release(MODE, "v1.2.3").unwrap();
    for (mode, tag) in [("", "v1.2.3"), ("unknown", "v1.2.3"), (MODE, "v0.1.0")] {
        assert!(guard_skill_release(mode, tag).is_err(), "{mode} {tag}");
    }
}

#[test]
fn valid_fixture_runs_exact_argument_arrays_in_order_without_shell() {
    let repo = pack();
    let mut calls = Vec::new();
    verify_with(repo.root(), MODE, "VERSION", PYTHON, |args, cwd| {
        assert_eq!(cwd, repo.root());
        calls.push(args.to_vec());
        Ok(())
    })
    .unwrap();
    // Catches verification_commands mutations that reorder commands or change an argument.
    assert_eq!(calls, expected_commands());
}

/// The pack with the native validator crate in place of the Python script.
fn native_pack() -> Repo {
    let repo = pack();
    repo.git(&["rm", "-q", "-f", "scripts/validate_validation.py"]);
    repo.write("tools/accounting-skills/Cargo.toml", "[package]\n");
    repo.write("tools/accounting-skills/Cargo.lock", "");
    repo.git(&["add", "."]);
    repo
}

#[test]
fn native_validator_replaces_the_python_script_and_runs_from_its_crate() {
    let repo = native_pack();
    let mut calls = Vec::new();
    verify_with(repo.root(), MODE, "VERSION", PYTHON, |args, cwd| {
        calls.push((args.to_vec(), cwd.to_path_buf()));
        Ok(())
    })
    .unwrap();
    let root = std::fs::canonicalize(repo.root()).unwrap();
    let mut expected: Vec<_> = expected_commands()
        .into_iter()
        .map(|command| (command, repo.root().to_path_buf()))
        .collect();
    expected[2] = (
        NATIVE_VALIDATION.map(str::to_owned).to_vec(),
        root.join("tools").join("accounting-skills"),
    );
    assert_eq!(calls, expected);
}

#[test]
fn a_pack_with_neither_validator_or_an_untracked_one_is_refused() {
    let never = |_: &[String], _: &std::path::Path| -> release_policy::Result<()> {
        panic!("no command may run")
    };
    let repo = native_pack();
    repo.git(&["rm", "-q", "--cached", "tools/accounting-skills/Cargo.toml"]);
    assert_eq!(
        verify_with(repo.root(), MODE, "VERSION", PYTHON, never).unwrap_err(),
        "required path is not one tracked Git entry: tools/accounting-skills/Cargo.toml"
    );
    repo.git(&["add", "tools/accounting-skills/Cargo.toml"]);
    repo.git(&["rm", "-q", "--cached", "tools/accounting-skills/Cargo.lock"]);
    assert_eq!(
        verify_with(repo.root(), MODE, "VERSION", PYTHON, never).unwrap_err(),
        "required path is not one tracked Git entry: tools/accounting-skills/Cargo.lock"
    );
    // A Python script that exists is the validator, so an untracked one fails rather than falling back.
    repo.write("scripts/validate_validation.py", "pass\n");
    assert_eq!(
        verify_with(repo.root(), MODE, "VERSION", PYTHON, never).unwrap_err(),
        "required path is not one tracked Git entry: scripts/validate_validation.py"
    );
    std::fs::remove_file(repo.path("scripts/validate_validation.py")).unwrap();
    repo.git(&["rm", "-q", "-r", "-f", "tools"]);
    assert_eq!(
        verify_with(repo.root(), MODE, "VERSION", PYTHON, never).unwrap_err(),
        "validation program is missing: scripts/validate_validation.py or \
         tools/accounting-skills/Cargo.toml"
    );
}

#[test]
fn cli_refuses_a_native_pack_without_cargo_before_any_command() {
    let repo = native_pack();
    // PATH holds only git, which verification needs to read the index. Git
    // for Windows' cmd folder runs from its own place and holds no cargo.
    let git = program_on_path("git").unwrap();
    #[cfg(unix)]
    let bin = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&git, bin.path().join("git")).unwrap();
    #[cfg(unix)]
    let dir = bin.path();
    #[cfg(windows)]
    let dir = git.parent().unwrap();
    let cargo = format!("cargo{}", std::env::consts::EXE_SUFFIX);
    assert!(!dir.join(cargo).exists(), "{dir:?} holds cargo");
    let out = support::cli_env(
        repo.root(),
        &["verify-skills", "verify", "--mode", MODE],
        "",
        &[("PATH", &dir.to_string_lossy())],
    );
    assert_eq!(out.code, 1);
    assert_eq!(
        out.stderr,
        "verify_skills: native validation program needs cargo on PATH\n"
    );
}

#[test]
fn each_of_four_command_failures_stops_immediately() {
    let repo = pack();
    for failing in 0..4 {
        let mut calls = 0;
        let result = verify_with(repo.root(), MODE, "VERSION", PYTHON, |_, _| {
            calls += 1;
            if calls - 1 == failing {
                Err("failed".into())
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        assert_eq!(calls, failing + 1);
    }
}

#[test]
fn required_files_reject_missing_untracked_symlink_gitlink_and_directory() {
    let repo = pack();
    let root = repo.root();
    assert!(require_tracked_regular_file(root, "missing", "required").is_err());
    repo.write("untracked", "x");
    assert!(require_tracked_regular_file(root, "untracked", "required").is_err());
    std::fs::create_dir(repo.path("directory")).unwrap();
    assert!(require_tracked_regular_file(root, "directory", "required").is_err());
    if support::symlink(&repo.path("VERSION"), &repo.path("link")) {
        repo.git(&["add", "link"]);
        assert!(require_tracked_regular_file(root, "link", "required").is_err());
    }
    // Symbolic-link and gitlink index entries are not regular files.
    for (name, mode) in [("symlink-mode", "120000"), ("gitlink", "160000")] {
        repo.write(name, "ordinary worktree file");
        repo.set_mode(name, mode);
        assert!(
            require_tracked_regular_file(root, name, "required").is_err(),
            "{mode}"
        );
    }
    for (name, mode) in [("executable", "100755"), ("ordinary", "100644")] {
        repo.set_mode(name, mode);
        repo.write(name, "x");
        let path = require_tracked_regular_file(root, name, "required").unwrap();
        assert_eq!(path, std::fs::canonicalize(root).unwrap().join(name));
    }
}

#[test]
fn path_rejects_absolute_backslash_traversal_parent_symlink_and_outside_root() {
    let repo = pack();
    for supplied in [
        "C:/outside",
        "/outside",
        "bad\\path",
        "../outside",
        "tests/../VERSION",
    ] {
        assert_eq!(
            resolve_safe_relative(repo.root(), supplied, "path").unwrap_err(),
            "path must be a safe relative POSIX path",
            "{supplied}"
        );
    }
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("file"), "x").unwrap();
    if support::symlink(outside.path(), &repo.path("parent")) {
        assert!(resolve_safe_relative(repo.root(), "parent/file", "path").is_err());
        let file = outside.path().join("outside");
        std::fs::write(&file, "x").unwrap();
        assert!(support::symlink(&file, &repo.path("outside-link")));
        assert!(resolve_safe_relative(repo.root(), "outside-link", "path").is_err());
    }
}

#[test]
fn tests_directory_requires_real_directory_and_tracked_regular_test() {
    let repo = pack();
    let found = require_tracked_test_files(repo.root()).unwrap();
    assert_eq!(found.len(), 1);
    assert!(found[0].ends_with("tests/test_example.py"));
    repo.git(&["rm", "-q", "--cached", "tests/test_example.py"]);
    assert!(require_tracked_test_files(repo.root()).is_err());
    std::fs::remove_file(repo.path("tests/test_example.py")).unwrap();
    repo.git(&["rm", "-q", "--cached", "tests/verify_skills_cli.py"]);
    std::fs::remove_file(repo.path("tests/verify_skills_cli.py")).unwrap();
    std::fs::remove_dir(repo.path("tests")).unwrap();
    repo.write("tests", "not a directory");
    repo.git(&["add", "tests"]);
    assert!(require_tracked_test_files(repo.root()).is_err());
}

#[test]
fn version_accepts_one_canonical_line_and_rejects_bom_encoding_and_bad_semver() {
    let repo = Repo::new();
    let version = repo.path("VERSION");
    for raw in [b"1.2.3".as_slice(), b"1.2.3\n", b"1.2.3\r\n"] {
        std::fs::write(&version, raw).unwrap();
        assert_eq!(read_canonical_version(&version).unwrap(), "1.2.3");
    }
    for raw in [
        b"\xef\xbb\xbf1.2.3\n".as_slice(),
        b"\xff",
        b"",
        b"1.2.3\n2.3.4\n",
        b"v1.2.3\n",
        b"01.2.3\n",
        b"1.2.3.4\n",
    ] {
        std::fs::write(&version, raw).unwrap();
        assert!(read_canonical_version(&version).is_err(), "{raw:?}");
    }
}

#[test]
fn cli_returns_nonzero_for_guard_and_verification_errors() {
    let repo = Repo::new();
    let out = cli(
        repo.root(),
        &[
            "verify-skills",
            "guard-release",
            "--mode",
            "unknown",
            "--tag",
            "v1.2.3",
        ],
        "",
    );
    assert_eq!(out.code, 1);
    assert_eq!(
        out.stderr,
        "verify_skills: unsupported skills verification mode: 'unknown'\n"
    );
    let out = cli(
        repo.root(),
        &["verify-skills", "verify", "--mode", MODE],
        "",
    );
    assert_eq!(out.code, 1);
    assert!(out.stderr.starts_with("verify_skills: "), "{}", out.stderr);
}

/// Ported from tests/test_entry_points.py.
#[test]
fn skill_release_guard_command_accepts_a_supported_mode() {
    let repo = Repo::new();
    let out = cli(
        repo.root(),
        &[
            "verify-skills",
            "guard-release",
            "--mode",
            MODE,
            "--tag",
            "v1.2.3",
        ],
        "",
    );
    assert_eq!(
        (out.code, out.stdout.as_str(), out.stderr.as_str()),
        (0, "", "")
    );
}

/// The command half of tests/test_skill_workflows.py's
/// test_release_guard_always_runs_and_fails_the_frozen_tag.
#[test]
fn release_guard_always_runs_and_fails_the_frozen_tag() {
    let repo = Repo::new();
    let out = cli(
        repo.root(),
        &[
            "verify-skills",
            "guard-release",
            "--mode",
            MODE,
            "--tag",
            "v0.1.0",
        ],
        "",
    );
    assert_eq!(out.code, 1);
    assert_eq!(
        out.stderr,
        "verify_skills: v0.1.0 is frozen and must never be rebuilt or replaced\n"
    );
}

/// Rules for a fake `python` answering the four verification commands, the
/// second with `unittest_code`.
fn python_rules(unittest_code: i32) -> serde_json::Value {
    let rules = expected_commands()
        .into_iter()
        .enumerate()
        .map(|(i, command)| {
            let code = if i == 1 { unittest_code } else { 0 };
            support::rule(
                &command[1..].iter().map(String::as_str).collect::<Vec<_>>(),
                "",
                "",
                code,
            )
        })
        .collect();
    serde_json::Value::Array(rules)
}

#[test]
fn cli_verify_runs_the_commands_with_the_first_python_on_path() {
    let repo = pack();
    let python = support::FakeGh::program("python", python_rules(0));
    let out = python.run(
        repo.root(),
        &["verify-skills", "verify", "--mode", MODE],
        "",
    );
    assert_eq!((out.code, out.stderr.as_str()), (0, ""));
    let calls = python.calls();
    let expected = expected_commands()
        .into_iter()
        .map(|command| command[1..].to_vec())
        .collect::<Vec<_>>();
    assert_eq!(calls, expected);
}

#[test]
fn cli_verify_reports_a_failing_command_as_the_script_did() {
    let repo = pack();
    let python = support::FakeGh::program("python", python_rules(3));
    let out = python.run(
        repo.root(),
        &["verify-skills", "verify", "--mode", MODE],
        "",
    );
    assert_eq!(out.code, 1);
    let program = python
        .bin()
        .join(format!("python{}", std::env::consts::EXE_SUFFIX))
        .to_string_lossy()
        .into_owned();
    let command = std::iter::once(program.as_str())
        .chain(["-B", "-m", "unittest", "discover", "-s", "tests", "-v"])
        .map(release_policy::py::repr_str)
        .collect::<Vec<_>>()
        .join(", ");
    assert_eq!(
        out.stderr,
        format!("verify_skills: Command '({command})' returned non-zero exit status 3.\n")
    );
    // The commands after the failure never run.
    assert_eq!(python.calls().len(), 2);
}

#[test]
fn cli_verify_reports_a_python_that_cannot_start() {
    let repo = pack();
    // A working fake python sits later on PATH; it must never be reached.
    let fallback = support::FakeGh::program("python", python_rules(0));
    let bin = tempfile::tempdir().unwrap();
    let name = format!("python{}", std::env::consts::EXE_SUFFIX);
    // A plain file: the first python on PATH, but not a program. The binary
    // runs it by that absolute path, so no later PATH entry is searched. PATH
    // keeps the parent's entries because verification runs git first.
    std::fs::write(bin.path().join(name), "not a program\n").unwrap();
    let mut env = fallback.env();
    assert_eq!(env[0].0, "PATH");
    env[0].1 = std::env::join_paths(
        std::iter::once(bin.path().to_path_buf()).chain(std::env::split_paths(&env[0].1)),
    )
    .unwrap()
    .to_string_lossy()
    .into_owned();
    let env = env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect::<Vec<_>>();
    let out = support::cli_env(
        repo.root(),
        &["verify-skills", "verify", "--mode", MODE],
        "",
        &env,
    );
    assert_eq!(out.code, 1);
    // Windows refuses a file that is no executable image with error 193
    // (ERROR_BAD_EXE_FORMAT) or 216 (ERROR_EXE_MACHINE_TYPE_MISMATCH), varying
    // by version; its message text is localised.
    #[cfg(windows)]
    assert!(
        out.stderr.starts_with("verify_skills: ")
            && [" (os error 193)\n", " (os error 216)\n"]
                .iter()
                .any(|suffix| out.stderr.ends_with(suffix)),
        "{}",
        out.stderr
    );
    #[cfg(unix)]
    assert_eq!(
        out.stderr,
        "verify_skills: Permission denied (os error 13)\n"
    );
    assert!(fallback.calls().is_empty(), "{:?}", fallback.calls());
}

#[test]
fn a_path_through_a_file_is_an_os_error_not_a_missing_path() {
    let repo = pack();
    let error = resolve_safe_relative(repo.root(), "VERSION/inner", "path").unwrap_err();
    #[cfg(unix)]
    {
        let cursor = std::fs::canonicalize(repo.root())
            .unwrap()
            .join("VERSION/inner");
        assert_eq!(
            error,
            format!("[Errno 20] Not a directory: '{}'", cursor.display())
        );
    }
    #[cfg(windows)]
    assert_eq!(error, "path is missing: VERSION/inner");
}

#[test]
fn tracked_mode_reports_a_checkout_git_cannot_enter() {
    let parent = tempfile::tempdir().unwrap();
    let error = tracked_mode(&parent.path().join("missing"), "VERSION").unwrap_err();
    let expected = if cfg!(windows) {
        "[WinError 267] The directory name is invalid: 'git'"
    } else {
        "[Errno 2] No such file or directory: 'git'"
    };
    assert_eq!(error, expected);
}
