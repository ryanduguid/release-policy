// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `release-policy init`: each supported repository shape in tests/data/init
//! gets exactly its golden caller workflow and report, and init refuses what
//! it cannot write safely. tests/test_init_goldens.py runs the policy's own
//! validation on the same goldens, and CI lints them with actionlint.
mod support;

use std::path::{Path, PathBuf};
use support::{Repo, cli};

const CALLER: &str = ".github/workflows/release.yml";

fn shape(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/init")
        .join(name)
}

fn golden(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap().replace("\r\n", "\n")
}

fn copy_tree(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            copy_tree(&entry.path(), &target);
        } else {
            // Read as text so a CRLF checkout still gives the fixture LF bytes.
            std::fs::write(&target, golden(&entry.path())).unwrap();
        }
    }
}

/// A committed checkout holding the shape's input tree.
fn checkout(name: &str) -> Repo {
    let repo = Repo::new();
    copy_tree(&shape(name).join("input"), repo.root());
    repo.commit("fixture");
    repo
}

fn args(name: &str) -> Vec<String> {
    golden(&shape(name).join("args"))
        .lines()
        .map(str::to_owned)
        .collect()
}

fn run(repo: &Repo, args: &[&str]) -> support::Output {
    cli(repo.root(), args, "")
}

#[test]
fn each_supported_shape_gets_its_golden_caller_and_report() {
    for name in ["python", "python-literal", "binary", "archive"] {
        let repo = checkout(name);
        let args = args(name);
        let out = run(&repo, &args.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(out.code, 0, "{name}: {}", out.stderr);
        assert_eq!(out.stderr, "", "{name}");
        assert_eq!(
            out.stdout,
            golden(&shape(name).join("stdout.txt")),
            "{name}"
        );
        // Byte for byte: the caller is LF on every platform.
        assert_eq!(
            std::fs::read(repo.path(CALLER)).unwrap(),
            golden(&shape(name).join("release.yml")).into_bytes(),
            "{name}"
        );
    }
}

#[test]
fn an_existing_caller_is_kept_unless_forced() {
    let repo = checkout("archive");
    repo.write(CALLER, "name: Mine\n");
    let args = args("archive");
    let mut args = args.iter().map(String::as_str).collect::<Vec<_>>();
    let out = run(&repo, &args);
    assert_eq!(out.code, 1);
    assert_eq!(out.stdout, "");
    assert_eq!(
        out.stderr,
        "release-policy: .github/workflows/release.yml already exists; pass --force to replace it\n"
    );
    assert_eq!(golden(&repo.path(CALLER)), "name: Mine\n");

    args.push("--force");
    let out = run(&repo, &args);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(
        golden(&repo.path(CALLER)),
        golden(&shape("archive").join("release.yml"))
    );
}

#[test]
fn a_forced_caller_replaces_a_hard_link_instead_of_writing_through_it() {
    let repo = checkout("archive");
    let outside = support::tempdir();
    let kept = outside.path().join("kept.yml");
    std::fs::write(&kept, "name: Elsewhere\n").unwrap();
    std::fs::create_dir_all(repo.path(".github/workflows")).unwrap();
    std::fs::hard_link(&kept, repo.path(CALLER)).unwrap();
    let args = args("archive");
    let mut args = args.iter().map(String::as_str).collect::<Vec<_>>();
    args.push("--force");
    let out = run(&repo, &args);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(golden(&kept), "name: Elsewhere\n");
    assert_eq!(
        golden(&repo.path(CALLER)),
        golden(&shape("archive").join("release.yml"))
    );
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_on_the_caller_path_is_refused_even_when_forced() {
    let repo = checkout("archive");
    let outside = support::tempdir();
    std::os::unix::fs::symlink(outside.path(), repo.path(".github/workflows/release.yml")).unwrap();
    let out = run(
        &repo,
        &[
            "init",
            "--artifact-stem",
            "example-archive",
            "--required-check",
            ".github/workflows/ci.yml: test",
            "--force",
        ],
    );
    assert_eq!(out.code, 1);
    assert_eq!(
        out.stderr,
        "release-policy: .github/workflows/release.yml must not be a symbolic link\n"
    );
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
}

fn refused(repo: &Repo, args: &[&str], message: &str) {
    let out = run(repo, args);
    assert_eq!(out.code, 1, "{args:?}: {}", out.stdout);
    assert_eq!(
        out.stderr,
        format!("release-policy: {message}\n"),
        "{args:?}"
    );
    assert!(!repo.path(CALLER).exists(), "{args:?}");
}

const CHECK: [&str; 2] = ["--required-check", ".github/workflows/ci.yml: test"];

#[test]
fn shapes_it_cannot_tell_apart_or_find_are_refused() {
    let both = checkout("python");
    both.write("Cargo.toml", "[package]\nname = \"example\"\n");
    refused(
        &both,
        &["init", CHECK[0], CHECK[1]],
        "found both pyproject.toml [project] and Cargo.toml [package]; pass --family",
    );
    let out = run(&both, &["init", "--family", "python", CHECK[0], CHECK[1]]);
    assert_eq!(out.code, 0, "{}", out.stderr);

    let none = Repo::new();
    none.write(".github/workflows/ci.yml", "name: CI\n");
    none.write("pyproject.toml", "[tool.ruff]\n");
    none.commit("fixture");
    refused(
        &none,
        &["init", CHECK[0], CHECK[1]],
        "found no pyproject.toml with [project], Cargo.toml with [package] or VERSION file; pass --family",
    );

    let broken = Repo::new();
    broken.write("Cargo.toml", "[package\n");
    refused(
        &broken,
        &["init", CHECK[0], CHECK[1]],
        "Cargo.toml is not valid TOML",
    );
}

#[test]
fn inputs_the_policy_would_refuse_are_refused_before_writing() {
    let archive = checkout("archive");
    for (args, message) in [
        (
            vec!["init", "--artifact-stem", "Example"],
            "artifact-stem must be lower-case and hyphenated: 'Example'",
        ),
        (
            vec![
                "init",
                "--artifact-stem",
                "example",
                "--version-file",
                "VERSION",
            ],
            "--version-file applies only to the python family",
        ),
        (
            vec!["init", "--family", "python", "--artifact-stem", "example"],
            "--artifact-stem does not apply to the python family, which takes its name from pyproject.toml",
        ),
    ] {
        let mut args = args;
        args.extend(CHECK);
        refused(&archive, &args, message);
    }
    refused(
        &archive,
        &[
            "init",
            "--artifact-stem",
            "example",
            "--required-check",
            ".github/workflows/missing.yml: test",
        ],
        "required check '.github/workflows/missing.yml: test' names a workflow file that is not here",
    );
    refused(
        &archive,
        &[
            "init",
            "--artifact-stem",
            "example",
            "--required-check",
            "ci.yml: test",
        ],
        "required check 'ci.yml: test' names a path outside .github/workflows/",
    );
    refused(
        &archive,
        &[
            "init",
            "--artifact-stem",
            "example",
            "--required-check",
            ".github/workflows/ci.yml: a\u{7}b",
        ],
        "required check '.github/workflows/ci.yml: a\\x07b' holds a character a workflow cannot hold",
    );
    // YAML cannot hold U+FFFF, so the workflow would not parse.
    refused(
        &archive,
        &[
            "init",
            "--artifact-stem",
            "example",
            "--required-check",
            ".github/workflows/ci.yml: a\u{ffff}b",
        ],
        "required check '.github/workflows/ci.yml: a\\uffffb' holds a character a workflow cannot hold",
    );
    // GitHub evaluates an expression in a `with:` value, so the gate would
    // wait for a job named after its result.
    for job in ["${{ github.token }}", "test (${{ matrix.python }})"] {
        let check = format!(".github/workflows/ci.yml: {job}");
        refused(
            &archive,
            &[
                "init",
                "--artifact-stem",
                "example",
                "--required-check",
                &check,
            ],
            &format!(
                "required check '{check}' holds '${{{{', which GitHub would evaluate; name the job as GitHub shows it"
            ),
        );
    }

    let python = checkout("python-literal");
    refused(
        &python,
        &["init", CHECK[0], CHECK[1]],
        "pyproject parser requires [project].version; for a dynamic version pass --version-file",
    );
    // Other metadata errors pass through without the --version-file hint.
    let nameless = checkout("python");
    nameless.write("pyproject.toml", "[project]\nversion = \"1.2.3\"\n");
    nameless.commit("no name");
    refused(
        &nameless,
        &["init", CHECK[0], CHECK[1]],
        "pyproject.toml must declare [project].name",
    );
    refused(
        &python,
        &[
            "init",
            "--version-file",
            "example_pkg/v 1.py",
            CHECK[0],
            CHECK[1],
        ],
        "version-file must be a relative path of letters, digits, '.', '_', '-' and '/': 'example_pkg/v 1.py'",
    );

    refused(
        &archive,
        &["init", "--family", "binary", CHECK[0], CHECK[1]],
        "Cargo.toml is missing",
    );
    let binary = checkout("binary");
    binary.write("Cargo.toml", "[package]\nname = \"Example\"\n");
    refused(
        &binary,
        &["init", "--artifact-stem", "example", CHECK[0], CHECK[1]],
        "Cargo.toml [package] name is not a binary name the release accepts: 'Example'",
    );
    binary.write("Cargo.toml", "[package]\nname.workspace = true\n");
    refused(
        &binary,
        &["init", CHECK[0], CHECK[1]],
        "Cargo.toml must state a literal [package] name; workspace inheritance is not supported",
    );
    binary.write("Cargo.toml", "[package]\nname = \"Example\"\n");
    refused(
        &binary,
        &["init", CHECK[0], CHECK[1]],
        "artifact-stem must be lower-case and hyphenated: 'Example'",
    );
}

#[test]
fn init_runs_only_at_the_top_of_the_repository() {
    let repo = checkout("archive");
    std::fs::create_dir(repo.path("sub")).unwrap();
    let out = cli(&repo.path("sub"), &["init", CHECK[0], CHECK[1]], "");
    assert_eq!(out.code, 1);
    assert_eq!(
        out.stderr,
        "release-policy: run init at the repository's top level\n"
    );

    // Git reports an empty prefix inside .git too, which is not the work tree.
    repo.write(".git/.github/workflows/ci.yml", "name: CI\n");
    let out = cli(
        &repo.path(".git"),
        &[
            "init",
            "--family",
            "archive",
            "--artifact-stem",
            "example",
            CHECK[0],
            CHECK[1],
        ],
        "",
    );
    assert_eq!(out.code, 1);
    assert_eq!(
        out.stderr,
        "release-policy: run init at the repository's top level\n"
    );
    assert!(!repo.path(".git/.github/workflows/release.yml").exists());
}

#[test]
fn init_outside_a_git_work_tree_is_refused() {
    let dir = support::tempdir();
    std::fs::write(dir.path().join("VERSION"), "1.0.0\n").unwrap();
    // Stop Git's search at the temporary directory's parent.
    let ceiling = dir.path().parent().unwrap().to_str().unwrap();
    let out = support::cli_env(
        dir.path(),
        &["init", CHECK[0], CHECK[1]],
        "",
        &[("GIT_CEILING_DIRECTORIES", ceiling)],
    );
    assert_eq!(out.code, 1, "{}", out.stdout);
    assert_eq!(
        out.stderr,
        "release-policy: run init inside a Git work tree\n"
    );
    assert!(!dir.path().join(CALLER).exists());
}

#[test]
fn a_required_check_on_the_release_workflow_itself_is_refused() {
    let repo = checkout("archive");
    repo.write(CALLER, "name: Mine\n");
    let out = run(
        &repo,
        &[
            "init",
            "--artifact-stem",
            "example",
            "--required-check",
            ".github/workflows/release.yml: release",
            "--force",
        ],
    );
    assert_eq!(out.code, 1);
    assert_eq!(
        out.stderr,
        "release-policy: required check '.github/workflows/release.yml: release' names the release workflow init writes\n"
    );
    // Untouched, even though --force was given.
    assert_eq!(golden(&repo.path(CALLER)), "name: Mine\n");
}

#[test]
fn a_version_file_on_the_release_workflow_itself_is_refused() {
    let repo = checkout("python-literal");
    // Valid Python with one literal __version__, tracked, so the parser accepts it.
    repo.write(CALLER, "__version__ = \"0.4.1\"\n");
    repo.commit("caller");
    let out = run(
        &repo,
        &[
            "init",
            "--version-file",
            "./.github/workflows/release.yml",
            CHECK[0],
            CHECK[1],
            "--force",
        ],
    );
    assert_eq!(out.code, 1, "{}", out.stdout);
    assert_eq!(
        out.stderr,
        "release-policy: version-file './.github/workflows/release.yml' names the release workflow init writes\n"
    );
    assert_eq!(golden(&repo.path(CALLER)), "__version__ = \"0.4.1\"\n");
}

/// On a case-insensitive file system (Windows and macOS by default, a
/// casefolded Linux directory) another spelling names the same file.
#[test]
fn a_required_check_on_the_caller_in_other_letter_case_is_refused() {
    let repo = checkout("archive");
    repo.write(CALLER, "name: Mine\n");
    if !repo.path(".github/workflows/Release.yml").exists() {
        return; // A case-sensitive file system has no such alias.
    }
    let out = run(
        &repo,
        &[
            "init",
            "--artifact-stem",
            "example",
            "--required-check",
            ".github/workflows/Release.yml: release",
            "--force",
        ],
    );
    assert_eq!(out.code, 1);
    assert_eq!(
        out.stderr,
        "release-policy: required check '.github/workflows/Release.yml: release' names the release workflow init writes\n"
    );
    assert_eq!(golden(&repo.path(CALLER)), "name: Mine\n");
}

/// On a case-sensitive file system Release.yml is a workflow of its own.
#[test]
fn a_required_check_on_a_separate_release_yml_is_accepted() {
    let repo = checkout("archive");
    repo.write(CALLER, "name: Mine\n");
    if repo.path(".github/workflows/Release.yml").exists() {
        return; // A case-insensitive file system names the caller.
    }
    repo.write(".github/workflows/Release.yml", "name: Other\n");
    let out = run(
        &repo,
        &[
            "init",
            "--artifact-stem",
            "example",
            "--required-check",
            ".github/workflows/Release.yml: release",
            "--force",
        ],
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(
        golden(&repo.path(CALLER)).ends_with(
            "      required-checks: |\n        .github/workflows/Release.yml: release\n"
        )
    );
    assert_eq!(
        golden(&repo.path(".github/workflows/Release.yml")),
        "name: Other\n"
    );
}

/// A hard link is another name for the caller on every platform.
#[test]
fn a_required_check_on_a_hard_link_to_the_caller_is_refused() {
    let repo = checkout("archive");
    repo.write(CALLER, "name: Mine\n");
    std::fs::hard_link(repo.path(CALLER), repo.path(".github/workflows/linked.yml")).unwrap();
    let out = run(
        &repo,
        &[
            "init",
            "--artifact-stem",
            "example",
            "--required-check",
            ".github/workflows/linked.yml: release",
            "--force",
        ],
    );
    assert_eq!(out.code, 1);
    assert_eq!(
        out.stderr,
        "release-policy: required check '.github/workflows/linked.yml: release' names the release workflow init writes\n"
    );
    assert_eq!(golden(&repo.path(CALLER)), "name: Mine\n");
}

#[test]
fn init_runs_at_the_top_of_a_linked_worktree() {
    let repo = checkout("archive");
    let parent = support::tempdir();
    let linked = parent.path().join("linked");
    let status = std::process::Command::new("git")
        .args(["worktree", "add", "-q"])
        .arg(&linked)
        .current_dir(repo.root())
        .status()
        .unwrap();
    assert!(status.success());
    let args = args("archive");
    let out = cli(
        &linked,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        "",
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(
        golden(&linked.join(CALLER)),
        golden(&shape("archive").join("release.yml"))
    );
}

#[test]
fn a_source_archive_is_named_after_its_directory_by_default() {
    let parent = support::tempdir();
    let root = parent.path().join("my-archive");
    std::fs::create_dir(&root).unwrap();
    let git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    };
    git(&["init", "-q", "-b", "main"]);
    std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
    std::fs::write(root.join(".github/workflows/ci.yml"), "name: CI\n").unwrap();
    std::fs::write(root.join("VERSION"), "1.0.0\n").unwrap();
    let out = cli(&root, &["init", CHECK[0], CHECK[1]], "");
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(
        golden(&root.join(CALLER)).contains("      artifact-stem: \"my-archive\"\n"),
        "{}",
        golden(&root.join(CALLER))
    );
}

#[test]
fn a_stem_yaml_would_read_as_a_number_or_null_stays_text() {
    let repo = checkout("archive");
    for stem in ["2048", "1e3", "0x10", "null"] {
        let out = run(
            &repo,
            &[
                "init",
                "--artifact-stem",
                stem,
                CHECK[0],
                CHECK[1],
                "--force",
            ],
        );
        assert_eq!(out.code, 0, "{stem}: {}", out.stderr);
        let caller = golden(&repo.path(CALLER));
        assert!(
            caller.contains(&format!("      artifact-stem: \"{stem}\"\n")),
            "{caller}"
        );
    }
}

#[test]
fn a_package_name_that_is_already_a_stem_names_no_binary() {
    let repo = checkout("binary");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"example-tool\"\nversion = \"0.1.0\"\npublish = false\n",
    );
    let out = run(&repo, &["init", CHECK[0], CHECK[1]]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let caller = golden(&repo.path(CALLER));
    assert!(
        caller.contains("      artifact-stem: \"example-tool\"\n"),
        "{caller}"
    );
    assert!(!caller.contains("binary:"), "{caller}");
}

#[test]
fn an_unknown_family_is_refused() {
    let repo = Repo::new();
    repo.write("VERSION", "1.2.3\n");
    repo.commit("fixture");
    let options = release_policy::init::Options {
        family: Some("bogus".into()),
        required_checks: vec![format!("{}: {}", ".github/workflows/ci.yml", "test")],
        artifact_stem: None,
        version_file: None,
        force: false,
    };
    assert_eq!(
        release_policy::init::init(repo.root(), &options).unwrap_err(),
        "unknown family: 'bogus'"
    );
}
