// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `release-policy gates` against the functions of `scripts/gates.sh` it
//! ports. Each case states the answer; where bash runs, the shell function
//! must give the same exit status, stdout and stderr byte for byte.

mod support;

use std::path::Path;
use support::{Output, Repo, cli_env};

/// The binary's answer to `gates <gate...>` in `cwd`, held to `expected`
/// (status, stdout, end of stderr).
fn binary(cwd: &Path, gate: &[&str], env: &[(&str, &str)], expected: (i32, &str, &str)) -> Output {
    let out = cli_env(cwd, &[&["gates"], gate].concat(), "", env);
    assert_eq!(
        (out.code, out.stdout.as_str()),
        (expected.0, expected.1),
        "{gate:?}: {}",
        out.stderr
    );
    assert!(
        out.stderr.ends_with(expected.2),
        "{gate:?}: {:?}",
        out.stderr
    );
    out
}

/// [`binary`], then on Unix the same call to the sourced shell function.
fn check(cwd: &Path, gate: &[&str], env: &[(&str, &str)], expected: (i32, &str, &str)) {
    let _out = binary(cwd, gate, env, expected);
    #[cfg(unix)]
    {
        let function = match gate[0] {
            "archive-metadata" => "derive_archive_metadata".to_string(),
            name => format!("gate_{}", name.replace('-', "_")),
        };
        // The release gates call this one as `... || return 1`, which turns
        // errexit off inside it; every other gate runs as a workflow step calls it.
        let call = if gate[0] == "tag-commit-matches" {
            r#""$@" || exit 1"#
        } else {
            r#""$@""#
        };
        let shell = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!(r#". "$0"; {call}"#))
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/gates.sh"))
            .arg(function)
            .args(&gate[1..])
            .current_dir(cwd)
            .envs(env.iter().copied())
            .env("RELEASE_POLICY_BIN", env!("CARGO_BIN_EXE_release-policy"))
            .output()
            .unwrap();
        assert_eq!(
            (
                shell.status.code().unwrap(),
                String::from_utf8(shell.stdout).unwrap(),
                String::from_utf8(shell.stderr).unwrap(),
            ),
            (_out.code, _out.stdout, _out.stderr),
            "{gate:?}"
        );
    }
}

fn pass(cwd: &Path, gate: &[&str]) {
    check(cwd, gate, &[], (0, "", ""));
}

fn fail(cwd: &Path, gate: &[&str], stderr: &str) {
    check(cwd, gate, &[], (1, "", stderr));
}

/// A checkout with release notes, an annotated v1.2.3 and a lightweight v9.9.9.
fn tagged() -> (Repo, String) {
    let repo = Repo::new();
    repo.write("RELEASE_NOTES.md", "# v1.2.3\n\nRehabilitated.\n");
    repo.write("VERSION", "1.2.3\n");
    repo.write("packages/example-toolkit/VERSION", "2.0.0\n");
    let head = repo.commit("init");
    repo.git(&["tag", "-a", "v1.2.3", "-m", "v1.2.3"]);
    repo.git(&["tag", "v9.9.9"]);
    (repo, head)
}

#[test]
fn tag_format_accepts_only_the_canonical_tag() {
    let (repo, _) = tagged();
    let root = repo.root();
    pass(root, &["tag-format", "v1.2.3"]);
    pass(root, &["tag-format", "v0.1.0", ""]);
    pass(
        root,
        &[
            "tag-format",
            "payday-super-checker/v1.2.3",
            "payday-super-checker",
        ],
    );
    for tag in ["v1.2", "v01.2.3", "v1.2.3-rc1"] {
        fail(
            root,
            &["tag-format", tag],
            &format!(
                "release-policy: version must be canonical MAJOR.MINOR.PATCH\ngate_tag_format: '{tag}' is not the canonical tag for prefix ''\n"
            ),
        );
    }
    fail(
        root,
        &["tag-format", "other/v1.2.3", "payday-super-checker"],
        "release-policy: tag does not match the supplied tag-prefix\ngate_tag_format: 'other/v1.2.3' is not the canonical tag for prefix 'payday-super-checker'\n",
    );
    fail(
        root,
        &["tag-format", "-v1.2.3", "Bad"],
        "release-policy: tag-prefix must be empty or lower-case and hyphenated\ngate_tag_format: '-v1.2.3' is not the canonical tag for prefix 'Bad'\n",
    );
}

#[test]
fn component_identity_ties_directory_prefix_and_identity() {
    let root = &support::tempdir();
    let root = root.path();
    fn gate(args: [&str; 4]) -> Vec<&str> {
        [&["component-identity"][..], &args].concat()
    }
    pass(root, &gate([".", "", "anything", "artifact-stem"]));
    pass(
        root,
        &gate(["packages/tool", "tool", "tool", "artifact-stem"]),
    );
    pass(
        root,
        &gate(["tool", "tool", "tool", "distribution identity"]),
    );
    let refused = |args, message: &str| {
        fail(
            root,
            &gate(args),
            &format!("gate_component_identity: {message}\n"),
        );
    };
    refused(
        [".", "tool", "tool", "artifact-stem"],
        "root releases require an empty tag-prefix",
    );
    refused(
        ["packages/tool", "", "tool", "artifact-stem"],
        "nested releases require a tag-prefix",
    );
    refused(
        ["packages/tool", "other", "other", "artifact-stem"],
        "directory identity 'tool' != tag-prefix 'other'",
    );
    refused(
        ["packages/tool/", "tool", "tool", "artifact-stem"],
        "directory identity '' != tag-prefix 'tool'",
    );
    refused(
        ["packages/tool", "tool", "-tool", "distribution identity"],
        "distribution identity '-tool' != tag-prefix 'tool'",
    );
}

#[test]
fn tag_gates_need_an_annotated_tag_on_the_commit() {
    let (repo, head) = tagged();
    let root = repo.root();
    pass(root, &["annotated-tag", "v1.2.3"]);
    for tag in ["v9.9.9", "v0.0.0"] {
        fail(
            root,
            &["annotated-tag", tag],
            &format!("gate_annotated_tag: '{tag}' is not an annotated tag object\n"),
        );
    }
    pass(root, &["tag-commit-matches", "v1.2.3", &head]);
    pass(root, &["tag-commit-matches", "v9.9.9", &head]);
    let zeros = "0".repeat(40);
    fail(
        root,
        &["tag-commit-matches", "v1.2.3", &zeros],
        &format!("gate_tag_commit_matches: tag commit {head} != expected {zeros}\n"),
    );
    // git names the revision it could not resolve on stdout, then fails.
    fail(
        root,
        &["tag-commit-matches", "v0.0.0", &head],
        &format!(
            "gate_tag_commit_matches: tag commit refs/tags/v0.0.0^{{commit}} != expected {head}\n"
        ),
    );
}

#[test]
fn notes_header_reads_the_first_line_of_the_release_notes() {
    let (repo, _) = tagged();
    let root = repo.root();
    pass(root, &["notes-header", "v1.2.3"]);
    pass(root, &["notes-header", "v1.2.3", "."]);
    fail(
        root,
        &["notes-header", "v1.2.4"],
        "gate_notes_header: first line '# v1.2.3' != '# v1.2.4'\n",
    );
    fail(
        root,
        &["notes-header", "v1.2.3", "packages/example-toolkit"],
        "gate_notes_header: RELEASE_NOTES.md missing\n",
    );
    repo.write("packages/example-toolkit/RELEASE_NOTES.md", "# v2.0.0\r\n");
    fail(
        root,
        &["notes-header", "v2.0.0", "packages/example-toolkit"],
        "gate_notes_header: first line '# v2.0.0\r' != '# v2.0.0'\n",
    );
    repo.write("packages/example-toolkit/RELEASE_NOTES.md", "# v2.0.0");
    pass(
        root,
        &["notes-header", "v2.0.0", "packages/example-toolkit"],
    );
    repo.write("packages/example-toolkit/RELEASE_NOTES.md", "");
    fail(
        root,
        &["notes-header", "v2.0.0", "packages/example-toolkit"],
        "gate_notes_header: first line '' != '# v2.0.0'\n",
    );
    pass(root, &["notes-header", "v1.2.3", ""]);
    std::fs::create_dir(repo.path("packages/RELEASE_NOTES.md")).unwrap();
    fail(
        root,
        &["notes-header", "-v", "packages"],
        "gate_notes_header: RELEASE_NOTES.md missing\n",
    );
}

#[test]
fn clean_tree_refuses_tracked_changes_and_unreadable_status() {
    let (repo, _) = tagged();
    let root = repo.root();
    pass(root, &["clean-tree"]);
    repo.write("untracked.txt", "new\n");
    pass(root, &["clean-tree"]);
    repo.write("VERSION", "1.2.4\n");
    fail(
        root,
        &["clean-tree"],
        "gate_clean_tree: working tree has tracked modifications\n",
    );
    let missing = repo.path("missing");
    check(
        root,
        &["clean-tree"],
        &[("GIT_DIR", missing.to_str().unwrap())],
        (
            1,
            "",
            "gate_clean_tree: could not read the working tree status\n",
        ),
    );
}

#[test]
fn archive_metadata_reads_one_canonical_version_line() {
    let (repo, _) = tagged();
    let root = repo.root();
    let ok = |gate: &[&str], stdout: &str| check(root, gate, &[], (0, stdout, ""));
    let refused = |gate: &[&str], message: &str| {
        fail(root, gate, &format!("derive_archive_metadata: {message}\n"));
    };
    let gate = |stem, file| ["archive-metadata", stem, file];
    ok(
        &gate("example-toolkit", "VERSION"),
        "example-toolkit\n1.2.3\n",
    );
    ok(
        &gate("example-toolkit", "./VERSION"),
        "example-toolkit\n1.2.3\n",
    );
    ok(
        &["archive-metadata", "example-toolkit", "VERSION", ""],
        "example-toolkit\n1.2.3\n",
    );
    ok(
        &[
            "archive-metadata",
            "example-toolkit",
            "VERSION",
            "packages/example-toolkit",
        ],
        "example-toolkit\n2.0.0\n",
    );
    for stem in [
        "Example-Toolkit",
        "../example",
        "-example",
        "example--toolkit",
        "",
    ] {
        refused(
            &gate(stem, "VERSION"),
            "artifact-stem must be lower-case and hyphenated",
        );
    }
    refused(
        &gate("example-toolkit", "packages\\VERSION"),
        "version-file must use a safe relative POSIX path",
    );
    for file in ["../VERSION", "/VERSION", ""] {
        refused(
            &gate("example-toolkit", file),
            "version-file must be a safe relative path",
        );
    }
    for file in [".", "./", "packages", "MISSING"] {
        refused(
            &gate("example-toolkit", file),
            "version-file is missing, outside the checkout, or not a file",
        );
    }
    for (text, version) in [
        ("1.2.3", "1.2.3"),
        ("1.2.3\r\n", "1.2.3"),
        ("10.0.0\n", "10.0.0"),
    ] {
        repo.write("VERSION", text);
        ok(
            &gate("example-toolkit", "VERSION"),
            &format!("example-toolkit\n{version}\n"),
        );
    }
    for text in [
        "01.2.3\n",
        "1.2.3\n4.5.6\n",
        "1.2.3\n\n",
        "1.2.3\r",
        " 1.2.3\n",
        "1.2\n",
        "",
    ] {
        repo.write("VERSION", text);
        refused(
            &gate("example-toolkit", "VERSION"),
            "version-file must contain one canonical MAJOR.MINOR.PATCH line",
        );
    }
    repo.write("VERSION", "\u{feff}1.2.3\n");
    refused(
        &gate("example-toolkit", "VERSION"),
        "version-file must not contain a BOM",
    );
    repo.write("VERSION", b"1.2.\xff\n");
    refused(
        &gate("example-toolkit", "VERSION"),
        "version-file must be UTF-8",
    );
}

#[test]
fn archive_metadata_validates_the_source_directory_first() {
    let (repo, _) = tagged();
    let root = repo.root();
    std::fs::create_dir(repo.path("untracked")).unwrap();
    for (source, message) in [
        (
            "../outside",
            "source-directory must be a relative POSIX directory",
        ),
        ("absent", "source-directory is missing: absent"),
        (
            "untracked",
            "source-directory must contain tracked Git files: untracked",
        ),
    ] {
        fail(
            root,
            &["archive-metadata", "Bad-Stem", "VERSION", source],
            &format!("release-policy: {message}\n"),
        );
    }
}

#[cfg(unix)]
#[test]
fn archive_metadata_refuses_a_version_file_that_leads_outside() {
    let (repo, _) = tagged();
    let outside = support::tempdir();
    std::fs::write(outside.path().join("VERSION"), "1.2.3\n").unwrap();
    assert!(support::symlink(
        &outside.path().join("VERSION"),
        &repo.path("packages/example-toolkit/LINK")
    ));
    fail(
        repo.root(),
        &[
            "archive-metadata",
            "example-toolkit",
            "LINK",
            "packages/example-toolkit",
        ],
        "derive_archive_metadata: version-file is missing, outside the checkout, or not a file\n",
    );
}

#[test]
fn a_git_that_cannot_start_fails_the_git_gates() {
    if !support::rerun_without_programs("a_git_that_cannot_start_fails_the_git_gates") {
        return;
    }
    let root = support::tempdir();
    let root = root.path();
    let gates: [(&[&str], &str); 3] = [
        (
            &["annotated-tag", "v1.2.3"],
            "gate_annotated_tag: 'v1.2.3' is not an annotated tag object\n",
        ),
        (
            &["tag-commit-matches", "v1.2.3", "abc"],
            "gate_tag_commit_matches: tag commit  != expected abc\n",
        ),
        (
            &["clean-tree"],
            "gate_clean_tree: could not read the working tree status\n",
        ),
    ];
    for (gate, stderr) in gates {
        let out = binary(root, gate, &[], (1, "", ""));
        assert_eq!(out.stderr, stderr);
    }
}
