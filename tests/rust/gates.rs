// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `release-policy gates` against the functions of `scripts/gates.sh` it
//! ports. Each case states the answer; where bash runs, the shell function
//! must give the same exit status, stdout and stderr byte for byte.

mod support;

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;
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
        out.stderr.ends_with(expected.2) && (out.stderr.is_empty() || !expected.2.is_empty()),
        "{gate:?}: {:?}",
        out.stderr
    );
    out
}

/// The sourced shell function for `gate`, given `values` exactly.
#[cfg(unix)]
fn shell(
    cwd: &Path,
    gate: &str,
    values: &[OsString],
    env: &[(&str, &str)],
) -> std::process::Output {
    // The release gates call this one as `... || return 1`, which turns
    // errexit off inside it; every other gate runs as a workflow step calls it.
    let call = if gate == "tag-commit-matches" {
        OR_EXIT
    } else {
        BARE
    };
    shell_as(cwd, gate, values, env, call)
}

#[cfg(unix)]
const BARE: &str = r#""$@""#;
#[cfg(unix)]
const OR_EXIT: &str = r#""$@" || exit 1"#;

/// [`shell`] with the function called as `call`: [`BARE`] or [`OR_EXIT`].
#[cfg(unix)]
fn shell_as(
    cwd: &Path,
    gate: &str,
    values: &[OsString],
    env: &[(&str, &str)],
    call: &str,
) -> std::process::Output {
    let function = match gate {
        "archive-metadata" => "derive_archive_metadata".to_string(),
        "skill-archives" => "expand_skill_archives".to_string(),
        "validate-skill-archives" => "validate_skill_archives".to_string(),
        name => format!("gate_{}", name.replace('-', "_")),
    };
    Command::new("bash")
        .env_remove("GH")
        .arg("-c")
        .arg(format!(r#". "$0"; {call}"#))
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/gates.sh"))
        .arg(function)
        .args(values)
        .current_dir(cwd)
        .envs(env.iter().copied())
        .env("RELEASE_POLICY_BIN", env!("CARGO_BIN_EXE_release-policy"))
        .output()
        .unwrap()
}

/// [`binary`], then on Unix the same call to the sourced shell function.
fn check(cwd: &Path, gate: &[&str], env: &[(&str, &str)], expected: (i32, &str, &str)) {
    let _out = binary(cwd, gate, env, expected);
    #[cfg(unix)]
    {
        let values: Vec<OsString> = gate[1..].iter().map(OsString::from).collect();
        let shell = shell(cwd, gate[0], &values, env);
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

/// `gates <gate> <values>` exits `code`; on Unix the shell function gives
/// the same status and stdout, and the same stderr where every value is UTF-8.
fn literal(cwd: &Path, gate: &str, values: &[OsString], code: i32) {
    compare(cwd, gate, values, code, true);
}

/// [`literal`] without the stderr comparison: where the shell hands a value to
/// the published binary's `python-release` options, which read a hyphen-led
/// value as an option, or prints bytes that are not UTF-8.
fn status_only(cwd: &Path, gate: &str, values: &[OsString], code: i32) {
    compare(cwd, gate, values, code, false);
}

fn compare(cwd: &Path, gate: &str, values: &[OsString], code: i32, stderr: bool) {
    let out = Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .env_remove("GH")
        .arg("gates")
        .arg(gate)
        .args(values)
        .current_dir(cwd)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    assert_eq!(out.status.code(), Some(code), "{gate} {values:?}: {stdout}");
    #[cfg(unix)]
    {
        let shell = shell(cwd, gate, values, &[]);
        assert_eq!(shell.status.code(), out.status.code(), "{gate} {values:?}");
        assert_eq!(shell.stdout, out.stdout, "{gate} {values:?}");
        if stderr && values.iter().all(|value| value.to_str().is_some()) {
            assert_eq!(shell.stderr, out.stderr, "{gate} {values:?}");
        }
    }
    let _ = stderr;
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
    let gates: [(&[&str], &str); 5] = [
        (
            &["validate-skill-archives", "HEAD", ".", "skills/a-skill"],
            "validate_skill_archives: skills/a-skill has no tracked files at HEAD\n",
        ),
        (
            &["skill-archives", "HEAD", ".", "skills/*"],
            "expand_skill_archives: skills has no skill directories at HEAD\n",
        ),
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
        let out = binary(root, gate, &[], (1, "", stderr));
        assert_eq!(out.stderr, stderr);
    }
}

fn os(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

/// The shell hands the source directory to sed and to `python-release`,
/// which read a leading `-` as an option, so it fails even where the
/// directory exists and is tracked. BSD sed stops reading options at its
/// script, so on macOS `gate_notes_header` passes and the binary is stricter.
#[test]
fn a_hyphen_led_source_directory_fails() {
    let (repo, _) = tagged();
    let root = repo.root();
    repo.write("-x/RELEASE_NOTES.md", "# v1.2.3\n");
    repo.write("-x/VERSION", "1.2.3\n");
    repo.commit("hyphen-led");
    let cases: [(&[&str], &str); 2] = [
        (&["notes-header", "v1.2.3", "-x"], "gate_notes_header"),
        (
            &["archive-metadata", "example-toolkit", "VERSION", "-x"],
            "derive_archive_metadata",
        ),
    ];
    for (gate, function) in cases {
        let message = format!("{function}: source-directory must not begin with '-'\n");
        binary(root, gate, &[], (1, "", &message));
        if cfg!(not(target_os = "macos")) || function == "derive_archive_metadata" {
            status_only(root, gate[0], &os(&gate[1..]), 1);
        }
    }
    // clap reads a lone `-` as a value, so there the earlier shell's
    // `archive-metadata` passed a tracked directory the binary refuses; the
    // function now runs the binary and refuses it too.
    repo.write("-/VERSION", "1.2.3\n");
    repo.commit("dash");
    let gate = ["archive-metadata", "example-toolkit", "VERSION", "-"];
    let message = "derive_archive_metadata: source-directory must not begin with '-'\n";
    binary(root, &gate, &[], (1, "", message));
    #[cfg(unix)]
    assert_eq!(
        shell(root, gate[0], &os(&gate[1..]), &[]).status.code(),
        Some(1)
    );
}

/// No hyphen-led value, in any argument position of any gate, passes the
/// binary where the shell function fails, called bare or after `|| exit 1`.
/// Each value is also a tracked directory holding passing release notes and
/// version file, or a tracked version file.
#[cfg(unix)]
#[test]
fn no_hyphen_led_value_passes_where_the_shell_fails() {
    let (repo, head) = tagged();
    let root = repo.root();
    let values = ["-x", "--help", "-h", "--", "-", "-VERSION"];
    for directory in &values[..5] {
        repo.write(&format!("{directory}/RELEASE_NOTES.md"), "# v1.2.3\n");
        repo.write(&format!("{directory}/VERSION"), "1.2.3\n");
    }
    repo.write("-VERSION", "1.2.3\n");
    repo.write("skills/good-skill/SKILL.md", "skill\n");
    let commit = repo.commit("hyphen-led");
    let gates: [&[&str]; 9] = [
        &["tag-format", "v1.2.3", ""],
        &["component-identity", "pkg/tool", "tool", "tool", "label"],
        &["annotated-tag", "v1.2.3"],
        &["tag-commit-matches", "v1.2.3", &head],
        &["notes-header", "v1.2.3", "."],
        &["clean-tree", ""],
        &["archive-metadata", "example-toolkit", "VERSION", "."],
        &["skill-archives", &commit, ".", "skills/*"],
        &["validate-skill-archives", &commit, ".", "skills/good-skill"],
    ];
    let mut passed = 0;
    for gate in gates {
        for position in 1..gate.len() {
            for value in values {
                let mut args = gate.to_vec();
                args[position] = value;
                let rust = cli_env(root, &[&["gates"], &args[..]].concat(), "", &[]);
                if rust.code != 0 {
                    continue;
                }
                passed += 1;
                for call in [BARE, OR_EXIT] {
                    let shell = shell_as(root, args[0], &os(&args[1..]), &[], call);
                    assert_eq!(
                        (
                            shell.status.code(),
                            String::from_utf8(shell.stdout).unwrap()
                        ),
                        (Some(0), rust.stdout.clone()),
                        "{args:?} as {call}"
                    );
                }
            }
        }
    }
    assert!(passed > 0);
}

/// Every value reaches the gate as data: no help flag, no `--` escape, no
/// option, in any position, as the shell function reads its arguments.
#[test]
fn every_value_is_read_literally() {
    let (repo, head) = tagged();
    let root = repo.root();
    repo.write("-VERSION", "1.2.3\n");
    repo.write("dirty.txt", "clean\n");
    repo.commit("more");
    for v in ["--help", "-h", "--", "-x", ""] {
        let tagless = if v.is_empty() { 0 } else { 1 };
        literal(root, "tag-format", &os(&[v]), 1);
        status_only(root, "tag-format", &os(&["v1.2.3", v]), tagless);
        status_only(root, "tag-format", &os(&[v, "v1.2.3"]), 1);
        literal(
            root,
            "component-identity",
            &os(&[v, "tool", "tool", "artifact-stem"]),
            1,
        );
        literal(
            root,
            "component-identity",
            &os(&["pkg/tool", v, "tool", "artifact-stem"]),
            1,
        );
        literal(
            root,
            "component-identity",
            &os(&["pkg/tool", "tool", v, "artifact-stem"]),
            1,
        );
        literal(
            root,
            "component-identity",
            &os(&["pkg/tool", "tool", "tool", v]),
            0,
        );
        literal(root, "annotated-tag", &os(&[v]), 1);
        literal(root, "annotated-tag", &os(&[v, "v1.2.3"]), 1);
        literal(root, "tag-commit-matches", &os(&[v, &head]), 1);
        literal(root, "tag-commit-matches", &os(&["v1.2.3", v]), 1);
        literal(root, "notes-header", &os(&[v]), 1);
        literal(root, "notes-header", &os(&["v1.2.3", v]), tagless);
        literal(root, "clean-tree", &os(&[v]), 0);
        literal(root, "archive-metadata", &os(&[v, "VERSION"]), 1);
        literal(root, "archive-metadata", &os(&["example-toolkit", v]), 1);
        status_only(
            root,
            "archive-metadata",
            &os(&["example-toolkit", "VERSION", v]),
            tagless,
        );
    }
    literal(
        root,
        "archive-metadata",
        &os(&["example-toolkit", "-VERSION"]),
        0,
    );
    literal(root, "tag-format", &os(&["v1.2.3", "", "--help"]), 0);
    repo.write("dirty.txt", "dirty\n");
    for v in ["--help", "-h", "--"] {
        literal(root, "clean-tree", &os(&[v]), 1);
    }
}

#[cfg(unix)]
#[test]
fn values_that_are_not_utf8_fail_as_the_shell_fails() {
    use std::os::unix::ffi::OsStringExt;
    let (repo, head) = tagged();
    let root = repo.root();
    let bad = || OsString::from_vec(b"\xff".to_vec());
    let with = |before: &[&str], after: &[&str]| [os(before), vec![bad()], os(after)].concat();
    literal(root, "tag-format", &with(&[], &[]), 1);
    literal(root, "tag-format", &with(&["v1.2.3"], &[]), 1);
    literal(
        root,
        "component-identity",
        &with(&[], &["tool", "tool", "artifact-stem"]),
        1,
    );
    literal(root, "annotated-tag", &with(&[], &[]), 1);
    literal(root, "tag-commit-matches", &with(&[], &[&head]), 1);
    literal(root, "notes-header", &with(&[], &[]), 1);
    literal(root, "clean-tree", &with(&[], &[]), 0);
    literal(root, "archive-metadata", &with(&[], &["VERSION"]), 1);
    literal(
        root,
        "archive-metadata",
        &with(&["example-toolkit"], &[]),
        1,
    );
    literal(
        root,
        "archive-metadata",
        &with(&["example-toolkit", "VERSION"], &[]),
        1,
    );
    for gate in ["skill-archives", "validate-skill-archives"] {
        literal(root, gate, &with(&[], &[".", "x"]), 1);
        literal(root, gate, &with(&[&head], &["x"]), 1);
        literal(root, gate, &with(&[&head, "."], &[]), 1);
    }
    // Bytes the shell would compare equal: the binary refuses them (stricter).
    let out = Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .env_remove("GH")
        .args([OsString::from("gates"), "component-identity".into()])
        .args([
            OsString::from_vec(b"pkg/\xff".to_vec()),
            bad(),
            bad(),
            "label".into(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stderr,
        b"release-policy: gate arguments must be valid Unicode\n"
    );
}

#[test]
fn notes_header_compares_bytes_not_their_decoding() {
    let (repo, _) = tagged();
    repo.write("RELEASE_NOTES.md", b"# v1\xff\n");
    status_only(repo.root(), "notes-header", &os(&["v1\u{fffd}"]), 1);
}

#[test]
fn a_failed_git_fails_tag_commit_matches() {
    // The shell, after `|| return 1`, passed here: git printed nothing on stdout.
    let outside = support::tempdir();
    let out = cli_env(
        outside.path(),
        &["gates", "tag-commit-matches", "v1.2.3", ""],
        "",
        &[(
            "GIT_CEILING_DIRECTORIES",
            outside.path().parent().unwrap().to_str().unwrap(),
        )],
    );
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .ends_with("gate_tag_commit_matches: tag commit  != expected \n"),
        "{}",
        out.stderr
    );
}

#[test]
fn a_missing_gate_or_argument_is_a_usage_error() {
    let root = support::tempdir();
    let usage = "release-policy: gates needs one of: tag-format, component-identity, annotated-tag, tag-commit-matches, notes-header, clean-tree, archive-metadata, skill-archives, validate-skill-archives, main-matches, main-contains, no-existing-release, release, archive-release, release-inputs\n";
    for gate in [&[][..], &["--help"], &["nope"]] {
        let out = support::cli(root.path(), &[&["gates"][..], gate].concat(), "");
        assert_eq!((out.code, out.stderr.as_str()), (2, usage));
    }
    let out = support::cli(
        root.path(),
        &["gates", "component-identity", "a", "b", "c"],
        "",
    );
    assert_eq!(
        (out.code, out.stderr.as_str()),
        (
            2,
            "release-policy: gates component-identity needs 4 arguments\n"
        )
    );
    let out = support::cli(root.path(), &["gates", "skill-archives", "HEAD", "."], "");
    assert_eq!(
        (out.code, out.stderr.as_str()),
        (
            2,
            "release-policy: gates skill-archives needs 3 arguments\n"
        )
    );
}

/// The skill fixture of `tests/test_gates.sh` and more: directories that pass,
/// one for each refusal, modes and paths set only in the index (no executable
/// bit, link or odd name on disk), a listing longer than a pipe buffer and an
/// untracked directory. Returns the checkout and its commit.
fn skills() -> (Repo, String) {
    let repo = Repo::new();
    for file in [
        "skills/good-skill/SKILL.md",
        "skills/other-skill/SKILL.md",
        "other/good-skill/SKILL.md",
        "skills/nested-skill/SKILL.md",
        "skills/nested-skill/inner/SKILL.md",
        "skills/deep-skill/inner/SKILL.md",
        "skills/Bad_Name/SKILL.md",
        "-x/hy-skill/SKILL.md",
        "pack/a-skill/SKILL.md",
        "pack/a-skill-two/SKILL.md",
        "pack/b-skill/SKILL.md",
        "linkpack/a-skill/SKILL.md",
        "modpack/a-skill/SKILL.md",
        "mixpack/a-skill/SKILL.md",
    ] {
        repo.write(file, "skill\n");
    }
    for file in [
        "skills/good-skill/references/notes.md",
        "skills/bare-skill/notes.md",
        "packages/tool/source.txt",
        "pack/a-skill/references/notes.md",
        "pack/README.md",
        "emptypack/README.md",
        "mixpack/b-skill/notes.md",
    ] {
        repo.write(file, "notes\n");
    }
    repo.git(&["add", "-A"]);
    let blob = repo.git(&["hash-object", "-w", "pack/README.md"]);
    let mut index = vec![
        ("100644", "skills/run-skill/SKILL.md".to_string()),
        ("100755", "skills/run-skill/run.sh".into()),
        ("100644", "skills/link-skill/SKILL.md".into()),
        ("120000", "skills/link-skill/link".into()),
        ("100644", "skills/sub-skill/SKILL.md".into()),
        ("160000", "skills/sub-skill/module".into()),
        ("100644", "skills/quoted-skill/SKILL.md".into()),
        ("100644", "skills/quoted-skill/caf\u{e9}/SKILL.md".into()),
        ("100644", "skills/case-skill/SKILL.md".into()),
        ("100644", "skills/case-skill/references/skill.md".into()),
        ("100644", "skills/attr-skill/SKILL.md".into()),
        (
            "100644",
            "skills/attr-skill/references/.gitattributes".into(),
        ),
        ("120000", "linkpack/other-skill".into()),
        ("160000", "modpack/module".into()),
        ("100644", "skills/big-skill/SKILL.md".into()),
    ];
    for n in 1..=2000 {
        let path = format!("skills/big-skill/references/note-{n:04}-padding-to-lengthen.md");
        index.push(("100644", path));
    }
    for (skill, name, _) in FOLDS {
        index.push(("100644", format!("skills/{skill}-skill/SKILL.md")));
        index.push(("100644", format!("skills/{skill}-skill/sub/{name}")));
    }
    if cfg!(unix) {
        // Git for Windows refuses a control character in a path.
        index.push(("100644", "skills/line-skill/SKILL.md".into()));
        index.push(("100644", "skills/line-skill/a\nSKILL.md".into()));
        index.push(("100644", "binpack/z-skill/SKILL.md".into()));
    }
    let mut info: Vec<u8> = index
        .iter()
        .flat_map(|(mode, path)| format!("{mode} {blob}\t{path}\0").into_bytes())
        .collect();
    if cfg!(unix) {
        // A directory name that is not UTF-8, alone and beside a skill.
        for parent in ["binpack", "onlybad"] {
            info.extend(format!("100644 {blob}\t{parent}/").bytes());
            info.extend(b"\xffbad/SKILL.md\0");
        }
    }
    let mut update = Command::new("git")
        .args(["update-index", "--add", "-z", "--index-info"])
        .current_dir(repo.root())
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    update.stdin.take().unwrap().write_all(&info).unwrap();
    assert!(update.wait().unwrap().success());
    repo.git(&["config", "core.quotePath", "true"]);
    repo.git(&["commit", "-q", "-m", "skills"]);
    repo.write("skills/loose-skill/SKILL.md", "skill\n");
    let commit = repo.git(&["rev-parse", "HEAD"]);
    (repo, commit)
}

/// `gates <gate> <commit> <source> <list>` against [`skills`], as [`check`].
fn skill_case(
    root: &Path,
    gate: &str,
    commit: &str,
    source: &str,
    list: &str,
    out: (i32, &str, &str),
) {
    check(root, &[gate, commit, source, list], &[], out);
}

#[test]
fn validate_skill_archives_passes_tracked_skill_directories() {
    let (repo, commit) = skills();
    let root = repo.root();
    for (source, list, stdout) in [
        (
            ".",
            "skills/good-skill\r\n\nskills/other-skill",
            "skills/good-skill\nskills/other-skill\n",
        ),
        ("skills", "skills/good-skill", "skills/good-skill\n"),
        (".", "", ""),
        (".", "\n\r\n", ""),
        (".", "skills/big-skill", "skills/big-skill\n"),
    ] {
        skill_case(
            root,
            "validate-skill-archives",
            &commit,
            source,
            list,
            (0, stdout, ""),
        );
    }
}

#[test]
fn validate_skill_archives_refuses_each_bad_entry() {
    let (repo, commit) = skills();
    let root = repo.root();
    let one = "needs exactly one SKILL.md, at its top";
    let odd = "holds an executable, link or submodule";
    let loose = format!("skills/loose-skill has no tracked files at {commit}");
    let mut cases = vec![
        (
            ".",
            "skills/quoted-skill",
            "",
            format!("skills/quoted-skill {one}"),
        ),
        (
            ".",
            "skills/case-skill",
            "",
            format!("skills/case-skill {one}"),
        ),
        (
            ".",
            "skills/nested-skill",
            "",
            format!("skills/nested-skill {one}"),
        ),
        (
            ".",
            "skills/deep-skill",
            "",
            format!("skills/deep-skill {one}"),
        ),
        (
            ".",
            "skills/bare-skill",
            "",
            format!("skills/bare-skill {one}"),
        ),
        (
            ".",
            "skills/run-skill",
            "",
            format!("skills/run-skill {odd}"),
        ),
        (
            ".",
            "skills/link-skill",
            "",
            format!("skills/link-skill {odd}"),
        ),
        (
            ".",
            "skills/sub-skill",
            "",
            format!("skills/sub-skill {odd}"),
        ),
        (
            ".",
            "skills/attr-skill",
            "",
            "skills/attr-skill holds a .gitattributes file".into(),
        ),
        (
            ".",
            "skills/Bad_Name",
            "",
            "'Bad_Name' is not a lower-case hyphenated name".into(),
        ),
        (
            ".",
            "skills/good-skill\nother/good-skill",
            "skills/good-skill\n",
            "'good-skill' is listed twice".into(),
        ),
        (
            ".",
            "skills/good-skill\nskills/bare-skill",
            "skills/good-skill\n",
            format!("skills/bare-skill {one}"),
        ),
        (".", "skills/loose-skill", "", loose),
        (
            "packages/tool",
            "skills/good-skill",
            "",
            "skills/good-skill is outside packages/tool".into(),
        ),
        (
            "",
            "skills/good-skill",
            "",
            "skills/good-skill is outside ".into(),
        ),
        (
            "skills/",
            "skills/good-skill",
            "",
            "skills/good-skill is outside skills/".into(),
        ),
    ];
    for unsafe_path in [
        "skills/../skills/good-skill",
        "skills/./good-skill",
        "/skills/good-skill",
        "skills//good-skill",
        "skills/good-skill/",
        " skills/good-skill",
        "skills/*",
        "..",
        ".",
    ] {
        let message = format!("'{unsafe_path}' is not a safe relative path");
        cases.push((".", unsafe_path, "", message));
    }
    if cfg!(unix) {
        // git -z keeps the newline, which tr makes a slash: a second SKILL.md.
        cases.push((
            ".",
            "skills/line-skill",
            "",
            format!("skills/line-skill {one}"),
        ));
    }
    for (source, list, stdout, message) in cases {
        let stderr = format!("validate_skill_archives: {message}\n");
        skill_case(
            root,
            "validate-skill-archives",
            &commit,
            source,
            list,
            (1, stdout, stderr.as_str()),
        );
    }
    // Git's own error comes first, as in the shell.
    let stderr = "validate_skill_archives: skills/good-skill has no tracked files at nope\n";
    skill_case(
        root,
        "validate-skill-archives",
        "nope",
        ".",
        "skills/good-skill",
        (1, "", stderr),
    );
}

/// Names below a skill's top that GNU grep -i, in a UTF-8 locale, reads as
/// `skill.md` (true) or not (false).
const FOLDS: [(&str, &str, bool); 6] = [
    ("long-s", "\u{17f}kill.md", true),
    ("dotless", "sk\u{131}ll.md", true),
    ("kelvin", "s\u{212a}ill.md", false),
    ("eszett", "\u{df}kill.md", false),
    ("ligature", "\u{fb06}kill.md", false),
    ("dotted", "sk\u{130}ll.md", false),
];

/// A second SKILL.md spelt with `ſ` or `ı` fails, as the shell's grep counts
/// it in a UTF-8 locale; no other character outside ASCII counts.
#[test]
fn skill_md_is_counted_as_grep_counts_it() {
    let (repo, commit) = skills();
    let root = repo.root();
    for (skill, _, counted) in FOLDS {
        let directory = format!("skills/{skill}-skill");
        let gate: [&str; 4] = ["validate-skill-archives", &commit, ".", &directory];
        let (code, stdout, stderr) = if counted {
            let message = "needs exactly one SKILL.md, at its top";
            (
                1,
                String::new(),
                format!("validate_skill_archives: {directory} {message}\n"),
            )
        } else {
            (0, format!("{directory}\n"), String::new())
        };
        let out = binary(root, &gate, &[], (code, &stdout, &stderr));
        assert_eq!(out.stderr, stderr);
        #[cfg(target_os = "linux")]
        {
            let shell = shell(root, gate[0], &os(&gate[1..]), &[("LC_ALL", "C.UTF-8")]);
            let shell = (shell.status.code(), shell.stdout, shell.stderr);
            assert_eq!(
                shell,
                (Some(code), stdout.into_bytes(), stderr.into_bytes())
            );
        }
    }
}

/// A hyphen-led commit fails with the gate's message alone: git, which would
/// read it as an option, never runs.
#[test]
fn a_hyphen_led_commit_fails_without_reaching_git() {
    let (repo, _) = skills();
    let root = repo.root();
    for commit in ["-x", "--help", "-h"] {
        for (gate, list, stderr) in [
            (
                "validate-skill-archives",
                "skills/good-skill",
                format!(
                    "validate_skill_archives: skills/good-skill has no tracked files at {commit}\n"
                ),
            ),
            (
                "skill-archives",
                "pack/*",
                format!("expand_skill_archives: pack has no skill directories at {commit}\n"),
            ),
        ] {
            let out = binary(root, &[gate, commit, ".", list], &[], (1, "", &stderr));
            assert_eq!(out.stderr, stderr);
            status_only(root, gate, &os(&[commit, ".", list]), 1);
        }
    }
}

/// A parent's directory whose name is not UTF-8 is refused as unsafe. In a
/// UTF-8 locale the earlier shell's grep dropped its line as binary and
/// skipped it, so there it passed the other directories; the function now
/// runs the binary and refuses them too.
#[cfg(unix)]
#[test]
fn a_parent_line_refuses_a_directory_name_that_is_not_utf8() {
    let (repo, commit) = skills();
    let root = repo.root();
    let refused = "validate_skill_archives: 'binpack/\u{fffd}bad' is not a safe relative path\n";
    let gate: [&str; 4] = ["skill-archives", &commit, ".", "binpack/*"];
    binary(root, &gate, &[], (1, "binpack/z-skill\n", refused));
    let refused = refused.replace("binpack", "onlybad");
    let gate: [&str; 4] = ["skill-archives", &commit, ".", "onlybad/*"];
    binary(root, &gate, &[], (1, "", &refused));
    #[cfg(target_os = "linux")]
    for (list, code, stdout) in [("binpack/*", 1, "binpack/z-skill\n"), ("onlybad/*", 1, "")] {
        let values = os(&[&commit, ".", list]);
        let shell = shell(root, "skill-archives", &values, &[("LC_ALL", "C.UTF-8")]);
        let shell = (shell.status.code(), shell.stdout);
        assert_eq!(shell, (Some(code), stdout.as_bytes().to_vec()));
    }
}

/// A closed stdout fails a gate that prints, as the shell's printf fails
/// there; a redirection to /dev/null passes in both.
#[cfg(unix)]
#[test]
fn a_closed_stdout_fails_a_gate_that_prints() {
    let (repo, commit) = skills();
    let root = repo.root();
    repo.write("VERSION", "1.2.3\n");
    repo.commit("version");
    let piped_tr_passes = Command::new("bash")
        .args([
            "-c",
            r#"set -o pipefail; f() { printf 'x\n' | tr -d '\r'; }; f >&-"#,
        ])
        .status()
        .unwrap()
        .success();
    let gates: [&[&str]; 3] = [
        &["validate-skill-archives", &commit, ".", "skills/good-skill"],
        &["skill-archives", &commit, ".", "pack/*"],
        &["archive-metadata", "example-toolkit", "VERSION"],
    ];
    for gate in gates {
        // `1<>/dev/null` opens it read-write, as Python's subprocess.DEVNULL does.
        for (redirect, code, stderr) in [
            (">&-", 1, "release-policy: stdout is closed\n"),
            (">/dev/null", 0, ""),
            ("1<>/dev/null", 0, ""),
        ] {
            let out = Command::new("bash")
                .env_remove("GH")
                .arg("-c")
                .arg(format!(r#""$0" gates "$@" {redirect}"#))
                .arg(env!("CARGO_BIN_EXE_release-policy"))
                .args(gate)
                .current_dir(root)
                .output()
                .unwrap();
            let rust = (out.status.code(), String::from_utf8(out.stderr).unwrap());
            assert_eq!(
                rust,
                (Some(code), stderr.to_string()),
                "{gate:?} {redirect}"
            );
            for call in [
                format!(r#""$@" {redirect}"#),
                format!(r#""$@" {redirect} || exit 1"#),
            ] {
                let shell = shell_as(root, gate[0], &os(&gate[1..]), &[], &call);
                // The shell's archive-metadata writes through a pipe to tr,
                // which passes on a closed stdout on some hosts.
                if code == 0 || gate[0] != "archive-metadata" || !piped_tr_passes {
                    assert_eq!(shell.status.code(), Some(code), "{gate:?} {call}");
                }
            }
        }
    }
}

/// A write that fails exits 1, as the shell's printf does, where the binary
/// once exited 120 with Python's words; a pipe with no reader ended the shell
/// by SIGPIPE instead.
#[cfg(unix)]
#[test]
fn a_failed_stdout_write_fails_a_gate_that_prints() {
    let (repo, commit) = skills();
    let root = repo.root();
    repo.write("VERSION", "1.2.3\n");
    repo.commit("version");
    let gates: [&[&str]; 3] = [
        &["validate-skill-archives", &commit, ".", "skills/good-skill"],
        &["skill-archives", &commit, ".", "pack/*"],
        &["archive-metadata", "example-toolkit", "VERSION"],
    ];
    let mut redirects = vec![("1</dev/null", "Bad file descriptor (os error 9)")];
    if cfg!(target_os = "linux") {
        redirects.push((">/dev/full", "No space left on device (os error 28)"));
    }
    for gate in gates {
        for (redirect, error) in &redirects {
            let out = Command::new("bash")
                .env_remove("GH")
                .arg("-c")
                .arg(format!(r#""$0" gates "$@" {redirect}"#))
                .arg(env!("CARGO_BIN_EXE_release-policy"))
                .args(gate)
                .current_dir(root)
                .output()
                .unwrap();
            assert_eq!(
                (out.status.code(), String::from_utf8(out.stderr).unwrap()),
                (Some(1), format!("release-policy: stdout: {error}\n")),
                "{gate:?} {redirect}"
            );
            let shell = shell_as(
                root,
                gate[0],
                &os(&gate[1..]),
                &[],
                &format!(r#""$@" {redirect}"#),
            );
            // The shell's archive-metadata fails only where the host's tr does.
            let tr_passes = Command::new("bash")
                .arg("-c")
                .arg(format!(
                    r#"set -o pipefail; f() {{ printf 'x\n' | tr -d '\r'; }}; f {redirect}"#
                ))
                .status()
                .unwrap()
                .success();
            if gate[0] != "archive-metadata" || !tr_passes {
                assert_eq!(shell.status.code(), Some(1), "{gate:?} {redirect}");
            }
        }
        let closed = || {
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            writer
        };
        let out = Command::new(env!("CARGO_BIN_EXE_release-policy"))
            .env_remove("GH")
            .arg("gates")
            .args(gate)
            .current_dir(root)
            .stdout(closed())
            .output()
            .unwrap();
        assert_eq!(
            (out.status.code(), String::from_utf8(out.stderr).unwrap()),
            (
                Some(1),
                "release-policy: stdout: Broken pipe (os error 32)\n".into()
            ),
            "{gate:?}"
        );
        let shell = Command::new("bash")
            .env_remove("GH")
            .arg("-c")
            .arg(r#". "$0"; "$@""#)
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/gates.sh"))
            .arg(match gate[0] {
                "validate-skill-archives" => "validate_skill_archives",
                "skill-archives" => "expand_skill_archives",
                _ => "derive_archive_metadata",
            })
            .args(&gate[1..])
            .current_dir(root)
            .env("RELEASE_POLICY_BIN", env!("CARGO_BIN_EXE_release-policy"))
            .stdout(closed())
            .output()
            .unwrap();
        assert!(!shell.status.success(), "{gate:?}");
    }
}

/// Where the shell fails on another tool's reading of a value, the binary
/// fails with the gate's message, and is stricter where that tool varies.
#[test]
fn skill_archives_refuse_what_other_tools_misread() {
    let (repo, commit) = skills();
    let root = repo.root();
    // The shell's grep reads a hyphen-led directory as options and fails.
    let stderr = "validate_skill_archives: -x/hy-skill needs exactly one SKILL.md, at its top\n";
    for (gate, source, list) in [
        ("validate-skill-archives", ".", "-x/hy-skill"),
        ("validate-skill-archives", "-x", "-x/hy-skill"),
        ("skill-archives", ".", "-x/*"),
    ] {
        binary(root, &[gate, &commit, source, list], &[], (1, "", stderr));
        status_only(root, gate, &os(&[&commit, source, list]), 1);
    }
}

#[test]
fn skill_archives_expand_a_parent_line() {
    let (repo, commit) = skills();
    let root = repo.root();
    // Git lists a-skill-two before a-skill; byte order puts it after.
    let all = "pack/a-skill\npack/a-skill-two\npack/b-skill\n";
    for (source, list, stdout) in [
        (".", "\npack/*\r\n", all),
        ("pack", "pack/*", all),
        (
            ".",
            "pack/b-skill\r\npack/a-skill",
            "pack/b-skill\npack/a-skill\n",
        ),
        (".", "", ""),
        (".", "skills/good-skill", "skills/good-skill\n"),
    ] {
        skill_case(
            root,
            "skill-archives",
            &commit,
            source,
            list,
            (0, stdout, ""),
        );
    }
}

#[test]
fn skill_archives_refuse_a_bad_parent_line() {
    let (repo, commit) = skills();
    let root = repo.root();
    let expand = |message: &str| format!("expand_skill_archives: {message}\n");
    let validate = |message: &str| format!("validate_skill_archives: {message}\n");
    let only = "must be the only skill-archives line";
    let cases = [
        (
            ".",
            "emptypack/*",
            "",
            expand(&format!("emptypack has no skill directories at {commit}")),
        ),
        (
            ".",
            "nopack/*",
            "",
            expand(&format!("nopack has no skill directories at {commit}")),
        ),
        (
            ".",
            "linkpack/*",
            "",
            expand("linkpack holds a symbolic link or submodule"),
        ),
        (
            ".",
            "modpack/*",
            "",
            expand("modpack holds a symbolic link or submodule"),
        ),
        (
            ".",
            "skills/*",
            "",
            validate("'Bad_Name' is not a lower-case hyphenated name"),
        ),
        (
            "packages/tool",
            "pack/*",
            "",
            validate("pack/a-skill is outside packages/tool"),
        ),
        (
            ".",
            "mixpack/*",
            "mixpack/a-skill\n",
            validate("mixpack/b-skill needs exactly one SKILL.md, at its top"),
        ),
        (".", "../*", "", expand("'..' is not a safe relative path")),
        (
            ".",
            "pack/../../*",
            "",
            expand("'pack/../..' is not a safe relative path"),
        ),
        (".", "/*", "", expand("'' is not a safe relative path")),
        (
            ".",
            "/etc/*",
            "",
            expand("'/etc' is not a safe relative path"),
        ),
        (
            ".",
            "pack/*/*",
            "",
            expand("'pack/*' is not a safe relative path"),
        ),
        (
            ".",
            "pack/**",
            "",
            validate("'pack/**' is not a safe relative path"),
        ),
        (
            ".",
            "pack/*\npack/a-skill",
            "",
            expand(&format!("a parent line (pack/*) {only}")),
        ),
        (
            ".",
            "pack/*\nemptypack/*",
            "",
            expand(&format!("a parent line (emptypack/*) {only}")),
        ),
        (
            ".",
            "pack/*\npack/*",
            "",
            expand(&format!("a parent line (pack/*) {only}")),
        ),
    ];
    for (source, list, stdout, stderr) in &cases {
        skill_case(
            root,
            "skill-archives",
            &commit,
            source,
            list,
            (1, *stdout, stderr.as_str()),
        );
    }
    let stderr = expand("pack has no skill directories at nope");
    skill_case(
        root,
        "skill-archives",
        "nope",
        ".",
        "pack/*",
        (1, "", stderr.as_str()),
    );
}
