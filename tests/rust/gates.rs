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
        out.stderr.ends_with(expected.2),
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
        name => format!("gate_{}", name.replace('-', "_")),
    };
    Command::new("bash")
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
    repo.commit("hyphen-led");
    let gates: [&[&str]; 7] = [
        &["tag-format", "v1.2.3", ""],
        &["component-identity", "pkg/tool", "tool", "tool", "label"],
        &["annotated-tag", "v1.2.3"],
        &["tag-commit-matches", "v1.2.3", &head],
        &["notes-header", "v1.2.3", "."],
        &["clean-tree", ""],
        &["archive-metadata", "example-toolkit", "VERSION", "."],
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
    // Bytes the shell would compare equal: the binary refuses them (stricter).
    let out = Command::new(env!("CARGO_BIN_EXE_release-policy"))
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
    let usage = "release-policy: gates needs one of: tag-format, component-identity, annotated-tag, tag-commit-matches, notes-header, clean-tree, archive-metadata\n";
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
}
