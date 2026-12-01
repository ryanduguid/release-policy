// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `release-policy commit-msg` against the answers the Python check in
//! `.githooks/commit-msg` gave (`tests/parity/commit_msg_goldens.py`).

mod support;

use release_policy::commit_msg::{Input, check, report};
use serde_json::Value;

const HUMAN: &str = "Ryan Duguid <ryan@duguid.com.au> 1764460800 +1100";

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn matches_the_python_check_on_every_recorded_case() {
    let goldens: Value =
        serde_json::from_str(include_str!("data/commit_msg_goldens.json")).unwrap();
    let cases = goldens.as_array().unwrap();
    assert_eq!(cases.len(), 114);
    assert_matches_python(cases);
}

/// The generated corpus whose Python answers
/// `commit_msg_goldens.py --corpus` writes on each Linux CI run, into the
/// file COMMIT_MSG_CORPUS names. Without it, as on a local run, the test
/// has nothing to compare; where CI sets COMMIT_MSG_CORPUS_REQUIRED, its absence fails.
#[test]
fn matches_the_python_check_on_the_generated_corpus() {
    let Some(path) = std::env::var_os("COMMIT_MSG_CORPUS") else {
        let required =
            std::env::var_os("COMMIT_MSG_CORPUS_REQUIRED").is_some_and(|v| !v.is_empty());
        assert!(
            !required,
            "COMMIT_MSG_CORPUS is unset where CI records the corpus"
        );
        return;
    };
    let corpus: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cases = corpus.as_array().unwrap();
    assert_eq!(cases.len(), 7630);
    assert_matches_python(cases);
}

fn assert_matches_python(cases: &[Value]) {
    for case in cases {
        let text = |key: &str| case[key].as_str();
        let hex = |key: &str| text(key).map(bytes);
        let (message, author, committer) = (
            hex("message").unwrap(),
            hex("author").unwrap(),
            hex("committer").unwrap(),
        );
        let failures = check(&Input {
            message: &message,
            author: &author,
            committer: &committer,
            comment_string: hex("comment_string").as_deref(),
            comment_char: hex("comment_char").as_deref(),
        });
        let (code, stderr) = if failures.is_empty() {
            (0, String::new())
        } else {
            (1, report(&failures))
        };
        assert_eq!(
            (code, stderr.as_str()),
            (case["code"].as_i64().unwrap(), text("stderr").unwrap()),
            "{}: {:?} by {:?}",
            text("label").unwrap(),
            String::from_utf8_lossy(&message),
            String::from_utf8_lossy(&author)
        );
    }
}

#[test]
fn the_command_exits_0_on_a_clean_message() {
    let dir = support::tempdir();
    std::fs::write(dir.path().join("msg.txt"), "Fix rounding\n").unwrap();
    let env = [("AUTHOR_IDENT", HUMAN), ("COMMITTER_IDENT", HUMAN)];
    let out = support::cli_env(dir.path(), &["commit-msg", "msg.txt"], "", &env);
    assert_eq!(
        (out.code, out.stdout.as_str(), out.stderr.as_str()),
        (0, "", "")
    );
}

#[test]
fn the_command_refuses_a_credit_with_the_hook_report() {
    let dir = support::tempdir();
    let message = "Fix\n\nGenerated with Claude Code\n";
    std::fs::write(dir.path().join("msg.txt"), message).unwrap();
    let env = [
        ("AUTHOR_IDENT", HUMAN),
        ("COMMITTER_IDENT", HUMAN),
        ("COMMENT_STRING", ""),
        ("COMMENT_CHAR", "#"),
    ];
    let out = support::cli_env(dir.path(), &["commit_msg", "msg.txt"], "", &env);
    let expected = report(&["line 3: Generated with Claude Code (generated-with footer)".into()]);
    assert_eq!((out.code, out.stderr), (1, expected));
}

#[test]
fn the_command_reads_a_missing_identity_as_malformed() {
    let dir = support::tempdir();
    std::fs::write(dir.path().join("msg.txt"), "Fix\n").unwrap();
    let env = [("COMMITTER_IDENT", HUMAN)];
    let out = support::cli_env(dir.path(), &["commit-msg", "msg.txt"], "", &env);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("\n  author identity is malformed: \n"),
        "{}",
        out.stderr
    );
}

#[test]
fn the_command_refuses_a_message_it_cannot_read() {
    let dir = support::tempdir();
    let out = support::cli(dir.path(), &["commit-msg", "missing.txt"], "");
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .starts_with("commit-msg: cannot read missing.txt: "),
        "{}",
        out.stderr
    );
}

/// The command reads the settings as bytes: one that is not UTF-8 still
/// yields its valid part as a marker, as Python's surrogateescape does.
#[cfg(unix)]
#[test]
fn the_command_peels_the_valid_part_of_a_comment_string_that_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt;
    let dir = support::tempdir();
    std::fs::write(
        dir.path().join("msg.txt"),
        "Fix\n\n# Claude-Session: 01ab\n",
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .args(["commit-msg", "msg.txt"])
        .current_dir(dir.path())
        .env("AUTHOR_IDENT", HUMAN)
        .env("COMMITTER_IDENT", HUMAN)
        .env("COMMENT_STRING", std::ffi::OsStr::from_bytes(b"\xff#"))
        .output()
        .unwrap();
    let expected = report(&["line 3: # Claude-Session: 01ab (session trailer)".into()]);
    assert_eq!(
        (out.status.code(), String::from_utf8(out.stderr).unwrap()),
        (Some(1), expected)
    );
}

/// A line longer than fancy-regex's VM stack refuses the commit with one
/// line, where Python's re answers (it accepts this one).
#[test]
fn the_command_refuses_a_line_too_long_to_check() {
    let dir = support::tempdir();
    std::fs::write(dir.path().join("msg.txt"), "a".repeat(1_200_000)).unwrap();
    let env = [("AUTHOR_IDENT", HUMAN), ("COMMITTER_IDENT", HUMAN)];
    let out = support::cli_env(dir.path(), &["commit-msg", "msg.txt"], "", &env);
    assert_eq!(
        (out.code, out.stderr.as_str()),
        (
            1,
            "commit-msg: the check could not finish; a line may be too long. Commit refused.\n"
        )
    );
}

/// Markers `##` and `#` peel `## x` to `# x` and both of those to `x`; the
/// second `x` is not scanned again.
#[test]
fn a_reading_reached_through_two_markers_is_kept_once() {
    let line = "## Co-authored-by: Claude <noreply@anthropic.com>";
    let message = format!("Fix\n\n{line}\n");
    let failures = check(&Input {
        message: message.as_bytes(),
        author: HUMAN.as_bytes(),
        committer: HUMAN.as_bytes(),
        comment_string: Some(b"##".as_slice()),
        comment_char: Some(b"#".as_slice()),
    });
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(
        failures[0].starts_with(&format!("line 3: {line} (")),
        "{failures:?}"
    );
}
