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
    assert_eq!(cases.len(), 98);
    assert_matches_python(cases);
}

/// The generated corpus whose Python answers
/// `commit_msg_goldens.py --corpus` writes on each Linux CI run, into the
/// file COMMIT_MSG_CORPUS names. Without it, as on a local run, the test
/// has nothing to compare.
#[test]
fn matches_the_python_check_on_the_generated_corpus() {
    let Some(path) = std::env::var_os("COMMIT_MSG_CORPUS") else {
        return;
    };
    let corpus: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cases = corpus.as_array().unwrap();
    assert_eq!(cases.len(), 7104);
    assert_matches_python(cases);
}

fn assert_matches_python(cases: &[Value]) {
    for case in cases {
        let text = |key: &str| case[key].as_str();
        let message = bytes(text("message").unwrap());
        let failures = check(&Input {
            message: &message,
            author: text("author").unwrap(),
            committer: text("committer").unwrap(),
            comment_string: text("comment_string"),
            comment_char: text("comment_char"),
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
            text("author").unwrap()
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
