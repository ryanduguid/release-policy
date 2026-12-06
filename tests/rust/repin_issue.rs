// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

mod support;

use release_policy::common::{dumps, read_bytes, sha256};
use release_policy::pyjson::{self, Json};
use release_policy::repin_issue::ACTION_DIRECTORY;
use release_policy::repin_issue::{
    ACTION, BASELINE, BOT, MAX_ISSUE_PAGES, TITLE, WORKFLOW, canonical_digest, issue_body,
    open_issues, pin_is_current, pin_is_current_with, prepare, prepare_with, publish, system_gh,
    unchanged_since,
};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Command;
use support::{FakeGh, Repo, cli, rule, tempdir};

const PIN_MARKER: &str = "uses: ryanduguid/release-policy/.github/actions/no-ai-attribution@";

fn workflow_text(sha: &str, extra: &str) -> String {
    format!(
        "name: Attribution Policy\non:\n  pull_request_target:\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n{extra}      - {PIN_MARKER}{sha}\n"
    )
}

fn baseline_text(digest: &str) -> String {
    format!("CANONICAL_SHA256 = {{\n    \"{WORKFLOW}\": \"{digest}\",\n}}\n")
}

fn setup_repo() -> (Repo, String, String, String) {
    let repo = Repo::new();
    repo.write(ACTION, "name: action\n");
    repo.write("README.md", "v1\n");
    let first = repo.commit("initial");

    let initial_workflow = workflow_text(&first, "");
    let initial_digest = canonical_digest(initial_workflow.as_bytes());
    repo.write(WORKFLOW, &initial_workflow);
    repo.write(BASELINE, baseline_text(&initial_digest));
    let pinned_commit = repo.commit("pin action");

    repo.write(ACTION, "name: action v2\n");
    let changed_commit = repo.commit("change action");

    (repo, first, pinned_commit, changed_commit)
}

#[test]
fn canonical_digest_normalises_crlf_and_third_party_pins() {
    let lf_doc = b"steps:\n  - uses: actions/checkout@1111111111111111111111111111111111111111 # v4.2.1\n  - uses: actions/checkout@2222222222222222222222222222222222222222 # v4\n  - uses: ryanduguid/release-policy/.github/actions/no-ai-attribution@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    let crlf_doc = String::from_utf8_lossy(lf_doc)
        .replace('\n', "\r\n")
        .into_bytes();
    let other_third_party = b"steps:\n  - uses: actions/checkout@9999999999999999999999999999999999999999 # v4.0.0\n  - uses: actions/checkout@3333333333333333333333333333333333333333 # v4.9.9\n  - uses: ryanduguid/release-policy/.github/actions/no-ai-attribution@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    assert_eq!(canonical_digest(lf_doc), canonical_digest(&crlf_doc));
    assert_eq!(
        canonical_digest(lf_doc),
        canonical_digest(other_third_party)
    );

    // Own-repo pins keep their SHA in the digest regardless of owner casing.
    let changed_own = b"steps:\n  - uses: actions/checkout@1111111111111111111111111111111111111111 # v4.2.1\n  - uses: actions/checkout@2222222222222222222222222222222222222222 # v4\n  - uses: ryanduguid/release-policy/.github/actions/no-ai-attribution@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n";
    assert_ne!(canonical_digest(lf_doc), canonical_digest(changed_own));

    let mixed_a = b"uses: RyanDuguid/release-policy/.github/workflows/pr-review.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v1.0.0\n";
    let mixed_b = b"uses: RyanDuguid/release-policy/.github/workflows/pr-review.yml@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb # v1.0.0\n";
    assert_ne!(canonical_digest(mixed_a), canonical_digest(mixed_b));

    // Non-UTF-8 lines pass through unmodified without panicking.
    let raw = b"# \xff\n- uses: actions/checkout@1234567890abcdef1234567890abcdef12345678 # v4\r\n";
    let expected =
        b"# \xff\n- uses: actions/checkout@0000000000000000000000000000000000000000 # v4\n";
    assert_eq!(canonical_digest(raw), sha256(expected));
}

#[test]
fn prepare_detects_stale_pin_writes_patch_and_reports_current() {
    let (repo, first, pinned, changed) = setup_repo();
    let patch_dir = tempdir();
    let patch = patch_dir.path().join("repin.patch");

    // Current when pinned commit and target share action tree; unchanged across unrelated edits.
    assert!(pin_is_current(repo.root(), &first, &pinned).unwrap());
    repo.write("README.md", "v2\n");
    let cur_commit = repo.commit("unrelated doc change");
    assert!(unchanged_since(repo.root(), &changed, &cur_commit).unwrap());

    // Actually pin to `first` (stale relative to `changed` -> `cur_commit`).
    let wf_with_first = workflow_text(
        &first,
        "      - uses: actions/checkout@1234567890abcdef1234567890abcdef12345678 # v4.1.0\n",
    );
    repo.write(WORKFLOW, &wf_with_first);
    repo.write(
        BASELINE,
        baseline_text(&canonical_digest(wf_with_first.as_bytes())),
    );
    let head = repo.commit("pin back to old action");

    let stale = prepare(repo.root(), &head, &patch).unwrap();
    assert_eq!(stale, Some(first.clone()));
    assert!(patch.exists());
    let updated_wf = std::fs::read_to_string(repo.path(WORKFLOW)).unwrap();
    assert!(updated_wf.contains(&format!("{PIN_MARKER}{head}")));

    // Applying the patch cleanly on a fresh clone of `head` matches the working tree.
    let status = std::process::Command::new("git")
        .args(["apply", "--check", patch.to_str().unwrap()])
        .current_dir(repo.root())
        .status()
        .unwrap();
    assert!(!status.success()); // working tree is already patched

    repo.commit("commit repin");
    let head2 = repo.git(&["rev-parse", "HEAD"]);
    let patch2 = patch_dir.path().join("no-patch.patch");
    assert_eq!(prepare(repo.root(), &head2, &patch2).unwrap(), None);
    assert!(!patch2.exists());
}

#[test]
fn pin_is_current_refuses_missing_tree_or_non_ancestor() {
    let mut fake_git = |args: &[&str]| -> release_policy::Result<(i32, String, String)> {
        if args[0] == "rev-parse" {
            return Ok((1, String::new(), String::new()));
        }
        panic!("unexpected git call: {args:?}");
    };
    assert!(!pin_is_current_with(&"a".repeat(40), &"b".repeat(40), &mut fake_git).unwrap());

    let repo = Repo::new();
    repo.write("README.md", "start\n");
    let base = repo.commit("base");
    repo.git(&["checkout", "-b", "side", "-q"]);
    repo.write(ACTION, "name: same\n");
    let side = repo.commit("side");
    repo.git(&["checkout", "main", "-q"]);
    repo.write(ACTION, "name: same\n");
    let main_head = repo.commit("main");
    assert!(!pin_is_current(repo.root(), &side, &main_head).unwrap());
    assert!(!unchanged_since(repo.root(), &side, &main_head).unwrap());
    assert!(!pin_is_current(repo.root(), &base, &main_head).unwrap());
}

#[test]
fn prepare_validates_inputs_and_git_diff_failures() {
    let (repo, first, _pinned, head) = setup_repo();
    let patch = tempdir().path().join("out.patch");

    let err = prepare(repo.root(), "main", &patch).unwrap_err();
    assert_eq!(err, "target is not a full commit SHA: main");

    let other = "0".repeat(40);
    let err = prepare(repo.root(), &other, &patch).unwrap_err();
    assert_eq!(err, format!("target {other} is not the checked-out commit"));

    // Missing pin line.
    repo.write(WORKFLOW, "name: empty\n");
    let bad_wf = repo.commit("bad wf");
    assert_eq!(
        prepare(repo.root(), &bad_wf, &patch).unwrap_err(),
        "expected exactly one live full-SHA action pin, found 0"
    );

    // Duplicate pin lines.
    repo.write(
        WORKFLOW,
        format!("{}{}", workflow_text(&head, ""), workflow_text(&head, "")),
    );
    let dup_wf = repo.commit("dup wf");
    assert_eq!(
        prepare(repo.root(), &dup_wf, &patch).unwrap_err(),
        "expected exactly one live full-SHA action pin, found 2"
    );

    // Missing digest line (workflow still points at stale `first`).
    repo.write(WORKFLOW, workflow_text(&first, ""));
    repo.write(BASELINE, "CANONICAL_SHA256 = {}\n");
    let bad_base = repo.commit("bad baseline");
    assert_eq!(
        prepare(repo.root(), &bad_base, &patch).unwrap_err(),
        format!("expected exactly one {WORKFLOW} digest, found 0")
    );

    // git diff failure via injected runner.
    let mut seq = VecDeque::from([
        (0, format!("{bad_base}\n"), String::new()), // rev-parse HEAD
        (0, "tree1\n".into(), String::new()),        // tree pin
        (0, "tree2\n".into(), String::new()),        // tree target
        (1, String::new(), "diff exploded\n".into()),
    ]);
    // Write a valid digest first so we reach git diff.
    let wf_bytes = std::fs::read(repo.path(WORKFLOW)).unwrap();
    repo.write(BASELINE, baseline_text(&canonical_digest(&wf_bytes)));
    let err = prepare_with(repo.root(), &bad_base, &patch, &mut |_args| {
        Ok(seq.pop_front().unwrap())
    })
    .unwrap_err();
    assert_eq!(err, "git diff failed: diff exploded");
}

#[test]
fn issue_body_and_publish_cover_create_update_skip_and_errors() {
    let sha = "a".repeat(40);
    let patch = "--- a/w\n+++ b/w\n";
    let body = issue_body(&sha, patch).unwrap();
    assert!(body.contains("No, Mr Bond, I expect you to repin") || body.contains(&sha));
    assert!(body.ends_with(&format!("````diff\n{patch}````\n")));
    assert_eq!(
        issue_body(&sha, "bad\n````\nfence\n").unwrap_err(),
        "the patch contains a four-backtick fence"
    );

    assert_eq!(
        publish("not-a-repo", &sha, patch, &mut |_, _| panic!("no gh")).unwrap_err(),
        "not an owner/name repository: not-a-repo"
    );

    // 1. Open a new issue when none exist (ignoring pull_request and wrong titles).
    let calls: RefCell<Vec<(Vec<String>, Option<String>)>> = RefCell::new(Vec::new());
    let mut gh_open = |args: &[&str], stdin: Option<&str>| -> release_policy::Result<String> {
        calls.borrow_mut().push((
            args.iter().map(|s| (*s).to_owned()).collect(),
            stdin.map(str::to_owned),
        ));
        if args[1].starts_with("repos/o/r/issues?") {
            return Ok(json!([
                {"number": 1, "title": "Other", "user": {"login": BOT}},
                {"number": 2, "title": TITLE, "pull_request": {}, "user": {"login": BOT}}
            ])
            .to_string());
        }
        Ok(json!({"number": 42}).to_string())
    };
    assert_eq!(
        publish("o/r", &sha, patch, &mut gh_open).unwrap(),
        "opened #42"
    );
    let recorded = calls.borrow();
    assert_eq!(recorded.len(), 2);
    assert_eq!(
        recorded[1].0,
        [
            "api",
            "--method",
            "POST",
            "repos/o/r/issues",
            "--input",
            "-"
        ]
    );
    let sent = pyjson::loads(recorded[1].1.as_deref().unwrap()).unwrap();
    assert_eq!(sent.get("title").and_then(Json::as_str), Some(TITLE));
    assert_eq!(sent.get("body").and_then(Json::as_str), Some(body.as_str()));

    // 2. Skip when only a human opened one.
    let mut gh_human = |_: &[&str], _: Option<&str>| {
        Ok(json!([{"number": 9, "title": TITLE, "user": {"login": "octocat"}}]).to_string())
    };
    assert_eq!(
        publish("o/r", &sha, patch, &mut gh_human).unwrap(),
        "left #9: a person opened it"
    );

    // 3. No-op when bot issue already carries exact body.
    let mut gh_same = |_: &[&str], _: Option<&str>| {
        Ok(
            json!([{"number": 11, "title": TITLE, "body": body, "user": {"login": BOT}}])
                .to_string(),
        )
    };
    assert_eq!(
        publish("o/r", &sha, patch, &mut gh_same).unwrap(),
        "#11 already carries this patch"
    );

    // 4. Update bot issue even when a human also opened one.
    let mut patched_payload = None;
    let mut gh_update = |args: &[&str], stdin: Option<&str>| {
        if args[1].starts_with("repos/o/r/issues?") {
            return Ok(json!([
                {"number": 3, "title": TITLE, "user": {"login": "human"}},
                {"number": 7, "title": TITLE, "body": "old", "user": {"login": BOT}}
            ])
            .to_string());
        }
        patched_payload = Some((args.join(" "), stdin.unwrap().to_owned()));
        Ok("{}".into())
    };
    assert_eq!(
        publish("o/r", &sha, patch, &mut gh_update).unwrap(),
        "updated #7"
    );
    let (patch_cmd, patch_body) = patched_payload.unwrap();
    assert_eq!(patch_cmd, "api --method PATCH repos/o/r/issues/7 --input -");
    let expected_json = dumps(&serde_json::json!({"body": body}), false, true, true, false);
    assert_eq!(patch_body, expected_json);
}

#[test]
fn open_issues_handles_pagination_and_malformed_github_payloads() {
    let err_not_list = open_issues("o/r", &mut |_, _| Ok("{}".into())).unwrap_err();
    assert_eq!(err_not_list, "GitHub returned a non-list issue page");

    let err_not_obj = open_issues("o/r", &mut |_, _| Ok("[1]".into())).unwrap_err();
    assert_eq!(err_not_obj, "GitHub returned a non-object issue");

    // Page 1 has 100 unrelated entries, page 2 has 1 matching entry.
    let filler: Vec<_> = (1..=100)
        .map(|n| json!({"number": n, "title": "Other"}))
        .collect();
    let found = open_issues("o/r", &mut |args, _| {
        if args[1].ends_with("page=1") {
            Ok(serde_json::to_string(&filler).unwrap())
        } else {
            Ok(json!([{"number": 101, "title": TITLE, "user": {"login": BOT}}]).to_string())
        }
    })
    .unwrap();
    assert_eq!(found.len(), 1);

    // Exhaust all MAX_ISSUE_PAGES pages -> error.
    let err_limit = open_issues("o/r", &mut |_, _| {
        Ok(serde_json::to_string(&filler).unwrap())
    })
    .unwrap_err();
    assert_eq!(
        err_limit,
        format!("no decision after {MAX_ISSUE_PAGES} pages of open issues")
    );

    // Missing number in issue object.
    let err_no_num = publish("o/r", &"a".repeat(40), "p\n", &mut |_, _| {
        Ok(json!([{"title": TITLE, "user": {"login": "person"}}]).to_string())
    })
    .unwrap_err();
    assert_eq!(err_no_num, "GitHub issue is missing a number");
}

#[test]
fn cli_prepare_and_publish_with_fake_gh_and_error_paths() {
    let (repo, first, _pinned, changed) = setup_repo();
    // Pin workflow back to `first` with matching baseline digest so `prepare` updates it.
    let stale_wf = workflow_text(&first, "      # No, Mr Bond, I expect you to repin\n");
    repo.write(WORKFLOW, &stale_wf);
    repo.write(
        BASELINE,
        baseline_text(&canonical_digest(stale_wf.as_bytes())),
    );
    let stale_commit = repo.commit("stale state");
    let patch_file = PathBuf::from("out.patch");

    let out = cli(
        repo.root(),
        &[
            "repin-issue",
            "prepare",
            "--target",
            &stale_commit,
            "--patch",
            patch_file.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
    assert_eq!(
        out.stdout,
        format!("attribution pin {first} is stale; wrote out.patch\n")
    );
    assert!(out.stderr.is_empty());

    // Already current on CLI when committed.
    repo.commit("apply repin");
    let cur = repo.git(&["rev-parse", "HEAD"]);
    let out_cur = cli(
        repo.root(),
        &[
            "repin_issue",
            "prepare",
            "--target",
            &cur,
            "--patch",
            "unused.patch",
        ],
        "",
    );
    assert_eq!(out_cur.code, 0);
    assert_eq!(out_cur.stdout, "attribution pin is current\n");

    // Publish refuses stale main WITHOUT calling gh.
    let gh = FakeGh::new(json!([]));
    let out_stale = gh.run(
        repo.root(),
        &[
            "repin-issue",
            "publish",
            "--repository",
            "o/r",
            "--target",
            &changed,
            "--patch",
            "out.patch",
            "--current",
            &cur,
        ],
        "",
    );
    assert_eq!(out_stale.code, 1);
    assert!(out_stale.stdout.is_empty());
    assert_eq!(
        out_stale.stderr,
        format!(
            "main no longer descends from {changed} with the same action and workflow; rerun this workflow to repin to main\n"
        )
    );
    assert!(gh.calls().is_empty());

    // Publish succeeds when target == current, including CRLF patch normalisation.
    let crlf_patch = read_bytes(&repo.path("out.patch"))
        .unwrap()
        .iter()
        .flat_map(|&b| {
            if b == b'\n' {
                vec![b'\r', b'\n']
            } else {
                vec![b]
            }
        })
        .collect::<Vec<u8>>();
    repo.write("crlf.patch", crlf_patch);

    gh.set_rules(json!([
        rule(
            &["api", "repos/o/r/issues?state=open&per_page=100&page=1"],
            "[]",
            "",
            0
        ),
        rule(
            &[
                "api",
                "--method",
                "POST",
                "repos/o/r/issues",
                "--input",
                "-"
            ],
            "{\"number\": 12}",
            "",
            0
        ),
    ]));
    let out_pub = gh.run(
        repo.root(),
        &[
            "repin-issue",
            "publish",
            "--repository",
            "o/r",
            "--target",
            &cur,
            "--patch",
            "crlf.patch",
            "--current",
            &cur,
        ],
        "",
    );
    assert_eq!(out_pub.code, 0, "stderr: {}", out_pub.stderr);
    assert_eq!(out_pub.stdout, "opened #12\n");
    assert_eq!(gh.calls().len(), 2);

    // Publish with failing gh exits 1 with stderr propagated.
    gh.set_rules(json!([rule(
        &["api", "repos/o/r/issues?state=open&per_page=100&page=1"],
        "",
        "boom\n",
        1
    )]));
    let out_err = gh.run(
        repo.root(),
        &[
            "repin-issue",
            "publish",
            "--repository",
            "o/r",
            "--target",
            &cur,
            "--patch",
            "crlf.patch",
            "--current",
            &cur,
        ],
        "",
    );
    assert_eq!(out_err.code, 1);
    assert_eq!(out_err.stderr, "release-policy: boom\n");

    // system_gh with empty stderr falls back to command name message.
    gh.set_rules(json!([rule(
        &["api", "repos/o/r/issues?state=open&per_page=100&page=1"],
        "",
        "  \n",
        1
    )]));
    let _ = system_gh;
    let gh_path = gh.bin();
    let empty_err_out = gh.run(
        repo.root(),
        &[
            "repin-issue",
            "publish",
            "--repository",
            "o/r",
            "--target",
            &cur,
            "--patch",
            "crlf.patch",
            "--current",
            &cur,
        ],
        "",
    );
    assert_eq!(empty_err_out.code, 1);
    assert_eq!(
        empty_err_out.stderr,
        "release-policy: gh api repos/o/r/issues?state=open&per_page=100&page=1 failed\n"
    );
    assert!(gh_path.exists());

    // Prepare normalises `./repin.patch` like Python's pathlib.Path.
    repo.write(
        WORKFLOW,
        workflow_text(
            &first,
            "      - uses: RyanDuguid/other/action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v1\n",
        ),
    );
    let mixed_wf = std::fs::read(repo.path(WORKFLOW)).unwrap();
    repo.write(BASELINE, baseline_text(&canonical_digest(&mixed_wf)));
    let dot_cur = repo.commit("mixed case baseline");
    let out_dot = cli(
        repo.root(),
        &[
            "repin-issue",
            "prepare",
            "--target",
            &dot_cur,
            "--patch",
            "./repin.patch",
        ],
        "",
    );
    assert_eq!(out_dot.code, 0, "stderr: {}", out_dot.stderr);
    assert_eq!(
        out_dot.stdout,
        format!("attribution pin {first} is stale; wrote repin.patch\n")
    );

    // Large stdin + gh early failure ignores BrokenPipe and preserves gh stderr.
    let big_patch = format!(
        "--- a/x\n+++ b/x\n@@ -1 +1 @@\n+{}\n",
        "x".repeat(256 * 1024)
    );
    repo.write("big.patch", &big_patch);
    gh.set_rules(json!([
        rule(
            &["api", "repos/o/r/issues?state=open&per_page=100&page=1"],
            "[]",
            "",
            0
        ),
        rule(
            &[
                "api",
                "--method",
                "POST",
                "repos/o/r/issues",
                "--input",
                "-"
            ],
            "",
            "early exit\n",
            1,
        ),
    ]));
    let out_broken = gh.run(
        repo.root(),
        &[
            "repin-issue",
            "publish",
            "--repository",
            "o/r",
            "--target",
            &dot_cur,
            "--patch",
            "big.patch",
            "--current",
            &dot_cur,
        ],
        "",
    );
    assert_eq!(out_broken.code, 1);
    assert_eq!(out_broken.stderr, "release-policy: early exit\n");
}

#[test]
fn git_and_gh_that_cannot_start_are_os_errors() {
    if !support::rerun_without_programs("git_and_gh_that_cannot_start_are_os_errors") {
        return;
    }
    let dir = tempdir();
    let git = release_policy::repin_issue::system_git(dir.path())(&["status"]).unwrap_err();
    let gh = system_gh(&["api", "user"], None).unwrap_err();
    // Windows reports a program it cannot find without an OS error code.
    if cfg!(windows) {
        assert_eq!([git, gh], ["program not found"; 2]);
    } else {
        assert_eq!(
            [git, gh],
            [
                "[Errno 2] No such file or directory: 'git'",
                "[Errno 2] No such file or directory: 'gh'"
            ]
        );
    }
}

// The cases below were tests/test_repin_issue.py's, ported under their names.

const ZERO: &str = "0000000000000000000000000000000000000000";

fn py_workflow(pin: &str) -> String {
    format!(
        "jobs:\n  policy:\n    steps:\n      - uses: actions/checkout@{} # v7.0.1\n      - {PIN_MARKER}{pin}\n      # - {PIN_MARKER}{}\n",
        "a".repeat(40),
        "1".repeat(40)
    )
}

fn py_baseline(digest: &str) -> String {
    format!(
        "CANONICAL_SHA256 = {{\n    \"{WORKFLOW}\": \"{digest}\",\n    \".github/workflows/ci.yml\": \"{}\",\n}}\n",
        "c".repeat(64)
    )
}

/// A checkout whose first commit pins a placeholder no checkout can read and
/// whose second pins the first; the patch goes outside the checkout.
struct Prep {
    repo: Repo,
    dir: tempfile::TempDir,
    patch: PathBuf,
    first: String,
    current: String,
}

impl Prep {
    fn new() -> Self {
        let repo = Repo::new();
        let dir = tempdir();
        let patch = dir.path().join("repin.patch");
        let first = commit_pin(&repo, "runs: scan v1\n", ZERO);
        let current = commit_pin(&repo, "runs: scan v1\n", &first);
        Prep {
            repo,
            dir,
            patch,
            first,
            current,
        }
    }

    fn read(&self, relative: &str) -> String {
        std::fs::read_to_string(self.repo.path(relative)).unwrap()
    }
}

fn commit_pin(repo: &Repo, action: &str, pin: &str) -> String {
    let workflow = py_workflow(pin);
    repo.write(ACTION, action);
    repo.write(WORKFLOW, &workflow);
    repo.write(
        BASELINE,
        py_baseline(&canonical_digest(workflow.as_bytes())),
    );
    repo.commit("fixture")
}

#[test]
fn the_digest_matches_the_baseline_entry_for_the_live_workflow() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let document = std::fs::read(root.join(WORKFLOW)).unwrap();
    let text = std::fs::read_to_string(root.join(BASELINE)).unwrap();
    let line = regex::Regex::new(&format!(
        r#""{}": "([0-9a-f]{{64}})""#,
        regex::escape(WORKFLOW)
    ))
    .unwrap();
    let found: Vec<_> = line.captures_iter(&text).collect();
    assert_eq!(found.len(), 1);
    assert_eq!(canonical_digest(&document), &found[0][1]);
}

#[test]
fn third_party_pins_hash_as_their_major_and_own_pins_stay_exact() {
    let third = format!("  - uses: actions/checkout@{} # v7.0.1\r\n", "a".repeat(40));
    let major = format!("  - uses: actions/checkout@{ZERO} # v7\n");
    assert_eq!(canonical_digest(third.as_bytes()), sha256(major.as_bytes()));
    let own = format!(
        "  - uses: ryanduguid/release-policy/x@{} # v7.0.1\n",
        "a".repeat(40)
    );
    assert_eq!(canonical_digest(own.as_bytes()), sha256(own.as_bytes()));
}

#[test]
fn a_current_pin_writes_nothing() {
    let f = Prep::new();
    assert_eq!(prepare(f.repo.root(), &f.current, &f.patch).unwrap(), None);
    assert!(!f.patch.exists());
    assert_eq!(f.repo.git(&["status", "--porcelain"]), "");
}

#[test]
fn a_changed_action_is_repinned_with_its_digest_and_the_patch_applies() {
    let f = Prep::new();
    let target = commit_pin(&f.repo, "runs: scan v2\n", &f.first);
    assert_eq!(
        prepare(f.repo.root(), &target, &f.patch).unwrap(),
        Some(f.first.clone())
    );
    let repinned = f.read(WORKFLOW);
    assert_eq!(repinned, py_workflow(&target));
    assert_eq!(
        f.read(BASELINE),
        py_baseline(&canonical_digest(py_workflow(&target).as_bytes()))
    );
    // The commented pin is untouched, and the patch reproduces the edit on a
    // clean checkout of the target.
    assert!(repinned.contains(&format!("@{}", "1".repeat(40))));
    let again = PathBuf::from(format!("{}.2", f.patch.display()));
    assert_eq!(prepare(f.repo.root(), &target, &again).unwrap(), None);
    f.repo.git(&["checkout", "-q", "--", "."]);
    f.repo.git(&["apply", f.patch.to_str().unwrap()]);
    assert_eq!(f.read(WORKFLOW), repinned);
}

#[test]
fn a_pin_git_cannot_read_is_stale() {
    let f = Prep::new();
    f.repo.git(&["checkout", "-q", &f.first]);
    assert_eq!(
        prepare(f.repo.root(), &f.first, &f.patch).unwrap(),
        Some(ZERO.to_owned())
    );
    assert!(
        std::fs::read_to_string(&f.patch)
            .unwrap()
            .contains(&format!("+      - {PIN_MARKER}{}", f.first))
    );
}

#[test]
fn a_target_that_is_not_a_full_sha_is_refused() {
    let f = Prep::new();
    for target in ["HEAD", &f.current[..12], &f.current.to_uppercase()] {
        let err = prepare(f.repo.root(), target, &f.patch).unwrap_err();
        assert!(err.contains("full commit SHA"), "{target}: {err}");
    }
}

#[test]
fn a_pin_off_the_target_history_is_stale_even_with_the_same_action() {
    // A side-branch commit carrying identical action bytes, as the pin test rejects.
    let f = Prep::new();
    f.repo.git(&["checkout", "-q", "-b", "side", &f.first]);
    f.repo.write("side.txt", "side\n");
    let side = commit_pin(&f.repo, "runs: scan v1\n", ZERO);
    f.repo.git(&["checkout", "-q", "-"]);
    let target = commit_pin(&f.repo, "runs: scan v1\n", &side);
    assert_eq!(
        prepare(f.repo.root(), &target, &f.patch).unwrap(),
        Some(side)
    );
}

#[test]
fn a_changed_helper_beside_the_action_is_stale() {
    let f = Prep::new();
    f.repo
        .write(&format!("{ACTION_DIRECTORY}/scan.py"), "print('scan')\n");
    let target = commit_pin(&f.repo, "runs: scan v1\n", &f.first);
    assert_eq!(
        prepare(f.repo.root(), &target, &f.patch).unwrap(),
        Some(f.first.clone())
    );
}

#[test]
fn publication_requires_main_unchanged_since_the_target() {
    let f = Prep::new();
    let root = f.repo.root();
    f.repo.write("docs.md", "prose\n");
    let later = commit_pin(&f.repo, "runs: scan v1\n", &f.first);
    assert!(unchanged_since(root, &f.current, &later).unwrap());
    assert!(unchanged_since(root, &f.current, &f.current).unwrap());
    assert!(!unchanged_since(root, &later, &f.current).unwrap());
    let changed_action = commit_pin(&f.repo, "runs: scan v2\n", &f.first);
    assert!(!unchanged_since(root, &later, &changed_action).unwrap());
    let changed_pin = commit_pin(&f.repo, "runs: scan v2\n", &changed_action);
    assert!(!unchanged_since(root, &changed_action, &changed_pin).unwrap());
    // A neighbouring digest line in the baseline is patch context too.
    let neighbour = f.read(BASELINE).replace(&"c".repeat(64), &"d".repeat(64));
    f.repo.write(BASELINE, neighbour);
    let moved = f.repo.commit("neighbouring digest");
    assert!(!unchanged_since(root, &changed_pin, &moved).unwrap());

    let patch = f.dir.path().join("x.patch");
    std::fs::write(&patch, "diff\n").unwrap();
    let gh = FakeGh::new(json!([]));
    let out = gh.run(
        root,
        &[
            "repin-issue",
            "publish",
            "--repository",
            "owner/repo",
            "--target",
            &later,
            "--current",
            &changed_action,
            "--patch",
            patch.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(out.code, 1);
    assert!(
        out.stderr
            .contains(&format!("main no longer descends from {later}")),
        "{}",
        out.stderr
    );
    assert!(gh.calls().is_empty());
}

const PUB_TARGET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PUB_PATCH: &str = "diff --git a/x b/x\n";

type Calls = Vec<(Vec<String>, Option<String>)>;

fn issue(number: u64, title: &str, login: &str, body: &str) -> Value {
    json!({"number": number, "title": title, "user": {"login": login}, "body": body})
}

fn ours(number: u64, title: &str) -> Value {
    issue(number, title, BOT, "old")
}

/// `publish` against canned issue pages; a write answers `{"number": 7}`.
fn publish_pages(repository: &str, pages: &[Value]) -> (release_policy::Result<String>, Calls) {
    let mut calls = Calls::new();
    let result = publish(repository, PUB_TARGET, PUB_PATCH, &mut |args, stdin| {
        calls.push((
            args.iter().map(|a| (*a).to_owned()).collect(),
            stdin.map(str::to_owned),
        ));
        if !args.contains(&"--method") {
            let page: usize = args
                .last()
                .unwrap()
                .rsplit("page=")
                .next()
                .unwrap()
                .parse()
                .unwrap();
            return Ok(pages[page - 1].to_string());
        }
        Ok(json!({"number": 7}).to_string())
    });
    (result, calls)
}

fn sent(stdin: Option<&str>) -> Value {
    serde_json::from_str(stdin.unwrap()).unwrap()
}

fn pub_body() -> String {
    issue_body(PUB_TARGET, PUB_PATCH).unwrap()
}

#[test]
fn the_body_carries_the_patch_and_the_target() {
    let body = pub_body();
    assert!(body.contains(&format!("repinned to `{PUB_TARGET}`")));
    assert!(body.ends_with(&format!("````diff\n{PUB_PATCH}````\n")));
    assert!(
        issue_body(PUB_TARGET, "````\n")
            .unwrap_err()
            .contains("four-backtick")
    );
}

#[test]
fn no_open_issue_opens_one_and_a_pull_request_is_not_an_issue() {
    let mut pull = ours(3, TITLE);
    pull["pull_request"] = json!({});
    let pages = [json!([ours(2, "No, Mr Bond, I expect you to repin"), pull])];
    let (result, calls) = publish_pages("owner/repo", &pages);
    assert_eq!(result.unwrap(), "opened #7");
    let (args, stdin) = calls.last().unwrap();
    assert_eq!(
        args,
        &[
            "api",
            "--method",
            "POST",
            "repos/owner/repo/issues",
            "--input",
            "-"
        ]
    );
    assert_eq!(
        sent(stdin.as_deref()),
        json!({"title": TITLE, "body": pub_body()})
    );
}

#[test]
fn the_workflow_issue_on_a_later_page_is_refreshed_in_place() {
    let first: Vec<_> = (0..100).map(|n| ours(n, &format!("other {n}"))).collect();
    let pages = [json!(first), json!([ours(140, TITLE)])];
    let (result, calls) = publish_pages("owner/repo", &pages);
    assert_eq!(result.unwrap(), "updated #140");
    assert_eq!(
        calls[1].0.last().unwrap(),
        "repos/owner/repo/issues?state=open&per_page=100&page=2"
    );
    let (args, stdin) = calls.last().unwrap();
    assert_eq!(
        args,
        &[
            "api",
            "--method",
            "PATCH",
            "repos/owner/repo/issues/140",
            "--input",
            "-"
        ]
    );
    assert_eq!(sent(stdin.as_deref()), json!({"body": pub_body()}));
}

#[test]
fn an_issue_already_carrying_the_patch_is_left() {
    let pages = [json!([issue(9, TITLE, BOT, &pub_body())])];
    let (result, calls) = publish_pages("owner/repo", &pages);
    assert_eq!(result.unwrap(), "#9 already carries this patch");
    assert_eq!(calls.len(), 1);
}

#[test]
fn the_workflow_issue_is_refreshed_whatever_a_person_opened_beside_it() {
    let human = issue(5, TITLE, "ryanduguid", "old");
    let mine = ours(6, TITLE);
    let mut crowded = vec![human.clone()];
    crowded.extend((0..99).map(|n| ours(n, "other")));
    for pages in [
        vec![json!([human, mine])],
        vec![json!([mine, human])],
        vec![json!(crowded), json!([mine])],
    ] {
        let (result, calls) = publish_pages("owner/repo", &pages);
        assert_eq!(result.unwrap(), "updated #6");
        assert_eq!(calls.last().unwrap().0[3], "repos/owner/repo/issues/6");
    }
}

#[test]
fn an_issue_a_person_opened_is_never_overwritten() {
    for item in [
        issue(4, TITLE, "ryanduguid", "old"),
        json!({"number": 4, "title": TITLE, "user": null}),
    ] {
        let (result, calls) = publish_pages("owner/repo", &[json!([item])]);
        assert_eq!(result.unwrap(), "left #4: a person opened it");
        assert_eq!(calls.len(), 1);
    }
}

#[test]
fn malformed_or_endless_listings_and_bad_repositories_are_refused() {
    let (result, _) = publish_pages("owner/repo", &[json!({"message": "x"})]);
    assert!(result.unwrap_err().contains("non-list"));
    let full: Vec<_> = (0..100).map(|n| ours(n, "other")).collect();
    let pages = vec![json!(full); MAX_ISSUE_PAGES];
    let (result, _) = publish_pages("owner/repo", &pages);
    assert!(result.unwrap_err().contains("no decision after 10 pages"));
    let (result, calls) = publish_pages("owner/repo/extra", &[json!([])]);
    assert!(result.unwrap_err().contains("owner/name"));
    assert!(calls.is_empty());
}

#[test]
fn the_command_reads_the_patch_file() {
    let f = Prep::new();
    let (repo, head) = (&f.repo, f.current.clone());
    let patch = f.dir.path().join("repin.patch");
    std::fs::write(&patch, PUB_PATCH).unwrap();
    let gh = FakeGh::new(json!([]));
    gh.set_rules_logging_stdin(json!([
        rule(
            &[
                "api",
                "repos/owner/repo/issues?state=open&per_page=100&page=1"
            ],
            "[]",
            "",
            0
        ),
        rule(
            &[
                "api",
                "--method",
                "POST",
                "repos/owner/repo/issues",
                "--input",
                "-"
            ],
            "{\"number\": 7}",
            "",
            0
        ),
    ]));
    let out = gh.run(
        repo.root(),
        &[
            "repin-issue",
            "publish",
            "--repository",
            "owner/repo",
            "--target",
            &head,
            "--current",
            &head,
            "--patch",
            patch.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(
        (out.code, out.stdout.as_str()),
        (0, "opened #7\n"),
        "{}",
        out.stderr
    );
    let calls = gh.calls_with_stdin();
    let body: Value =
        serde_json::from_str(calls.last().unwrap()["stdin"].as_str().unwrap()).unwrap();
    assert_eq!(body["body"], issue_body(&head, PUB_PATCH).unwrap());
}

#[test]
fn the_script_runs_as_a_command() {
    let dir = tempdir();
    let out = cli(dir.path(), &["repin-issue", "--help"], "");
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("prepare"));
}

// `scripts/repin_issue.py`'s answers on the 24 inputs of the retired parity
// harness, frozen in `data/repin_issue_parity.json`. Commits carry a fixed
// date, so the fixture checkouts have the SHAs the answers name.

const PARITY: &str = include_str!("data/repin_issue_parity.json");
const FIXED_DATE: &str = "2026-01-01T00:00:00+0000";

fn dated_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_DATE", FIXED_DATE)
        .env("GIT_COMMITTER_DATE", FIXED_DATE)
        .env_remove("GIT_AUTHOR_NAME")
        .env_remove("GIT_AUTHOR_EMAIL")
        .env_remove("GIT_COMMITTER_NAME")
        .env_remove("GIT_COMMITTER_EMAIL")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn put(root: &Path, relative: &str, data: &str) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, data).unwrap();
}

fn dated_commit(root: &Path, message: &str) -> String {
    dated_git(root, &["add", "-A"]);
    dated_git(root, &["commit", "-q", "-m", message]);
    dated_git(root, &["rev-parse", "HEAD"])
}

/// The harness's checkout: action v1, action v2, then a workflow pinned to v1
/// (v2 when `current`) with its baseline digest. Returns (first, second, head).
fn parity_repo(root: &Path, mode: &str) -> (String, String, String) {
    std::fs::create_dir_all(root).unwrap();
    dated_git(root, &["init", "-q", "-b", "main"]);
    for (key, value) in [
        ("user.name", "Fixture"),
        ("user.email", "fixture@example.invalid"),
        ("core.autocrlf", "false"),
        ("commit.gpgsign", "false"),
        ("tag.gpgSign", "false"),
    ] {
        dated_git(root, &["config", key, value]);
    }
    put(root, ACTION, "name: action v1\n");
    let first = dated_commit(root, "initial");
    put(root, ACTION, "name: action v2\n");
    let second = dated_commit(root, "action v2");
    let pin = if mode == "current" { &second } else { &first };
    let owner = if mode == "mixed_case" {
        "RyanDuguid"
    } else {
        "actions"
    };
    let ones = "1".repeat(40);
    let mut workflow = format!(
        "name: Attribution\non:\n  pull_request_target:\njobs:\n  check:\n    steps:\n      - uses: {owner}/checkout@{ones} # v4.2.1\n      - {PIN_MARKER}{pin}\n"
    );
    let mut normal = workflow.clone();
    if mode != "mixed_case" {
        normal = normal.replace(&format!("{ones} # v4.2.1"), &format!("{ZERO} # v4"));
    }
    let mut baseline = format!(
        "CANONICAL_SHA256 = {{\n    \"{WORKFLOW}\": \"{}\",\n}}\n",
        sha256(normal.as_bytes())
    );
    if mode == "crlf" {
        workflow = workflow.replace('\n', "\r\n");
        baseline = baseline.replace('\n', "\r\n");
    }
    put(root, WORKFLOW, &workflow);
    put(root, BASELINE, &baseline);
    let head = dated_commit(root, "pin workflow");
    (first, second, head)
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

#[test]
fn prepare_matches_the_frozen_python_answers() {
    let frozen: Value = serde_json::from_str(PARITY).unwrap();
    let cases = frozen["prepare"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for case in cases {
        let mode = text(&case["mode"]);
        let dir = tempdir();
        let root = dir.path().join("repo");
        let (_, _, head) = parity_repo(&root, mode);
        assert_eq!(head, text(&case["head"]), "{mode}: fixture SHA");
        let (arg, patch) = if mode == "dot_patch" {
            ("./out.patch".to_owned(), root.join("out.patch"))
        } else {
            let patch = dir.path().join("out.patch");
            (patch.to_str().unwrap().to_owned(), patch)
        };
        let out = cli(
            &root,
            &["repin-issue", "prepare", "--target", &head, "--patch", &arg],
            "",
        );
        assert_eq!(out.code, case["code"].as_i64().unwrap() as i32, "{mode}");
        assert_eq!(
            out.stdout,
            text(&case["stdout"]).replace("{patch}", &arg),
            "{mode}"
        );
        assert_eq!(out.stderr, text(&case["stderr"]), "{mode}");
        let written = std::fs::read(&patch)
            .ok()
            .map(|raw| String::from_utf8(raw).unwrap());
        assert_eq!(written.as_deref(), case["patch"].as_str(), "{mode}: patch");
        for (relative, key) in [(WORKFLOW, "workflow"), (BASELINE, "baseline")] {
            let now = String::from_utf8(std::fs::read(root.join(relative)).unwrap()).unwrap();
            assert_eq!(now, text(&case[key]), "{mode}: {key}");
        }
    }
}

#[test]
fn publish_matches_the_frozen_python_answers() {
    let frozen: Value = serde_json::from_str(PARITY).unwrap();
    let cases = frozen["publish"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for case in cases {
        let name = text(&case["name"]);
        let dir = tempdir();
        let root = dir.path().join("repo");
        let (first, second, head) = parity_repo(&root, "current");
        let (mut target, mut current) = (head.clone(), head);
        match case["stale_reason"].as_str() {
            Some("non_ancestor") => (target, current) = (second, first),
            Some(reason) => {
                let (relative, data) = match reason {
                    "action" => (ACTION, "name: moved\n"),
                    "workflow" => (WORKFLOW, "name: moved\n"),
                    _ => (BASELINE, "changed\n"),
                };
                put(&root, relative, data);
                current = dated_commit(&root, &format!("move {reason}"));
            }
            None => {}
        }
        assert_eq!(
            (target.as_str(), current.as_str()),
            (text(&case["target"]), text(&case["current"])),
            "{name}: fixture SHAs"
        );
        let patch = dir.path().join("repin.patch");
        std::fs::write(&patch, text(&case["patch"])).unwrap();
        let gh = FakeGh::new(json!([]));
        gh.set_rules_logging_stdin(case["rules"].clone());
        let out = gh.run(
            &root,
            &[
                "repin-issue",
                "publish",
                "--repository",
                "o/r",
                "--target",
                &target,
                "--patch",
                patch.to_str().unwrap(),
                "--current",
                &current,
            ],
            "",
        );
        assert_eq!(out.code, case["code"].as_i64().unwrap() as i32, "{name}");
        assert_eq!(out.stdout, text(&case["stdout"]), "{name}");
        assert_eq!(out.stderr, text(&case["stderr"]), "{name}");
        assert_eq!(
            &Value::from(gh.calls_with_stdin()),
            &case["calls"],
            "{name}: gh calls"
        );
    }
}

#[test]
fn refusals_match_the_frozen_python_exit_codes() {
    let frozen: Value = serde_json::from_str(PARITY).unwrap();
    let cases = frozen["errors"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    let dir = tempdir();
    let tmp = dir.path().to_str().unwrap();
    let root = dir.path().join("body_ref");
    let (_, _, head) = parity_repo(&root, "current");
    std::fs::write(
        dir.path().join("err.patch"),
        "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("fence.patch"), "bad ````\n").unwrap();
    std::fs::write(dir.path().join("bin.patch"), b"\xff\xfe").unwrap();
    for case in cases {
        let args: Vec<String> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| text(a).replace("{tmp}", tmp))
            .collect();
        if args[0] == "publish" {
            assert_eq!(args[4], head, "fixture SHA");
        }
        let gh = FakeGh::new(case["rules"].clone());
        let mut full = vec!["repin-issue"];
        full.extend(args.iter().map(String::as_str));
        let out = gh.run(&root, &full, "");
        assert_eq!(out.code, case["code"].as_i64().unwrap() as i32, "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(!out.stderr.trim().is_empty(), "{args:?}");
    }
}
