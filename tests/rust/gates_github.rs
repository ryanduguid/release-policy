// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `release-policy gates` for the gates that ask GitHub. Each calls
//! `gh api`; a fake `gh` first on PATH answers each exact argument list (any
//! other exits 99), so the binary and, on Unix, the call a workflow step makes
//! from bash read the same answers and must give the same exit status and
//! stdout, and the same stderr unless a case says otherwise.

mod support;

use serde_json::{Value, json};
use support::{FakeGh, rule as answer};

const VERSION: &str = "X-GitHub-Api-Version: 2026-03-10";
const REPO: &str = "ryanduguid/example";
const OLD: &str = "1111111111111111111111111111111111111111";
const MAIN: &str = "2222222222222222222222222222222222222222";
const CALLER: &str = ".github/workflows/release.yml";
const WORKFLOW_REF: &str = "ryanduguid/example/.github/workflows/release.yml@refs/tags/v1.2.3";
fn synthetic_token() -> String {
    ["gh", "p_", "canary", "0000000000000000000000000000"].concat()
}

fn synthetic_fine_grained_token() -> String {
    [
        "github",
        "_pat_",
        "11",
        &"A".repeat(20),
        "_",
        &"B".repeat(59),
    ]
    .concat()
}

/// `gates <gate>` with `env` against a fake `gh` answering `rules`: the
/// binary gives `expected` (status, stdout, stderr) and never prints the
/// token. On Unix the shell function, against the same answers, gives the
/// same status and stdout, and where `same_stderr` the same stderr and gh
/// calls. Returns the calls the binary made.
fn ask(
    rules: Value,
    gate: &[&str],
    env: &[(&str, &str)],
    expected: (i32, &str, &str),
    same_stderr: bool,
) -> Vec<Vec<String>> {
    let root = support::tempdir();
    let run = |extra: &[(&str, &str)]| {
        let fake = FakeGh::new(rules.clone());
        let mut vars = fake.env();
        vars.extend(
            env.iter()
                .chain(extra)
                .map(|(k, v)| (k.to_string(), v.to_string())),
        );
        (fake, vars)
    };
    let token = synthetic_token();
    let fine_grained = synthetic_fine_grained_token();
    let (fake, vars) = run(&[
        ("GH_TOKEN", token.as_str()),
        ("GITHUB_TOKEN", fine_grained.as_str()),
    ]);
    let vars: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let out = support::cli_env(root.path(), &[&["gates"], gate].concat(), "", &vars);
    assert_eq!(
        (out.code, out.stdout.as_str(), out.stderr.as_str()),
        expected,
        "{gate:?}"
    );
    for secret in [&token, &fine_grained] {
        let bearer = format!("Bearer {secret}");
        assert!(
            !out.stdout.contains(secret.as_str()) && !out.stdout.contains(&bearer),
            "{gate:?}: the synthetic credential appeared on stdout"
        );
        assert!(
            !out.stderr.contains(secret.as_str()) && !out.stderr.contains(&bearer),
            "{gate:?}: the synthetic credential appeared on stderr"
        );
    }
    let calls = fake.calls();
    #[cfg(unix)]
    {
        let (fake, vars) = run(&[]);
        let vars: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let shell = shell(root.path(), gate, &vars);
        let text = |raw: &[u8]| String::from_utf8_lossy(raw).into_owned();
        assert_eq!(
            (shell.status.code(), text(&shell.stdout)),
            (Some(out.code), out.stdout.clone()),
            "{gate:?}: {}",
            text(&shell.stderr)
        );
        if same_stderr {
            assert_eq!(text(&shell.stderr), out.stderr, "{gate:?}");
            assert_eq!(fake.calls(), calls, "{gate:?}");
        }
    }
    let _ = same_stderr;
    calls
}

/// `gate` in `cwd` called from bash as a workflow step calls it, with `GH`
/// only as `vars` set it.
#[cfg(unix)]
fn shell(cwd: &std::path::Path, gate: &[&str], vars: &[(&str, &str)]) -> std::process::Output {
    std::process::Command::new("bash")
        .arg("-c")
        .arg(r#"set -- "$RELEASE_POLICY_BIN" gates "$@"; "$@""#)
        .arg("bash")
        .args(gate)
        .current_dir(cwd)
        .env_remove("GH")
        .envs(vars.iter().copied())
        .env("RELEASE_POLICY_BIN", env!("CARGO_BIN_EXE_release-policy"))
        .output()
        .unwrap()
}

fn main_ref(stdout: &str, stderr: &str, code: i32) -> Value {
    let endpoint = format!("repos/{REPO}/git/ref/heads/main");
    answer(
        &["api", "-H", VERSION, &endpoint, "--jq", ".object.sha"],
        stdout,
        stderr,
        code,
    )
}

#[test]
fn main_matches_needs_main_at_the_commit() {
    let fail = |main: &str| format!("gate_main_matches: origin main {main} != {OLD}\n");
    let unreadable = fail("unreadable");
    let rate = "gh: API rate limit exceeded (HTTP 403)\n";
    for (stdout, stderr, code, expected) in [
        (format!("{OLD}\n"), "", 0, (0, String::new())),
        (OLD.to_string(), "", 0, (0, String::new())),
        (format!("{MAIN}\n"), "", 0, (1, fail(MAIN))),
        // gh failed: an error, a rate limit, a page it could not finish.
        (
            String::new(),
            "HTTP 404: Not Found\n",
            1,
            (1, format!("HTTP 404: Not Found\n{unreadable}")),
        ),
        (String::new(), rate, 1, (1, format!("{rate}{unreadable}"))),
        (
            format!("{OLD}\n"),
            "unexpected EOF\n",
            1,
            (1, format!("unexpected EOF\n{unreadable}")),
        ),
        // Not one commit.
        ("null\n".into(), "", 0, (1, fail("null"))),
        (String::new(), "", 0, (1, unreadable.clone())),
        (
            format!("{OLD}\n{OLD}\n"),
            "",
            0,
            (1, fail(&format!("{OLD}\n{OLD}"))),
        ),
        (format!("{OLD} \n"), "", 0, (1, fail(&format!("{OLD} ")))),
    ] {
        let rules = json!([main_ref(&stdout, stderr, code)]);
        let gate = ["main-matches", OLD, REPO];
        let calls = ask(rules, &gate, &[], (expected.0, "", &expected.1), true);
        assert_eq!(calls.len(), 1);
    }
}

#[test]
fn main_matches_refuses_before_asking_github() {
    let upper = OLD.replace('1', "A");
    for (expected, repo, shell_same) in [
        ("aaaa", REPO, true),
        ("", REPO, true),
        (upper.as_str(), REPO, true),
        (OLD, "ryanduguid/example/../../other/repo", false),
        (OLD, "ryanduguid/..", false),
        (OLD, "-x/y?z=1", false),
    ] {
        let message = if shell_same {
            format!("gate_main_matches: '{expected}' is not a full commit SHA\n")
        } else {
            // The shell asks gh about it; the fake has no answer.
            format!("gate_main_matches: '{repo}' is not owner/name\n")
        };
        let gate = ["main-matches", expected, repo];
        let calls = ask(json!([]), &gate, &[], (1, "", &message), shell_same);
        assert!(calls.is_empty());
    }
}

#[test]
fn main_matches_reaches_gh_as_the_shell_does() {
    // `$GH` names gh; one that cannot start fails the gate. The shell reads
    // the same `GH` and gives the same status and stdout.
    let root = support::tempdir();
    let hub = FakeGh::program("hub", json!([main_ref(OLD, "", 0)]));
    let gh = hub
        .bin()
        .join(format!("hub{}", std::env::consts::EXE_SUFFIX));
    let missing = root.path().join("no-such-gh");
    let gate = ["main-matches", OLD, REPO];
    for (path, code) in [(gh, 0), (missing.clone(), 1)] {
        let mut env = hub.env();
        env.push(("GH".into(), path.to_string_lossy().into_owned()));
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let out = support::cli_env(root.path(), &[&["gates"], &gate[..]].concat(), "", &env);
        assert_eq!((out.code, out.stdout.as_str()), (code, ""));
        if code == 0 {
            assert_eq!(out.stderr, "");
        } else {
            let missing = missing.to_string_lossy();
            assert!(
                out.stderr
                    .starts_with(&format!("release-policy: {missing}: "))
            );
            assert!(out.stderr.ends_with(&format!(
                "\ngate_main_matches: origin main unreadable != {OLD}\n"
            )));
        }
        #[cfg(unix)]
        {
            let shell = shell(root.path(), &gate, &env);
            assert_eq!(
                (shell.status.code(), shell.stdout.as_slice()),
                (Some(code), b"".as_slice())
            );
        }
    }
    assert_eq!(hub.calls().len(), 1 + usize::from(cfg!(unix)));
}

#[test]
fn an_unset_or_empty_gh_means_gh_on_path() {
    let root = support::tempdir();
    let fake = FakeGh::new(json!([main_ref(OLD, "", 0)]));
    let gate = ["main-matches", OLD, REPO];
    for gh in [None, Some("")] {
        let mut env: Vec<(String, String)> =
            fake.env().into_iter().filter(|(k, _)| k != "GH").collect();
        env.extend(gh.map(|gh| ("GH".to_string(), gh.to_string())));
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let out = support::cli_env(root.path(), &[&["gates"], &gate[..]].concat(), "", &env);
        assert_eq!(
            (out.code, out.stdout.as_str(), out.stderr.as_str()),
            (0, "", "")
        );
        #[cfg(unix)]
        assert_eq!(shell(root.path(), &gate, &env).status.code(), Some(0));
    }
    assert_eq!(fake.calls().len(), 2 * (1 + usize::from(cfg!(unix))));
}

fn contains_ref(stdout: &str, code: i32) -> Value {
    let endpoint = format!("repos/{REPO}/git/ref/heads/main");
    let jq = r#"select(.ref == "refs/heads/main" and .object.type == "commit") | .object.sha"#;
    answer(
        &["api", "-H", VERSION, &endpoint, "--jq", jq],
        stdout,
        "",
        code,
    )
}

fn compare(body: &str, code: i32) -> Value {
    let endpoint = format!("repos/{REPO}/compare/{OLD}...{MAIN}");
    answer(&["api", "-H", VERSION, &endpoint], body, "", code)
}

fn ahead(files: Value) -> Value {
    json!({
        "status": "ahead",
        "merge_base_commit": {"sha": OLD},
        "base_commit": {"sha": OLD},
        "files": files,
    })
}

/// `main-contains OLD REPO <source>` with main at MAIN and `body` compared.
fn contains(source: &str, body: &str, verdict: Option<&str>, same_stderr: bool) {
    let rules = json!([contains_ref(&format!("{MAIN}\n"), 0), compare(body, 0)]);
    let message =
        verdict.map(|verdict| format!("gate_main_contains: {OLD} {verdict} origin main {MAIN}\n"));
    let expected = (
        i32::from(message.is_some()),
        "",
        message.as_deref().unwrap_or(""),
    );
    let gate = ["main-contains", OLD, REPO, source];
    let calls = ask(
        rules,
        &gate,
        &[("GITHUB_WORKFLOW_REF", WORKFLOW_REF)],
        expected,
        same_stderr,
    );
    assert_eq!(calls.len(), 2);
}

#[test]
fn main_contains_passes_an_ancestor_main_left_alone() {
    let other = json!([
        {"filename": "docs/guide.md", "status": "modified"},
        {"filename": "packages/example-toolbox/a.py", "status": "added"},
        {"filename": "packages/new.py", "previous_filename": "packages/old.py", "status": "renamed"},
    ]);
    contains(
        "packages/example-tool",
        &ahead(other.clone()).to_string(),
        None,
        true,
    );
    let many: Vec<Value> = (0..299)
        .map(|i| json!({"filename": format!("docs/{i}.md"), "status": "added"}))
        .collect();
    contains(
        "packages/example-tool",
        &ahead(json!(many)).to_string(),
        None,
        true,
    );
    contains(
        "packages/example-tool",
        &ahead(json!([])).to_string(),
        None,
        true,
    );
}

#[test]
fn main_contains_refuses_a_change_to_what_the_release_owns() {
    let change = |name: &str| format!("is older than a change to {name} on");
    for (source, files, name) in [
        (
            "packages/example-tool",
            json!([{"filename": "packages/example-tool", "status": "removed"}]),
            "packages/example-tool",
        ),
        (
            "packages/example-tool",
            json!([
                {"filename": "docs/a.md", "status": "modified"},
                {"filename": "packages/example-tool/src/b.py", "status": "modified"},
                {"filename": "packages/example-tool/src/c.py", "status": "added"},
            ]),
            "packages/example-tool/src/b.py",
        ),
        (
            "packages/example-tool",
            json!([{"filename": CALLER, "status": "modified"}]),
            CALLER,
        ),
        (
            "packages/example-tool",
            json!([
                {"filename": "elsewhere/b.py", "previous_filename": "packages/example-tool/b.py", "status": "renamed"},
            ]),
            "packages/example-tool/b.py",
        ),
        (
            "packages/example-tool",
            json!([
                {"filename": "packages/example-tool/c.py", "previous_filename": "docs/c.py", "status": "copied"},
            ]),
            "packages/example-tool/c.py",
        ),
        (
            ".",
            json!([{"filename": "docs/a.md", "status": "unchanged"}]),
            "docs/a.md",
        ),
    ] {
        contains(source, &ahead(files).to_string(), Some(&change(name)), true);
    }
}

#[test]
fn main_contains_refuses_a_comparison_it_cannot_trust() {
    let source = "packages/example-tool";
    let not_ancestor = Some("is not an ancestor of");
    let too_many = Some("has 300 or more changed files, too many to check, before");
    let unreadable = Some("has an unreadable comparison with");
    let mut cases: Vec<(Value, Option<&str>)> = vec![
        (
            json!({"status": "behind", "merge_base_commit": {"sha": OLD}, "base_commit": {"sha": OLD}, "files": []}),
            not_ancestor,
        ),
        (
            json!({"status": "diverged", "merge_base_commit": {"sha": OLD}, "base_commit": {"sha": OLD}, "files": []}),
            not_ancestor,
        ),
        (
            json!({"status": "ahead", "merge_base_commit": {"sha": MAIN}, "base_commit": {"sha": OLD}, "files": []}),
            not_ancestor,
        ),
        (
            json!({"status": "ahead", "merge_base_commit": {"sha": OLD}, "files": []}),
            not_ancestor,
        ),
        (
            json!({"status": "ahead", "merge_base_commit": OLD, "base_commit": {"sha": OLD}}),
            None,
        ),
        (json!({"merge_base_commit": "string"}), not_ancestor),
        (Value::Null, not_ancestor),
        (ahead(Value::Null), too_many),
        (ahead(json!({"0": {}})), too_many),
        (
            ahead(json!(vec![
                json!({"filename": "docs/a.md", "status": "added"});
                300
            ])),
            too_many,
        ),
        (ahead(json!(["docs/a.md"])), unreadable),
        (ahead(json!([{"filename": "docs/a.md"}])), unreadable),
        (
            ahead(json!([{"filename": "docs/a.md", "status": "moved"}])),
            unreadable,
        ),
        (
            ahead(json!([{"filename": "", "status": "added"}])),
            unreadable,
        ),
        (
            ahead(json!([{"filename": 7, "status": "added"}])),
            unreadable,
        ),
        (
            ahead(json!([{"filename": "docs/a.md", "status": "renamed"}])),
            unreadable,
        ),
        (
            ahead(
                json!([{"filename": "docs/a.md", "previous_filename": null, "status": "modified"}]),
            ),
            unreadable,
        ),
        (
            ahead(json!([{"filename": "packages/example-tool/a", "status": "added"}, 3])),
            unreadable,
        ),
    ];
    // Where jq itself fails (a value it cannot index), the shell also shows
    // jq's error; the verdict is the same.
    for (body, verdict) in cases.drain(..) {
        let jq_fails = verdict.is_none();
        let verdict = verdict.unwrap_or("could not be compared with");
        contains(source, &body.to_string(), Some(verdict), !jq_fails);
    }
    for body in ["[]", "\"ahead\"", "7", "{", "{\"status\": \"ahead\"} {}"] {
        contains(source, body, Some("could not be compared with"), false);
    }
    contains(source, "", Some("could not be compared with"), true);
}

#[test]
fn main_contains_refuses_when_github_does_not_answer() {
    let env = [("GITHUB_WORKFLOW_REF", WORKFLOW_REF)];
    let gate = ["main-contains", OLD, REPO, "packages/example-tool"];
    let unreadable = "gate_main_contains: origin main is not a readable commit\n";
    for main in [
        contains_ref("", 1),
        contains_ref(&format!("{MAIN}\n"), 1),
        contains_ref("null\n", 0),
        contains_ref("", 0),
    ] {
        ask(json!([main]), &gate, &env, (1, "", unreadable), true);
    }
    // main is the commit: no comparison is needed.
    let calls = ask(
        json!([contains_ref(&format!("{OLD}\n"), 0)]),
        &gate,
        &env,
        (0, "", ""),
        true,
    );
    assert_eq!(calls.len(), 1);
    // The comparison fails, even after printing a passing comparison.
    let message =
        format!("gate_main_contains: {OLD} could not be compared with origin main {MAIN}\n");
    for body in ["", &ahead(json!([])).to_string()] {
        let rules = json!([contains_ref(&format!("{MAIN}\n"), 0), compare(body, 1)]);
        ask(rules, &gate, &env, (1, "", &message), true);
    }
}

#[test]
fn main_contains_checks_its_inputs_before_asking_github() {
    let gate =
        |source: &'static str, expected: &'static str| ["main-contains", expected, REPO, source];
    let not_named =
        "gate_main_contains: GITHUB_WORKFLOW_REF does not name a workflow in ryanduguid/example\n";
    for (gate, reference, message) in [
        (
            gate("", OLD),
            WORKFLOW_REF,
            "gate_main_contains: a source directory is required\n",
        ),
        (gate(".", OLD), "", not_named),
        (
            gate(".", OLD),
            "other/repo/.github/workflows/release.yml@refs/tags/v1",
            not_named,
        ),
        (
            gate(".", OLD),
            "ryanduguid/example/.github/workflows/release.yml",
            not_named,
        ),
        (
            gate(".", OLD),
            "ryanduguid/example/.github/workflows/sub/release.yml@x",
            not_named,
        ),
        (
            gate(".", OLD),
            "ryanduguid/example/.github/workflows/release.json@x",
            not_named,
        ),
        (
            gate(".", OLD),
            "ryanduguid/example/scripts/release.yml@x",
            not_named,
        ),
        (
            gate(".", "bbbbbbb"),
            WORKFLOW_REF,
            "gate_main_contains: 'bbbbbbb' is not a full commit SHA\n",
        ),
    ] {
        let calls = ask(
            json!([]),
            &gate,
            &[("GITHUB_WORKFLOW_REF", reference)],
            (1, "", message),
            true,
        );
        assert!(calls.is_empty());
    }
    // A `.yaml` caller reads too.
    let reference = "ryanduguid/example/.github/workflows/release.yaml@refs/tags/v1";
    let rules = json!([contains_ref(&format!("{OLD}\n"), 0)]);
    ask(
        rules,
        &["main-contains", OLD, REPO, "."],
        &[("GITHUB_WORKFLOW_REF", reference)],
        (0, "", ""),
        true,
    );
    // A malformed repository: the shell asks gh, which has no answer.
    let repo = "ryanduguid/example/../x";
    let reference = format!("{repo}/{CALLER}@refs/tags/v1");
    let message = format!("gate_main_contains: '{repo}' is not owner/name\n");
    let calls = ask(
        json!([]),
        &["main-contains", OLD, repo, "."],
        &[("GITHUB_WORKFLOW_REF", &reference)],
        (1, "", &message),
        false,
    );
    assert!(calls.is_empty());
}

fn releases(tag: &str, stdout: &str, stderr: &str, code: i32) -> Value {
    let endpoint = format!("repos/{REPO}/releases?per_page=100");
    let jq = format!(r#".[] | select(.tag_name == "{tag}") | .id"#);
    answer(
        &["api", "--paginate", "-H", VERSION, &endpoint, "--jq", &jq],
        stdout,
        stderr,
        code,
    )
}

#[test]
fn no_existing_release_reads_every_page() {
    let gate = ["no-existing-release", "v1.2.3", REPO];
    let exists =
        "gate_no_existing_release: a release for v1.2.3 already exists; refusing to replace it\n";
    let unlisted = "gate_no_existing_release: could not list releases for ryanduguid/example\n";
    for (stdout, stderr, code, expected) in [
        ("", "", 0, (0, "")),
        ("\n", "", 0, (0, "")),
        ("101\n", "", 0, (1, exists)),
        // gh's pages joined: the match is on a later page.
        ("\n\n207\n", "", 0, (1, exists)),
        // A later page failed after an earlier one was read.
        ("", "HTTP 502: Bad Gateway\n", 1, (1, unlisted)),
        ("101\n", "HTTP 502: Bad Gateway\n", 1, (1, unlisted)),
        (
            "",
            "gh: API rate limit exceeded (HTTP 403)\n",
            1,
            (1, unlisted),
        ),
        ("", "jq: cannot iterate over object\n", 1, (1, unlisted)),
    ] {
        let message = format!("{stderr}{}", expected.1);
        ask(
            json!([releases("v1.2.3", stdout, stderr, code)]),
            &gate,
            &[],
            (expected.0, "", &message),
            true,
        );
    }
}

#[test]
fn no_existing_release_refuses_a_tag_that_would_leave_its_jq_string() {
    for tag in [
        "v1\"",
        "v1\\",
        "v1\") | empty | (\"",
        "v1\n",
        "v1\t2",
        "\u{7f}",
    ] {
        let message =
            format!("gate_no_existing_release: '{tag}' cannot be matched in the release list\n");
        // The shell hands gh a program the fake has no answer for.
        let calls = ask(
            json!([]),
            &["no-existing-release", tag, REPO],
            &[],
            (1, "", &message),
            false,
        );
        assert!(calls.is_empty());
    }
    let message = "gate_no_existing_release: 'a/b/c' is not owner/name\n";
    let calls = ask(
        json!([]),
        &["no-existing-release", "v1", "a/b/c"],
        &[],
        (1, "", message),
        false,
    );
    assert!(calls.is_empty());
    // Every other tag reaches gh exactly as the shell writes it.
    for tag in ["", "-x", "pkg/v1.2.3", "v1 $(x) `y` 'z'"] {
        ask(
            json!([releases(tag, "", "", 0)]),
            &["no-existing-release", tag, REPO],
            &[],
            (0, "", ""),
            true,
        );
    }
}
