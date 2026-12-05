// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! The trust-boundary tests: nothing outside the checkout is read, probed or
//! echoed, the work stays linear in the input, and facts match whole words.

use super::*;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const HEAD: &str = "# T\n\n> Summary.\n\n";
const OUTSIDE: &str = "is not a relative path inside the checkout";
const MALFORMED: &str = "is not a well-formed path";
/// The generous limit on each worst case below; a linear pass takes well
/// under a second even in an instrumented debug build.
const BOUND: Duration = Duration::from_secs(20);

/// A checkout at `dir/repo` holding `llms.txt`, `README.md`, `docs/` and
/// `docs/a b.md`, beside `dir/outside.txt`, which must never be read or probed.
fn checkout(llms: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("README.md"), "").unwrap();
    std::fs::write(root.join("docs/a b.md"), "").unwrap();
    std::fs::write(root.join("llms.txt"), llms).unwrap();
    let outside = "oauth_token: gho_FAKE_PROBE_VALUE_0000\n[](FAKE-OUTSIDE-CONTENT-1234)\n";
    std::fs::write(dir.path().join("outside.txt"), outside).unwrap();
    (dir, root)
}

fn run(body: &str, facts: Option<&str>) -> Result<Vec<String>> {
    let (_dir, root) = checkout(&format!("{HEAD}{body}"));
    check_checkout(&root, facts.map(Path::new), Some("o/n"))
}

/// A symbolic link at `at` to `target`.
fn link(target: &Path, at: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, at).unwrap();
    #[cfg(windows)]
    if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, at)
    } else {
        std::os::windows::fs::symlink_file(target, at)
    }
    .unwrap();
}

/// The review's BLOCKER 1: `..` and an absolute path (`main//etc/passwd` on
/// Unix, `main/C:/...` on Windows) inside a GitHub link once tested a path
/// outside the checkout and passed when it existed.
#[test]
fn a_github_link_cannot_leave_the_checkout() {
    let (dir, root) = checkout("");
    let outside = dir.path().join("outside.txt");
    let absolute = outside.to_string_lossy().replace('\\', "/");
    for path in [
        "../outside.txt",
        "docs/../../outside.txt",
        absolute.as_str(),
    ] {
        let url = format!("https://github.com/o/n/blob/main/{path}");
        std::fs::write(root.join("llms.txt"), format!("{HEAD}[a]({url})\n")).unwrap();
        let failures = check_checkout(&root, None, Some("o/n")).unwrap();
        assert_eq!(failures.len(), 1, "{path}: {failures:?}");
        assert!(failures[0].ends_with(OUTSIDE), "{path}: {failures:?}");
    }
}

/// Every spelling of a way out, refused by its text alone, in a GitHub link
/// (the exact reason) and as a relative link (never 'not in the checkout').
const TRAVERSALS: &[(&str, &str)] = &[
    ("..", OUTSIDE),
    ("../README.md", OUTSIDE),
    ("docs/../README.md", OUTSIDE),
    ("docs/../../outside.txt", OUTSIDE),
    ("/etc/passwd", OUTSIDE),
    ("//server/share/x", OUTSIDE),
    ("C:/Windows/win.ini", OUTSIDE),
    ("c:", OUTSIDE),
    ("C:\\Windows", OUTSIDE),
    ("\\\\server\\share", OUTSIDE),
    ("\\\\?\\C:\\x", OUTSIDE),
    ("..\\README.md", OUTSIDE),
    ("docs\\..\\..\\x", OUTSIDE),
    ("README.md::$DATA", OUTSIDE),
    ("%2e%2e/README.md", OUTSIDE),
    ("%2E%2E%2FREADME.md", OUTSIDE),
    ("..%2fREADME.md", OUTSIDE),
    ("docs%2f..%2f..%2fx", OUTSIDE),
    ("%2fetc%2fpasswd", OUTSIDE),
    ("%5c%5cserver%5cshare", OUTSIDE),
    ("C%3a/Windows", OUTSIDE),
    ("%252e%252e/README.md", MALFORMED),
    ("%25", MALFORMED),
    ("%zz", MALFORMED),
    ("%2", MALFORMED),
    ("%+1", MALFORMED),
    ("a%00b", MALFORMED),
    ("docs/%0a", MALFORMED),
    ("%c3%28", MALFORMED),
];

#[test]
fn traversal_spellings_are_refused_by_their_text() {
    let github: String = TRAVERSALS
        .iter()
        .map(|(path, _)| format!("[x](https://github.com/o/n/blob/main/{path})\n"))
        .collect();
    let expected: Vec<String> = (5..)
        .zip(TRAVERSALS)
        .map(|(line, (path, reason))| {
            // A raw backslash already fails the URL's own well-formedness.
            let reason = if path.contains('\\') {
                "is not a well-formed https URL"
            } else {
                reason
            };
            format!("llms.txt:{line}: 'https://github.com/o/n/blob/main/{path}' {reason}")
        })
        .collect();
    assert_eq!(run(&github, None).unwrap(), expected);
    let relative: String = TRAVERSALS
        .iter()
        .map(|(path, _)| format!("[x]({path})\n"))
        .collect();
    let failures = run(&relative, None).unwrap();
    for line in 5..5 + TRAVERSALS.len() {
        let prefix = format!("llms.txt:{line}: ");
        assert!(failures.iter().any(|f| f.starts_with(&prefix)), "{line}");
    }
    assert!(
        failures
            .iter()
            .all(|f| !f.ends_with("is not in the checkout"))
    );
}

#[test]
fn plain_and_percent_encoded_paths_in_the_checkout_pass() {
    let paths = ["README.md", "./README.md", "docs", "docs/", "README%2Emd"];
    let more = ["docs/a%20b.md", "docs//a%20b.md", ""];
    let body: String = paths
        .iter()
        .chain(&more)
        .map(|path| format!("- [g](https://github.com/o/n/tree/main/{path}) [r]({path}#x)\n"))
        .collect();
    assert_eq!(run(&body, None), Ok(vec![]));
}

/// The review's BLOCKER 2: a symbolic link out of the checkout was followed,
/// so an outside file's existence was reported and a facts file linked
/// outside had its lines echoed. Every symbolic link is refused, even one that
/// stays inside the checkout: GitHub serves a link as its target text, not as
/// the file it names, and an existing and a missing target read the same.
#[test]
fn a_symbolic_link_is_refused_and_never_followed() {
    let (dir, root) = checkout(&format!(
        "{HEAD}[d](out/outside.txt)\n[e](out/absent.txt)\n[f](alias.md)\n"
    ));
    link(dir.path(), &root.join("out"));
    link(&root.join("README.md"), &root.join("alias.md"));
    link(&dir.path().join("outside.txt"), &root.join("facts.txt"));
    let failures = check_checkout(&root, Some(Path::new("facts.txt")), None).unwrap();
    assert_eq!(
        failures,
        [
            "llms.txt:5: 'out/outside.txt' traverses a symbolic link",
            "llms.txt:6: 'out/absent.txt' traverses a symbolic link",
            "llms.txt:7: 'alias.md' traverses a symbolic link",
            "facts.txt: traverses a symbolic link",
        ]
    );
}

#[test]
fn a_symbolic_link_at_llms_txt_is_not_read() {
    let (dir, root) = checkout("");
    std::fs::remove_file(root.join("llms.txt")).unwrap();
    link(&dir.path().join("outside.txt"), &root.join("llms.txt"));
    assert_eq!(
        check_checkout(&root, None, None),
        Err("llms.txt: traverses a symbolic link".into())
    );
}

#[test]
fn a_facts_file_outside_the_checkout_is_refused() {
    let (dir, root) = checkout(HEAD);
    let outside = dir.path().join("outside.txt");
    for facts in [Path::new("../outside.txt"), outside.as_path()] {
        let failures = check_checkout(&root, Some(facts), None).unwrap();
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures[0].ends_with(&format!(": {OUTSIDE}")),
            "{failures:?}"
        );
    }
}

#[test]
fn a_missing_facts_file_keeps_the_llms_failures() {
    assert_eq!(
        run("[x](absent.md)\n", Some("absent-facts")),
        Ok(vec![
            "llms.txt:5: 'absent.md' is not in the checkout".into(),
            "absent-facts: not in the checkout".into(),
        ])
    );
    assert_eq!(
        run("", Some("docs")),
        Ok(vec!["docs: not a regular file".into()])
    );
}

/// The review's MAJOR 1 worst cases, each just under the size limit: a line
/// of unclosed brackets, a run of unclosed links, and a section title of half
/// the file over a run of duplicate links. Each finishes within [`BOUND`] and
/// prints at most 64 bytes of failures per byte of input.
#[test]
fn worst_case_inputs_stay_linear() {
    let size = usize::try_from(MAX_BYTES).unwrap() - HEAD.len() - 64;
    let title = format!("## {}\n", "t".repeat(size / 2));
    let cases = [
        "[".repeat(size),
        "[x](".repeat(size / 4),
        format!("{title}{}", "[a](#) ".repeat(size / 14)),
        "[]()".repeat(size / 4),
        "http:// ".repeat(size / 8),
    ];
    for body in cases {
        let (_dir, root) = checkout(&format!("{HEAD}{body}"));
        let start = Instant::now();
        let failures = check_checkout(&root, None, Some("o/n")).unwrap();
        let elapsed = start.elapsed();
        let bytes: usize = failures.iter().map(String::len).sum();
        assert!(elapsed < BOUND, "{elapsed:?} for {}", &body[..8]);
        assert!(bytes <= 64 * size, "{bytes} bytes for {}", &body[..8]);
    }
}

/// Facts at the size limit: long periodic values and more than 100 entries.
#[test]
fn worst_case_facts_stay_linear() {
    let size = usize::try_from(MAX_BYTES).unwrap() - HEAD.len() - 64;
    let (_dir, root) = checkout(&format!("{HEAD}{}", "a ".repeat(size / 2)));
    let long = format!("{}b", "a ".repeat(2_000));
    let mut facts: String = (0..100).map(|n| format!("long{n}: {long}\n")).collect();
    let mut n = 0;
    while facts.len() < size - 32 {
        facts.push_str(&format!("short{n}: zz\n"));
        n += 1;
    }
    std::fs::write(root.join("facts.txt"), facts).unwrap();
    let start = Instant::now();
    let failures = check_checkout(&root, Some(Path::new("facts.txt")), None).unwrap();
    assert!(start.elapsed() < BOUND, "{:?}", start.elapsed());
    assert_eq!(failures.len(), 101);
    assert_eq!(failures[100], "facts.txt:101: more than 100 facts");
}

/// The review's MAJOR 2 near misses: each value sits inside a longer word,
/// number or version, and once passed as a substring.
#[test]
fn facts_match_whole_words_only() {
    let text = "# Tool\n> Ships 1830 functions in v1.2.30, tested on 2026-12-06.\n";
    let misses = "functions: 183\nversion: 1.2.3\ncount: 2\nyear: 2026\nday: 06\nverb: Ship\n";
    let expected: Vec<String> = (1..)
        .zip(misses.lines())
        .map(|(number, line)| {
            let (key, value) = line.split_once(": ").unwrap();
            format!("f:{number}: {key}: '{value}' does not appear in llms.txt as whole words")
        })
        .collect();
    assert_eq!(check_facts(text, misses, "f"), expected);
    let hits =
        "functions: 1830\nversion: v1.2.30\ntested: 2026-12-06\nphrase: Ships 1830 functions\n";
    assert_eq!(check_facts(text, hits, "f"), Vec::<String>::new());
    let text = "# Tool\n> Nine engines: 8 in Rust; 1 in Python.\n";
    let phrase = "engines: Nine engines (8 in Rust, 1 in Python)\n";
    assert_eq!(check_facts(text, phrase, "f"), Vec::<String>::new());
}

#[test]
fn facts_count_only_visible_text() {
    let text = "# Tool\n> Summary.\n```\nversion 1.2.3\n```\n<!-- count: 42 -->\n<!--\nname: hidden\n-->\nshown: 7 <!-- x --> 8\n";
    let facts = "version: 1.2.3\ncount: 42\nname: hidden\nshown: 7 8\n";
    assert_eq!(
        check_facts(text, facts, "f"),
        [
            "f:1: version: '1.2.3' does not appear in llms.txt as whole words",
            "f:2: count: '42' does not appear in llms.txt as whole words",
            "f:3: name: 'hidden' does not appear in llms.txt as whole words",
        ]
    );
}

#[test]
fn each_fact_key_appears_once_and_names_words() {
    let text = "# Tool\n> Version 1.2.3.\n";
    assert_eq!(
        check_facts(
            text,
            "version: 1.2.3\nversion: 1.2.3\npunctuation: --\n",
            "f"
        ),
        [
            "f:2: duplicate key 'version' (first on line 1)",
            "f:3: punctuation: '--' holds no word to match",
        ]
    );
}

#[test]
fn a_byte_order_mark_is_dropped() {
    let (_dir, root) = checkout(&format!("\u{feff}{HEAD}"));
    assert_eq!(check_checkout(&root, None, None), Ok(vec![]));
}

#[test]
fn echoed_file_text_is_escaped_and_cut() {
    let long = "x".repeat(200);
    assert_eq!(
        run(&format!("[a](<x\ry\u{1b}z>)\n[b]({long}.md)\n"), None),
        Ok(vec![
            format!("llms.txt:5: 'x\\ry\\u{{1b}}z' {MALFORMED}"),
            format!("llms.txt:6: '{}…' is not in the checkout", "x".repeat(80)),
        ])
    );
}

#[test]
fn bare_http_urls_are_refused() {
    let body =
        "See http://a.example/x and <http://b.example>, `http://code.example`, [ok](README.md).\n";
    assert_eq!(
        run(body, None),
        Ok(vec![
            "llms.txt:5: 'http://a.example/x' is not https".into(),
            "llms.txt:5: 'http://b.example' is not https".into(),
        ])
    );
}
