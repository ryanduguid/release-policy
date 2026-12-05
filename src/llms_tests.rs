// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use super::*;

const HEAD: &str = "# Tool\n\n> A summary.\n\n";
const REPO: &str = "ryanduguid/tool";

/// A checkout holding only `README.md` and `docs/`.
fn checkout() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("README.md"), "").unwrap();
    std::fs::create_dir(root.path().join("docs")).unwrap();
    root
}

/// The failures of `text`, in a checkout holding only `README.md` and `docs/`.
fn failures(text: &str) -> Vec<String> {
    check(text, Some(REPO), checkout().path())
}

fn body(lines: &str) -> Vec<String> {
    failures(&format!("{HEAD}{lines}"))
}

#[test]
fn a_well_formed_file_passes() {
    let text = "# Tool\n\n> A summary\n> over 2 lines.\n\n## Docs\n\n\
        - [Readme](README.md): start here.\n\
        - [Guide](https://github.com/ryanduguid/tool/blob/main/README.md#use)\n\
        - [Docs](<https://github.com/RyanDuguid/Tool/tree/main/docs> \"title\")\n\
        - [Site](https://duguid.com.au:443/path?q=1#x)\n\
        - [Other repository](https://github.com/ryanduguid/other/blob/main/absent.md)\n\
        - [Self](#docs) and [root](./)\n\n\
        ## Optional\n\n- [Readme again](README.md), `[code](absent)` and [not a link]\n\n\
        ```\n# not a heading\n[x](absent)\n```\n";
    assert_eq!(failures(text), Vec::<String>::new());
}

#[test]
fn the_first_non_blank_line_must_be_an_h1() {
    assert_eq!(
        failures("\nIntro\n# Tool\n> Summary.\n"),
        ["2: the first non-blank line must be an H1 '# <title>'"]
    );
    assert_eq!(
        failures("## Tool\n> Summary.\n"),
        ["1: the first non-blank line must be an H1 '# <title>'"]
    );
    assert_eq!(
        failures(""),
        ["1: empty; llms.txt must start with an H1 '# <title>'"]
    );
    assert_eq!(failures("#\n> Summary.\n"), ["1: the H1 has no title"]);
}

#[test]
fn there_is_exactly_one_h1() {
    assert_eq!(
        body("# Again\n"),
        ["5: a second H1 (the first is on line 1); llms.txt has exactly one"]
    );
}

#[test]
fn a_blockquote_summary_follows_the_h1() {
    assert_eq!(
        failures("# Tool\n\nNo summary.\n"),
        ["3: the H1 must be followed by a blockquote summary '> ...'"]
    );
    assert_eq!(
        failures("# Tool\n>\n"),
        ["2: the H1 must be followed by a blockquote summary '> ...'"]
    );
    assert_eq!(
        failures("# Tool\n"),
        ["1: the H1 must be followed by a blockquote summary '> ...'"]
    );
}

#[test]
fn every_link_has_text() {
    assert_eq!(
        body("- [](README.md)\n- [ ](docs)\n"),
        [
            "5: a link to 'README.md' has no text",
            "6: a link to 'docs' has no text",
        ]
    );
}

#[test]
fn absolute_links_are_well_formed_https() {
    let refused = [
        ("http://duguid.com.au/", "is not an absolute https URL"),
        ("mailto:me@duguid.com.au", "is not an absolute https URL"),
        ("//duguid.com.au/", "is not an absolute https URL"),
        ("https://", "is not a well-formed https URL"),
        ("https://localhost/", "is not a well-formed https URL"),
        (
            "https://user@duguid.com.au/",
            "is not a well-formed https URL",
        ),
        ("https://-bad.com/", "is not a well-formed https URL"),
        ("https://a..com/", "is not a well-formed https URL"),
        ("https://duguid.com.au:/", "is not a well-formed https URL"),
        (
            "https://duguid.com.au:44x/",
            "is not a well-formed https URL",
        ),
        (
            "<https://duguid.com.au/a b>",
            "is not a well-formed https URL",
        ),
        (
            "https://duguid.com.au/a\"b",
            "is not a well-formed https URL",
        ),
    ];
    for (target, reason) in refused {
        let shown = target.trim_matches(['<', '>']);
        assert_eq!(
            body(&format!("[x]({target})\n")),
            [format!("5: '{shown}' {reason}")]
        );
    }
    assert_eq!(body("[x]()\n"), ["5: '' is an empty target"]);
}

#[test]
fn named_paths_resolve_in_the_checkout() {
    assert_eq!(
        body("[x](absent.md)\n"),
        ["5: 'absent.md' is not in the checkout"]
    );
    assert_eq!(
        body("[x](../README.md)\n"),
        ["5: '../README.md' is not a relative path inside the checkout"]
    );
    assert_eq!(
        body("[x](docs\\a.md)\n"),
        ["5: 'docs\\a.md' is not a relative path inside the checkout"]
    );
    assert_eq!(
        body("[x](https://github.com/ryanduguid/tool/blob/main/gone.md#top)\n"),
        ["5: 'https://github.com/ryanduguid/tool/blob/main/gone.md#top' is not in the checkout"]
    );
    // Without --repo no GitHub link names a checkout path.
    let text = format!("{HEAD}[x](https://github.com/ryanduguid/tool/blob/main/gone.md)\n");
    assert_eq!(check(&text, None, Path::new("")), Vec::<String>::new());
    // A repository root or branch link names no path.
    assert_eq!(
        body("[x](https://github.com/ryanduguid/tool/tree/main)\n"),
        Vec::<String>::new()
    );
}

#[test]
fn a_target_appears_once_in_each_section() {
    assert_eq!(
        body("## Docs\n- [a](README.md)\n- [b](README.md)\n## Optional\n- [c](README.md)\n"),
        ["7: duplicate link target 'README.md' in this section (first on line 6)"]
    );
    assert_eq!(
        failures("# Tool\n> See [a](docs) and [b](docs).\n"),
        ["2: duplicate link target 'docs' in this section (first on line 2)"]
    );
}

#[test]
fn each_fact_appears_as_whole_words() {
    let text = "# Tool\n> Version 1.2.3 with 42 functions.\n";
    assert_eq!(
        check_facts(text, "version: 1.2.3\n\nfunctions: 42\n", "f"),
        Vec::<String>::new()
    );
    assert_eq!(
        check_facts(text, "version: 1.2.4\n", "f"),
        ["f:1: version: '1.2.4' does not appear in llms.txt as whole words"]
    );
    assert_eq!(
        check_facts(text, "version 1.2.3\n: 1\nkey:\n", "f"),
        [
            "f:1: expected 'key: value'",
            "f:2: expected 'key: value'",
            "f:3: expected 'key: value'",
        ]
    );
    assert_eq!(
        check_facts(text, "\n \n", "f"),
        ["f: holds no 'key: value' lines"]
    );
}

#[test]
fn reading_is_bounded_and_utf8_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("llms.txt");
    std::fs::write(&path, b"# T\n\xff").unwrap();
    assert_eq!(
        read_text(&path, "llms.txt"),
        Err("llms.txt: not UTF-8 (invalid byte at offset 4)".into())
    );
    std::fs::write(&path, vec![b'a'; usize::try_from(MAX_BYTES).unwrap() + 1]).unwrap();
    assert_eq!(
        read_text(&path, "llms.txt"),
        Err(format!("llms.txt: larger than {MAX_BYTES} bytes"))
    );
    std::fs::write(&path, vec![b'a'; usize::try_from(MAX_BYTES).unwrap()]).unwrap();
    assert!(read_text(&path, "llms.txt").is_ok());
    let missing = read_text(&dir.path().join("absent"), "absent").unwrap_err();
    assert!(missing.starts_with("absent: cannot read: "), "{missing}");
}

#[test]
fn check_checkout_reads_the_checkout_and_the_facts() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("llms.txt"),
        "# T\n> v1 [r](README.md) [g](https://github.com/o/n/blob/main/x.md)\n",
    )
    .unwrap();
    std::fs::write(root.join("README.md"), "").unwrap();
    std::fs::write(root.join("facts"), "version: v2\n").unwrap();
    assert_eq!(check_checkout(root, None, None), Ok(vec![]));
    assert_eq!(
        check_checkout(root, Some(Path::new("facts")), Some("o/n")),
        Ok(vec![
            "llms.txt:2: 'https://github.com/o/n/blob/main/x.md' is not in the checkout".into(),
            "facts:1: version: 'v2' does not appear in llms.txt as whole words".into(),
        ])
    );
    assert_eq!(
        check_checkout(root, Some(Path::new("absent")), None),
        Ok(vec!["absent: not in the checkout".into()])
    );
    assert_eq!(
        check_checkout(&root.join("absent"), None, None),
        Err("llms.txt: not in the checkout".into())
    );
}

#[test]
fn this_repository_s_llms_txt_passes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert_eq!(
        check_checkout(root, None, Some("ryanduguid/release-policy")),
        Ok(vec![])
    );
}

/// Edge cases for the parser, each fed to every rule.
const EDGE_CASES: &[&str] = &[
    "",
    "\n",
    "#",
    "##",
    "# ",
    "[",
    "]",
    "(",
    ")",
    "[](",
    "[x](",
    "[x](<",
    "[x](<>)",
    "[[x](y)",
    "[x]((y)",
    "`[x](y",
    "``",
    "[é](https://é.com/)",
    "[x](https://a.b:99999/)",
    "[x](..)",
    "[x](https://github.com/ryanduguid/tool/blob)",
    "[x](https://github.com/ryanduguid/toolé/)",
    "> [x](#)",
    "```\n",
    "\u{feff}# T",
    "#\t\u{3000}",
    "[x](a:b)",
    "[x](1:b)",
    "[x](?q)",
];

#[test]
fn no_input_panics() {
    for text in EDGE_CASES {
        let _ = failures(text);
        let _ = check_facts(text, text, "f");
    }
    // Deterministic pseudo-random text built from the characters the parser
    // treats specially, plus multi-byte ones.
    let alphabet: Vec<char> = "#>[]()<>`:/\\.?-_ \n\taé€\u{1F600}hpst".chars().collect();
    let root = checkout();
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    for _ in 0..20_000 {
        let text: String = (0..64)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                alphabet[usize::try_from(state % alphabet.len() as u64).unwrap()]
            })
            .collect();
        let _ = check(&text, Some(REPO), root.path());
        let _ = check(&text, None, root.path());
        let _ = check_facts(&text, &text, "f");
    }
}
