// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Each release gate in the workflows is a direct call to the verified binary.
//!
//! Replaces `tests/test_gate_calls.py`.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

use regex::Regex;

const SOURCE_DIRECTORY_INPUTS: &str = r#"release-inputs "$SOURCE_DIRECTORY" "$TAG_PREFIX""#;
const PYTHON_RELEASE: &str = concat!(
    r#"release "$GITHUB_REF_NAME" "$GITHUB_SHA" "$GITHUB_REPOSITORY""#,
    r#" "$VERSION_PARSER" "$VERSION_FILE" "$SOURCE_DIRECTORY" "$TAG_PREFIX""#,
);

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn sources() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for (dir, ext) in [(".github/workflows", "yml"), ("scripts", "sh")] {
        let mut group: Vec<PathBuf> = fs::read_dir(root().join(dir))
            .expect(dir)
            .map(|e| e.expect("entry").path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some(ext))
            .collect();
        group.sort();
        out.extend(group);
    }
    out
}

fn binary_release_calls() -> Vec<String> {
    vec![
        r#"main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY""#.to_owned(),
        format!("{SOURCE_DIRECTORY_INPUTS} consumer"),
        r#"archive-metadata "$ARTIFACT_STEM" VERSION "$SOURCE_DIRECTORY""#.to_owned(),
        format!("{SOURCE_DIRECTORY_INPUTS} consumer"),
        r#"archive-metadata "$ARTIFACT_STEM" VERSION "$SOURCE_DIRECTORY""#.to_owned(),
        format!("{SOURCE_DIRECTORY_INPUTS} consumer"),
        concat!(
            r#"archive-release "$GITHUB_REF_NAME" "$GITHUB_SHA" "$GITHUB_REPOSITORY""#,
            r#" "$ARTIFACT_STEM" VERSION "$SOURCE_DIRECTORY" "$TAG_PREFIX""#,
        )
        .to_owned(),
        r#"main-contains "$EXPECTED_COMMIT" "$GITHUB_REPOSITORY" "$SOURCE_DIRECTORY""#.to_owned(),
        r#"no-existing-release "$TAG" "$GITHUB_REPOSITORY""#.to_owned(),
        format!("{SOURCE_DIRECTORY_INPUTS} consumer"),
        r#"archive-metadata "$ARTIFACT_STEM" VERSION "$SOURCE_DIRECTORY""#.to_owned(),
        format!("{SOURCE_DIRECTORY_INPUTS} consumer"),
        r#"main-contains "$GITHUB_SHA" "$GITHUB_REPOSITORY" "$source_directory""#.to_owned(),
        "clean-tree".to_owned(),
        r#"archive-metadata "$ARTIFACT_STEM" VERSION "$source_directory""#.to_owned(),
        r#"notes-header "v$version" "$source_directory""#.to_owned(),
        r#"component-identity "$source_directory" "$tag_prefix" "$stem" "artifact-stem""#
            .to_owned(),
    ]
}

fn python_release_calls() -> Vec<String> {
    let mut calls = vec![r#"main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY""#.to_owned()];
    for _ in 0..3 {
        calls.extend([
            format!("{SOURCE_DIRECTORY_INPUTS} source"),
            r#"main-contains "$GITHUB_SHA" "$GITHUB_REPOSITORY" "$source_directory""#.to_owned(),
            "clean-tree".to_owned(),
            r#"notes-header "v$version" "$source_directory""#.to_owned(),
            r#"component-identity "$source_directory" "$tag_prefix" "$identity" "distribution identity""#.to_owned(),
            PYTHON_RELEASE.to_owned(),
        ]);
    }
    calls.extend([
        format!("{SOURCE_DIRECTORY_INPUTS} source"),
        concat!(
            r#"main-contains "$expected_commit" "$GITHUB_REPOSITORY""#,
            r#" "${{ needs.candidate.outputs.source-directory }}""#,
        )
        .to_owned(),
        r#"no-existing-release "$tag" "$GITHUB_REPOSITORY""#.to_owned(),
    ]);
    calls
}

fn expected_calls() -> BTreeMap<&'static str, Vec<String>> {
    BTreeMap::from([
        (
            ".github/workflows/publish-archives.yml",
            vec![
                format!("{SOURCE_DIRECTORY_INPUTS} consumer"),
                concat!(
                    r#"archive-release "$GITHUB_REF_NAME" "$GITHUB_SHA" "$GITHUB_REPOSITORY""#,
                    r#" "$ARTIFACT_STEM" "$VERSION_FILE" "$SOURCE_DIRECTORY" "$TAG_PREFIX""#,
                )
                .to_owned(),
                concat!(
                    r#"skill-archives "$commit" "${{ steps.inputs.outputs.source-directory }}""#,
                    r#" "$SKILL_ARCHIVES""#,
                )
                .to_owned(),
                concat!(
                    r#"main-contains "$expected_commit" "$GITHUB_REPOSITORY""#,
                    r#" "${{ steps.release.outputs.source-directory }}""#,
                )
                .to_owned(),
                r#"no-existing-release "$tag" "$GITHUB_REPOSITORY""#.to_owned(),
            ],
        ),
        (
            ".github/workflows/release-archive.yml",
            vec![
                r#"main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY""#.to_owned(),
                format!("{SOURCE_DIRECTORY_INPUTS} consumer"),
                format!("{SOURCE_DIRECTORY_INPUTS} consumer"),
                r#"main-contains "$GITHUB_SHA" "$GITHUB_REPOSITORY" "$source_directory""#
                    .to_owned(),
                "clean-tree".to_owned(),
                r#"archive-metadata "$ARTIFACT_STEM" VERSION "$source_directory""#.to_owned(),
                r#"notes-header "v$version" "$source_directory""#.to_owned(),
                r#"component-identity "$source_directory" "$tag_prefix" "$stem" "artifact-stem""#
                    .to_owned(),
            ],
        ),
        (
            ".github/workflows/release-binary.yml",
            binary_release_calls(),
        ),
        (
            ".github/workflows/release-binary-preflight.yml",
            binary_release_calls()[1..3].to_vec(),
        ),
        (
            ".github/workflows/release-python.yml",
            python_release_calls(),
        ),
        (
            ".github/workflows/release-skills.yml",
            vec![r#"main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY""#.to_owned()],
        ),
    ])
}

fn commands(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if pending.is_empty() && line.starts_with('#') {
            continue;
        }
        if let Some(stripped) = line.strip_suffix('\\') {
            pending.push_str(stripped);
            continue;
        }
        pending.push_str(line);
        found.push(std::mem::take(&mut pending));
    }
    found
}

fn shlex_non_posix_words(input: &str) -> Vec<String> {
    let bytes = input.as_bytes();
    let mut words = Vec::new();
    let mut i = 0;
    let is_punct = |b: u8| matches!(b, b'|' | b'&' | b';' | b'(' | b')' | b'<' | b'>');
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'#' {
            break;
        }
        if is_punct(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_punct(bytes[i]) {
                i += 1;
            }
            words.push(input[start..i].to_owned());
            continue;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !is_punct(bytes[i]) {
            if matches!(bytes[i], b'"' | b'\'') {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                i += 1;
            }
        }
        words.push(input[start..i].to_owned());
    }
    words
}

fn gate_calls(text: &str) -> Vec<String> {
    let gate_word = Regex::new(r"\bgates [a-z]").expect("re");
    let form =
        Regex::new(r#"^(skills="\$\()?"\$rp" gates (.*?)(\)"| \| tr -d '\\r')?$"#).expect("re");
    let shell_op = Regex::new(r"^[|&;()<>]+$").expect("re");
    let mut found = Vec::new();
    for line in commands(text) {
        if !gate_word.is_match(&line) {
            continue;
        }
        let words = match form.captures(&line) {
            Some(cap)
                if cap.get(1).is_some() == (cap.get(3).map(|m| m.as_str()) == Some(")\"")) =>
            {
                shlex_non_posix_words(&cap[2])
            }
            _ => Vec::new(),
        };
        if words.is_empty() || words.iter().any(|w| shell_op.is_match(w)) {
            found.push(format!("not gating: {line}"));
        } else {
            found.push(words.join(" "));
        }
    }
    found
}

fn steps(text: &str) -> Vec<&str> {
    let boundary = Regex::new(r"(?m)^[ \t]*- name:|^[a-z_]+\(\) \{$").expect("re");
    let mut starts: Vec<usize> = boundary.find_iter(text).map(|m| m.start()).collect();
    starts.push(text.len());
    starts.windows(2).map(|w| &text[w[0]..w[1]]).collect()
}

fn read_unix(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("reading {}: {err}", path.display()))
        .replace("\r\n", "\n")
}

#[test]
fn every_gate_call_is_pinned_and_exists() {
    let src = read_unix(&root().join("src/cli_gates.rs"));
    let table = src
        .split_once("const GATES")
        .expect("GATES table start")
        .1
        .split_once("];")
        .expect("GATES table end")
        .0;
    let known: BTreeSet<String> = Regex::new(r#"\("([a-z-]+)", \d+, \d+\)"#)
        .expect("valid gate entry regex")
        .captures_iter(table)
        .map(|c| c[1].to_owned())
        .collect();
    let expected = expected_calls();
    for path in sources() {
        let rel = path
            .strip_prefix(root())
            .expect("source path inside repo")
            .to_string_lossy()
            .replace('\\', "/");
        let found = gate_calls(&read_unix(&path));
        let want = expected.get(rel.as_str()).cloned().unwrap_or_default();
        assert_eq!(found, want, "{rel}");
        for call in &found {
            let cmd = call.split_whitespace().next().unwrap_or("");
            assert!(known.contains(cmd), "{rel}: unknown gate {cmd}");
        }
    }
}

#[test]
fn hidden_swallowed_or_changed_call_does_not_count() {
    let call = r#""$rp" gates main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY""#;
    let pinned = vec![r#"main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY""#.to_owned()];
    assert_eq!(gate_calls(&format!("  run: |\n    {call}\n")), pinned);
    assert_eq!(gate_calls(&format!("{call} # the main gate\n")), pinned);
    for text in [
        format!("# {call}\n"),
        format!("{call} || true\n"),
        format!("{call} ||\n  true\n"),
        format!("{call} \\\n  || true\n"),
        format!("{call} && echo passed\n"),
        format!("{call}; echo done\n"),
        format!("{call} | cat\n"),
        format!("{call} &\n"),
        format!("if {call}; then :; fi\n"),
        format!("! {call}\n"),
        format!("{call} \"$GITHUB_REF\"\n"),
        format!("{}\n", call.replace("$GITHUB_SHA", "$GITHUB_REF")),
        format!("{}\n", call.replace("\"$rp\"", "release-policy")),
    ] {
        assert_ne!(gate_calls(&text), pinned, "{text}");
    }
}

#[test]
fn each_call_runs_the_verified_binary() {
    let order = [
        "unset RELEASE_POLICY_BIN",
        "policy/scripts/gates.sh",
        r#"rp="$(release_policy_bin)""#,
        r#""$rp" gates "#,
    ];
    for path in expected_calls().keys() {
        let text = read_unix(&root().join(path));
        for block in steps(&text) {
            if !block.contains(r#""$rp" gates "#) {
                continue;
            }
            let positions: Vec<usize> = order
                .iter()
                .map(|marker| {
                    block
                        .find(marker)
                        .unwrap_or_else(|| panic!("{path}: missing {marker}"))
                })
                .collect();
            let mut sorted = positions.clone();
            sorted.sort();
            assert_eq!(positions, sorted, "{path}");
        }
    }
}

#[test]
fn printed_metadata_drops_windows_carriage_returns() {
    let text = read_unix(&root().join(".github/workflows/release-binary.yml"));
    let calls: Vec<String> = commands(&text)
        .into_iter()
        .filter(|line| line.contains("gates archive-metadata "))
        .collect();
    assert_eq!(calls.len(), 4);
    for call in calls {
        assert!(call.ends_with(" | tr -d '\\r'"), "{call}");
    }
}

#[test]
fn no_caller_uses_a_removed_gate_function() {
    let removed = Regex::new(concat!(
        r"\b(?:gate_(?:tag_format|component_identity|annotated_tag|tag_commit_matches",
        r"|notes_header|clean_tree|main_matches|main_contains|no_existing_release)",
        r"|write_release_input_outputs|run_release_gates|run_archive_release_gates",
        r"|derive_archive_metadata|derive_name_version|derive_release_tag",
        r"|validate_skill_archives|expand_skill_archives|is_safe_skill_path",
        r"|_release_policy_gates)\b",
    ))
    .expect("valid removed gate regex");
    for path in sources() {
        let text = read_unix(&path);
        assert!(!removed.is_match(&text), "{}", path.display());
    }
}
