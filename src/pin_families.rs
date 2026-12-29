// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Name the pin families a release-policy change moves, so consumers re-pin only those.
//!
//! Consumers pin a reusable workflow by commit. A family is that workflow and every file
//! it executes, found by following references from it: the workflows it calls, the
//! composite action it uses, and the scripts it names, directly or through the scripts it
//! sources and runs. A family whose files are identical at both commits keeps its pin, so an
//! attribution-only change moves the attribution pins and leaves every release caller alone,
//! and a change outside these families moves nothing. Comment lines are skipped, so a workflow
//! that only mentions another does not tie their pins together; a name in other prose, such
//! as a docstring, still counts, which errs towards one re-pin too many rather than one missed.

use crate::{Result, common::git, git_revision::resolve_commit, py};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const FAMILIES: [(&str, &str); 8] = [
    ("release-python", ".github/workflows/release-python.yml"),
    ("release-archive", ".github/workflows/release-archive.yml"),
    ("release-binary", ".github/workflows/release-binary.yml"),
    ("release-skills", ".github/workflows/release-skills.yml"),
    ("verify-skills", ".github/workflows/verify-skills.yml"),
    ("attribution", ".github/workflows/attribution-policy.yml"),
    (
        "virustotal-release",
        ".github/workflows/virustotal-release.yml",
    ),
    ("docs-policy", ".github/workflows/docs-policy.yml"),
];

pub const USAGE: &str = "Usage: release-policy pin-families OLD_COMMIT NEW_COMMIT";

/// The git command runner, injected so tests can observe every call.
pub type Git<'a> = dyn FnMut(&[&str]) -> Result<String> + 'a;

/// The references one file's text makes, found with the script's patterns and
/// Python's `\w`, `\s` and `\b`: workflow paths, action paths, script names
/// and imported module names.
pub fn scan(text: &str) -> [Vec<String>; 4] {
    static PATTERNS: std::sync::LazyLock<[fancy_regex::Regex; 4]> =
        std::sync::LazyLock::new(|| {
            let w = &py::W[1..py::W.len() - 1];
            let s = &*py::S;
            let b = py::word_boundary();
            [
                format!(r"\.github/workflows/[{w}.-]+\.yml"),
                format!(r"\.github/actions/[{w}.-]+"),
                format!(r"{b}[{w}-]+\.(?:py|sh){b}"),
                format!(r"(?m)^{s}*(?:from|import){s}+([{w}]+){b}"),
            ]
            .map(|p| fancy_regex::Regex::new(&p).unwrap())
        });
    let found = |pattern: &fancy_regex::Regex, group: usize| {
        pattern
            .captures_iter(text)
            .filter_map(|c| c.ok().map(|c| c[group].to_owned()))
            .collect::<Vec<_>>()
    };
    [
        found(&PATTERNS[0], 0),
        found(&PATTERNS[1], 0),
        found(&PATTERNS[2], 0),
        found(&PATTERNS[3], 1),
    ]
}

/// Root-level requirements lockfiles referenced by a workflow or script.
fn scan_requirements(text: &str) -> Vec<String> {
    static PATTERN: std::sync::LazyLock<fancy_regex::Regex> = std::sync::LazyLock::new(|| {
        let w = &py::W[1..py::W.len() - 1];
        let b = py::word_boundary();
        fancy_regex::Regex::new(&format!(r"{b}requirements-[{w}.-]+\.txt{b}")).unwrap()
    });
    PATTERN
        .captures_iter(text)
        .filter_map(|c| c.ok().map(|c| c[0].to_owned()))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TreeEntry {
    mode: String,
    kind: String,
    oid: String,
}

struct Tree {
    entries: BTreeMap<String, TreeEntry>,
    scripts: BTreeMap<String, String>,
}

fn parse_tree(listing: &str) -> Result<Tree> {
    let mut entries = BTreeMap::new();
    for record in listing.split_terminator('\0') {
        let Some((meta, path)) = record.split_once('\t') else {
            return Err(format!("unexpected git ls-tree line: {record}"));
        };
        let mut parts = meta.split_ascii_whitespace();
        let (Some(mode), Some(kind), Some(oid), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!("unexpected git ls-tree metadata: {meta}"));
        };
        entries.insert(
            path.to_owned(),
            TreeEntry {
                mode: mode.to_owned(),
                kind: kind.to_owned(),
                oid: oid.to_owned(),
            },
        );
    }
    let scripts = entries
        .keys()
        .filter(|p| p.starts_with("scripts/"))
        .map(|p| {
            let name = p
                .rsplit('/')
                .next()
                .expect("scripts/ prefix contains slash");
            (name.to_owned(), p.clone())
        })
        .collect();
    Ok(Tree { entries, scripts })
}

fn ensure_blob(entry: &TreeEntry, commit: &str, path: &str) -> Result<()> {
    if entry.kind != "blob" {
        return Err(format!(
            "expected blob for '{commit}:{path}', got {}",
            entry.kind
        ));
    }
    Ok(())
}

fn read_cached_blob(
    cache: &mut BTreeMap<String, String>,
    meta: &TreeEntry,
    commit: &str,
    path: &str,
    git: &mut Git,
) -> Result<String> {
    ensure_blob(meta, commit, path)?;
    if let Some(text) = cache.get(&meta.oid) {
        return Ok(text.clone());
    }
    let text = git(&["show", &format!("{commit}:{path}")])?;
    cache.insert(meta.oid.clone(), text.clone());
    Ok(text)
}

fn enqueue_references(path: &str, raw: &str, tree: &Tree, queue: &mut Vec<String>) {
    let text = py::splitlines(raw)
        .into_iter()
        .filter(|line| !line.trim_start_matches(py::is_space).starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    let [workflows, actions, names, imports] = scan(&text);
    queue.extend(workflows);
    for action in actions {
        let prefix = format!("{action}/");
        queue.extend(
            tree.entries
                .keys()
                .filter(|p| p.starts_with(&prefix))
                .cloned(),
        );
    }
    for name in names {
        if let Some(script) = tree.scripts.get(&name) {
            queue.push(script.clone());
        }
    }
    for req in scan_requirements(&text) {
        if tree.entries.contains_key(&req) {
            queue.push(req);
        }
    }
    if path.ends_with(".py") {
        for module in imports {
            if let Some(script) = tree.scripts.get(&format!("{module}.py")) {
                queue.push(script.clone());
            }
        }
    }
}

fn inputs_from_tree(
    entry: &str,
    commit: &str,
    tree: &Tree,
    cache: &mut BTreeMap<String, String>,
    git: &mut Git,
) -> Result<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    let mut queue = vec![entry.to_owned()];
    while let Some(path) = queue.pop() {
        let Some(meta) = tree.entries.get(&path) else {
            continue;
        };
        if !found.insert(path.clone()) {
            continue;
        }
        let raw = read_cached_blob(cache, meta, commit, &path, git)?;
        enqueue_references(&path, &raw, tree, &mut queue);
    }
    Ok(found)
}

/// Every file the family rooted at `entry` executes at `commit`.
pub fn inputs(entry: &str, commit: &str, root: &Path) -> Result<BTreeSet<String>> {
    let commit = resolve_commit(root, commit)?;
    let mut run = |args: &[&str]| git(root, args);
    let tree = parse_tree(&run(&["ls-tree", "-r", "-z", &commit])?)?;
    let mut cache = BTreeMap::new();
    inputs_from_tree(entry, &commit, &tree, &mut cache, &mut run)
}

/// For each family, the files it executes that differ between the 2 commits.
pub fn changed(old: &str, new: &str, root: &Path) -> Result<Vec<(String, Vec<String>)>> {
    changed_with(old, new, root, &mut |args| git(root, args))
}

/// `changed`, with the git runner supplied.
pub fn changed_with(
    old: &str,
    new: &str,
    root: &Path,
    git: &mut Git,
) -> Result<Vec<(String, Vec<String>)>> {
    let old = resolve_commit(root, old)?;
    let new = resolve_commit(root, new)?;
    let old_tree = parse_tree(&git(&["ls-tree", "-r", "-z", &old])?)?;
    let new_tree = if old == new {
        None
    } else {
        Some(parse_tree(&git(&["ls-tree", "-r", "-z", &new])?)?)
    };
    let mut cache = BTreeMap::new();
    let mut result = Vec::with_capacity(FAMILIES.len());
    let after = new_tree.as_ref().unwrap_or(&old_tree);
    for (family, entry) in FAMILIES {
        let mut paths = inputs_from_tree(entry, &old, &old_tree, &mut cache, git)?;
        if old != new {
            paths.extend(inputs_from_tree(entry, &new, after, &mut cache, git)?);
        }
        let changed = if old == new {
            Vec::new()
        } else {
            paths
                .into_iter()
                .filter(|path| old_tree.entries.get(path) != after.entries.get(path))
                .collect()
        };
        result.push((family.to_owned(), changed));
    }
    Ok(result)
}

/// One verdict line per family.
pub fn report(families: &[(String, Vec<String>)]) -> String {
    families
        .iter()
        .map(|(family, paths)| {
            if paths.is_empty() {
                format!("{family}: keep the pin\n")
            } else {
                format!("{family}: re-pin ({})\n", paths.join(", "))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tree_extracts_entries_and_rejects_malformed_lines() {
        let tree = parse_tree(
            "100644 blob aaa\t.github/workflows/a.yml\x00100755 blob bbb\tscripts/run.sh\0\
             100644 blob ccc\tscripts/a b\tc.py\0",
        )
        .expect("valid NUL-delimited ls-tree output");
        assert_eq!(tree.entries.len(), 3);
        assert_eq!(tree.entries["scripts/run.sh"].mode, "100755");
        assert_eq!(tree.entries["scripts/run.sh"].oid, "bbb");
        assert_eq!(tree.scripts["run.sh"], "scripts/run.sh");
        assert_eq!(tree.scripts["a b\tc.py"], "scripts/a b\tc.py");
        assert!(parse_tree("").expect("empty tree").entries.is_empty());
        assert!(parse_tree("no-tab-here\0").is_err());
        assert!(parse_tree("100644 blob\tscripts/run.sh\0").is_err());
    }

    #[test]
    fn ensure_blob_rejects_non_blob_entries() {
        let gitlink = TreeEntry {
            mode: "160000".to_owned(),
            kind: "commit".to_owned(),
            oid: "deadbeef".to_owned(),
        };
        let err = ensure_blob(&gitlink, "abc", "sub").unwrap_err();
        assert!(err.contains("expected blob for 'abc:sub', got commit"));
    }
}
