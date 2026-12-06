// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! The release gates that read only the checkout, ported from the shell
//! functions `scripts/gates.sh` once defined. Each returns what the shell
//! function printed, or the text it wrote to stderr before returning 1. The gates that ask GitHub are in `gates_github`.

use crate::{Result, common::*, py, release::*};
use std::path::Path;
use std::process::{Command, Stdio};

/// `$(git ...)` in the working directory: whether git succeeded and its
/// stdout without trailing newlines. A git that cannot start fails with no
/// output.
fn git_output(args: &[&str], show_errors: bool) -> (bool, String) {
    let (ok, out) = git_bytes(args, show_errors);
    (
        ok,
        String::from_utf8_lossy(&out)
            .trim_end_matches('\n')
            .to_string(),
    )
}

/// [`git_output`] with stdout as git wrote it.
fn git_bytes(args: &[&str], show_errors: bool) -> (bool, Vec<u8>) {
    let stderr = if show_errors {
        Stdio::inherit()
    } else {
        Stdio::null()
    };
    match Command::new("git").args(args).stderr(stderr).output() {
        Ok(out) => (out.status.success(), out.stdout),
        Err(_) => (false, Vec::new()),
    }
}

/// `gate_tag_format`: `tag` is the canonical tag for `prefix`.
pub fn tag_format(tag: &str, prefix: &str) -> Result<()> {
    parse_release_tag(tag, prefix).map(drop).map_err(|error| {
        format!(
            "release-policy: {error}\ngate_tag_format: '{tag}' is not the canonical tag for prefix '{prefix}'"
        )
    })
}

/// `gate_component_identity`: a root release has no prefix; a nested one is
/// named by its directory, its prefix and its release identity alike.
pub fn component_identity(source: &str, prefix: &str, identity: &str, label: &str) -> Result<()> {
    let refuse = |message: String| Err(format!("gate_component_identity: {message}"));
    if source == "." {
        if !prefix.is_empty() {
            return refuse("root releases require an empty tag-prefix".into());
        }
        return Ok(());
    }
    let directory = source.rsplit('/').next().unwrap();
    if prefix.is_empty() {
        return refuse("nested releases require a tag-prefix".into());
    }
    if directory != prefix {
        return refuse(format!(
            "directory identity '{directory}' != tag-prefix '{prefix}'"
        ));
    }
    if identity != prefix {
        return refuse(format!("{label} '{identity}' != tag-prefix '{prefix}'"));
    }
    Ok(())
}

/// `gate_annotated_tag`: `refs/tags/<tag>` is a tag object.
pub fn annotated_tag(tag: &str) -> Result<()> {
    if git_output(&["cat-file", "-t", &format!("refs/tags/{tag}")], false).1 != "tag" {
        return Err(format!(
            "gate_annotated_tag: '{tag}' is not an annotated tag object"
        ));
    }
    Ok(())
}

/// `gate_tag_commit_matches`, as the release gates call it: git's own error
/// passes through, and a failed git fails the gate even where its output
/// equals `expected`.
pub fn tag_commit_matches(tag: &str, expected: &str) -> Result<()> {
    let (resolved, actual) =
        git_output(&["rev-parse", &format!("refs/tags/{tag}^{{commit}}")], true);
    if !resolved || actual != expected {
        return Err(format!(
            "gate_tag_commit_matches: tag commit {actual} != expected {expected}"
        ));
    }
    Ok(())
}

/// The shell's `${source:-.}`: an empty source directory is the root.
pub(crate) fn or_root(source: &str) -> &str {
    if source.is_empty() { "." } else { source }
}

/// The shell hands a source directory to sed or to `python-release`, which
/// read a leading `-` as an option and fail.
pub(crate) fn not_option(function: &str, source: &str) -> Result<()> {
    if source.starts_with('-') {
        return Err(format!(
            "{function}: source-directory must not begin with '-'"
        ));
    }
    Ok(())
}

/// `gate_notes_header`: the first line of `<source>/RELEASE_NOTES.md` is
/// `# <version_tag>`.
pub fn notes_header(version_tag: &str, source: &str) -> Result<()> {
    let notes = format!("{}/RELEASE_NOTES.md", or_root(source));
    if !Path::new(&notes).is_file() {
        return Err("gate_notes_header: RELEASE_NOTES.md missing".into());
    }
    not_option("gate_notes_header", source)?;
    let raw = std::fs::read(&notes).unwrap_or_default();
    let first = raw.split(|&b| b == b'\n').next().unwrap();
    if first != format!("# {version_tag}").as_bytes() {
        let first = String::from_utf8_lossy(first);
        return Err(format!(
            "gate_notes_header: first line '{first}' != '# {version_tag}'"
        ));
    }
    Ok(())
}

/// `gate_clean_tree`: no tracked file differs from HEAD.
pub fn clean_tree() -> Result<()> {
    match git_output(&["status", "--porcelain", "--untracked-files=no"], true) {
        (false, _) => Err("gate_clean_tree: could not read the working tree status".into()),
        (true, changes) if !changes.is_empty() => {
            Err("gate_clean_tree: working tree has tracked modifications".into())
        }
        _ => Ok(()),
    }
}

/// `derive_archive_metadata`: the artifact stem and the one canonical
/// `MAJOR.MINOR.PATCH` line of a version file inside the source directory,
/// one per line.
pub fn archive_metadata(
    root: &Path,
    stem: &str,
    version_file: &str,
    source: &str,
) -> Result<String> {
    let refuse = |message: &str| Err(format!("derive_archive_metadata: {message}"));
    not_option("derive_archive_metadata", source)?;
    let source = validate_source_directory(root, or_root(source))
        .map_err(|error| format!("release-policy: {error}"))?;
    if !full("[a-z0-9]+(?:-[a-z0-9]+)*", stem) {
        return refuse("artifact-stem must be lower-case and hyphenated");
    }
    if version_file.contains('\\') {
        return refuse("version-file must use a safe relative POSIX path");
    }
    let Ok(relative) = safe_relative_path(version_file) else {
        return refuse("version-file must be a safe relative path");
    };
    let root = py::resolve(&root.join(source));
    let candidate = py::resolve(&root.join(relative));
    if candidate == root || !candidate.starts_with(&root) || !candidate.is_file() {
        return refuse("version-file is missing, outside the checkout, or not a file");
    }
    let Ok(text) = String::from_utf8(read_bytes(&candidate)?) else {
        return refuse("version-file must be UTF-8");
    };
    if text.starts_with('\u{feff}') {
        return refuse("version-file must not contain a BOM");
    }
    let line = text.strip_suffix('\n').map_or(text.as_str(), |rest| {
        rest.strip_suffix('\r').unwrap_or(rest)
    });
    if !full(SEMVER, line) {
        return refuse("version-file must contain one canonical MAJOR.MINOR.PATCH line");
    }
    Ok(format!("{stem}\n{line}"))
}

/// `$(git ls-tree [-r] -z --full-tree <commit> -- <directory>/ | tr '\n\0' '/\n')`
/// as lines, with git's errors shown; `None` where git fails. The shell hands
/// the commit to git before `--`, which reads a leading `-` as an option and
/// fails.
fn ls_tree(commit: &str, recursive: bool, directory: &str) -> Option<Vec<Vec<u8>>> {
    if commit.starts_with('-') {
        return None;
    }
    let path = format!("{directory}/");
    let mut args = vec!["ls-tree", "-z", "--full-tree", commit, "--", &path];
    if recursive {
        args.insert(1, "-r");
    }
    let (ok, out) = git_bytes(&args, true);
    ok.then(|| {
        out.split(|&b| b == 0)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                entry
                    .iter()
                    .map(|&b| if b == b'\n' { b'/' } else { b })
                    .collect()
            })
            .collect()
    })
}

/// `cut -f2-`: an entry's path.
fn entry_path(entry: &[u8]) -> &[u8] {
    entry
        .iter()
        .position(|&b| b == b'\t')
        .map_or(entry, |tab| &entry[tab + 1..])
}

/// `is_safe_skill_path`: a relative path of plain segments, none `.` or `..`.
fn safe_skill_path(path: &[u8]) -> bool {
    path.split(|&b| b == b'/').all(|segment| {
        !segment.is_empty()
            && segment != b"."
            && segment != b".."
            && segment
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    })
}

/// `grep -i '\(^\|/\)skill\.md$'` on one path, as GNU grep matches it in a
/// UTF-8 locale: ASCII letters in either case, `ſ` (U+017F) for `s` and `ı`
/// (U+0131) for `i`, and no other character.
fn names_skill_md(path: &[u8]) -> bool {
    let path = String::from_utf8_lossy(path);
    let fold = |c: char| match c {
        'ſ' => 's',
        'ı' => 'i',
        c => c.to_ascii_lowercase(),
    };
    path.rsplit('/')
        .next()
        .unwrap()
        .chars()
        .map(fold)
        .eq("skill.md".chars())
}

/// `validate_skill_archives`: each line of `list` names a tracked skill
/// directory, inside `source`, that ships as its own upload ZIP. Each
/// directory is written to `out` once checked, as the shell prints it before
/// reading the next line.
pub fn validate_skill_archives(
    commit: &str,
    source: &str,
    list: &[u8],
    out: &mut String,
) -> Result<()> {
    let refuse = |message: String| Err(format!("validate_skill_archives: {message}"));
    let mut seen = Vec::new();
    for line in list.split(|&b| b == b'\n') {
        let directory = line.strip_suffix(b"\r").unwrap_or(line);
        if directory.is_empty() {
            continue;
        }
        if !safe_skill_path(directory) {
            let shown = String::from_utf8_lossy(directory);
            return refuse(format!("'{shown}' is not a safe relative path"));
        }
        // A safe path is ASCII.
        let directory = std::str::from_utf8(directory).unwrap();
        if source != "." && !directory.starts_with(&format!("{source}/")) {
            return refuse(format!("{directory} is outside {source}"));
        }
        let name = directory.rsplit('/').next().unwrap();
        if !full("[a-z0-9][a-z0-9-]*", name) {
            return refuse(format!("'{name}' is not a lower-case hyphenated name"));
        }
        if seen.contains(&name) {
            return refuse(format!("'{name}' is listed twice"));
        }
        seen.push(name);
        skill_tree(commit, directory)
            .map_err(|message| format!("validate_skill_archives: {directory} {message}"))?;
        out.push_str(directory);
        out.push('\n');
    }
    Ok(())
}

/// The checks of `validate_skill_archives` on what `directory` holds at
/// `commit`: what the message says after the directory where one fails.
fn skill_tree(commit: &str, directory: &str) -> Result<()> {
    let Some(entries) = ls_tree(commit, true, directory).filter(|e| !e.is_empty()) else {
        return Err(format!("has no tracked files at {commit}"));
    };
    if entries
        .iter()
        .any(|entry| !entry.starts_with(b"100644 blob "))
    {
        return Err("holds an executable, link or submodule".into());
    }
    let paths: Vec<&[u8]> = entries.iter().map(|entry| entry_path(entry)).collect();
    if paths
        .iter()
        .any(|path| *path == b".gitattributes" || path.ends_with(b"/.gitattributes"))
    {
        return Err("holds a .gitattributes file".into());
    }
    // The shell's grep reads a hyphen-led directory as options and fails.
    let top = format!("{directory}/SKILL.md");
    if paths.iter().filter(|path| names_skill_md(path)).count() != 1
        || directory.starts_with('-')
        || !paths.contains(&top.as_bytes())
    {
        return Err("needs exactly one SKILL.md, at its top".into());
    }
    Ok(())
}

/// `expand_skill_archives`: a list of one `<parent>/*` line stands for each
/// directory directly inside that tracked parent, in byte order, each then
/// held to [`validate_skill_archives`]; any other list goes there unchanged.
pub fn skill_archives(commit: &str, source: &str, list: &str, out: &mut String) -> Result<()> {
    let refuse = |message: String| Err(format!("expand_skill_archives: {message}"));
    let lines: Vec<&str> = list
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .filter(|line| !line.is_empty())
        .collect();
    let Some(parent) = lines.iter().rev().find_map(|line| line.strip_suffix("/*")) else {
        return validate_skill_archives(commit, source, list.as_bytes(), out);
    };
    if lines.len() != 1 {
        return refuse(format!(
            "a parent line ({parent}/*) must be the only skill-archives line"
        ));
    }
    if !safe_skill_path(parent.as_bytes()) {
        return refuse(format!("'{parent}' is not a safe relative path"));
    }
    let entries = ls_tree(commit, false, parent).unwrap_or_default();
    if entries
        .iter()
        .any(|entry| entry.starts_with(b"120000 ") || entry.starts_with(b"160000 "))
    {
        return refuse(format!("{parent} holds a symbolic link or submodule"));
    }
    let mut directories: Vec<&[u8]> = entries
        .iter()
        .filter(|entry| entry.starts_with(b"040000 tree "))
        .map(|entry| entry_path(entry))
        .collect();
    if directories.is_empty() {
        return refuse(format!("{parent} has no skill directories at {commit}"));
    }
    directories.sort();
    validate_skill_archives(commit, source, &directories.join(&b'\n'), out)
}
