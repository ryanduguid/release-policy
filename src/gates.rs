// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! The release gates of `scripts/gates.sh` that read only the checkout. Each
//! returns what the shell function prints, or the text it writes to stderr
//! before returning 1. The gates that ask GitHub stay in the shell for now.

use crate::{Result, common::*, py, release::*};
use std::path::Path;
use std::process::{Command, Stdio};

/// `$(git ...)` in the working directory: whether git succeeded and its
/// stdout without trailing newlines. A git that cannot start fails with no
/// output.
fn git_output(args: &[&str], show_errors: bool) -> (bool, String) {
    let stderr = if show_errors {
        Stdio::inherit()
    } else {
        Stdio::null()
    };
    match Command::new("git").args(args).stderr(stderr).output() {
        Ok(out) => (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout)
                .trim_end_matches('\n')
                .to_string(),
        ),
        Err(_) => (false, String::new()),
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
fn or_root(source: &str) -> &str {
    if source.is_empty() { "." } else { source }
}

/// The shell hands a source directory to sed or to `python-release`, which
/// read a leading `-` as an option and fail.
fn not_option(function: &str, source: &str) -> Result<()> {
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
