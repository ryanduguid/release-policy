// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! The composite gates, ported from the shell functions `scripts/gates.sh`
//! once defined: `run_release_gates`, `run_archive_release_gates` and
//! `write_release_input_outputs`. Each runs
//! the ported gates in the shell's order with the shell's arguments, stops at
//! the first that fails, and writes step outputs only once every gate passed.

use crate::gates::{self, not_option, or_root};
use crate::{Result, common::symlink, gates_github, release::*};
use std::io::Write;
use std::path::Path;

/// An error as the published binary's `python-release` printed it.
fn published(error: String) -> String {
    format!("release-policy: {error}")
}

/// `validate_release_inputs`: the source directory and tag prefix as
/// `python-release validate-inputs` checks them. The shell hands the source
/// directory to that command's parser, which reads a leading `-` as an option.
fn inputs(cwd: &Path, function: &str, source: &str, prefix: &str) -> Result<String> {
    not_option(function, source)?;
    let source = validate_source_directory(cwd, source).map_err(published)?;
    validate_tag_prefix(prefix).map_err(published)?;
    Ok(source)
}

/// `run_release_gates` (`archive` false) or `run_archive_release_gates`, with
/// the shell's 7 arguments: tag, head commit, repository, version parser (or
/// artifact stem), version file, source directory and tag prefix.
pub fn release(cwd: &Path, archive: bool, args: [&str; 7]) -> Result<()> {
    let [tag, head, repo, kind, version_file, source, prefix] = args;
    let function = if archive {
        "run_archive_release_gates"
    } else {
        "run_release_gates"
    };
    let source = inputs(cwd, function, or_root(source), prefix)?;
    gates::tag_format(tag, prefix)?;
    let tagged = parse_release_tag(tag, prefix)?;
    gates::annotated_tag(tag)?;
    gates::tag_commit_matches(tag, head)?;
    gates_github::main_contains(head, repo, &source)?;
    gates::notes_header(&tagged.version_tag, &source)?;
    gates::clean_tree()?;
    gates_github::no_existing_release(tag, repo)?;
    let (stem, version) = identity(
        cwd,
        function,
        archive,
        [kind, version_file, &source, prefix, &tagged.version],
    )?;
    let archive_prefix = archive.then(|| format!("{stem}-{version}/"));
    let outputs = [
        ("tag", tagged.full_tag.as_str()),
        ("version-tag", &tagged.version_tag),
        ("artifact-tag", &tagged.artifact_tag),
        ("source-directory", &source),
        ("tag-prefix", prefix),
        ("version", &version),
        ("stem", &stem),
        ("prefix", archive_prefix.as_deref().unwrap_or_default()),
        ("commit", head),
    ];
    let outputs: Vec<_> = outputs
        .into_iter()
        .filter(|(name, _)| archive || *name != "prefix")
        .collect();
    write_outputs(function, &outputs, false)
}

/// The release's stem and version as the shell derives them after the gates,
/// with its identity checked against the source directory and tag prefix and
/// its version against the tag's.
fn identity(
    cwd: &Path,
    function: &str,
    archive: bool,
    args: [&str; 5],
) -> Result<(String, String)> {
    let [kind, version_file, source, prefix, tag_version] = args;
    let (stem, version, from) = if archive {
        let lines = gates::archive_metadata(cwd, kind, version_file, source)?;
        let (stem, version) = lines.split_once('\n').unwrap();
        gates::component_identity(source, prefix, stem, "artifact-stem")?;
        (stem.to_string(), version.to_string(), version_file)
    } else {
        let (stem, version) = project(function, kind, version_file, source)?;
        let identity = stem.replace('_', "-");
        gates::component_identity(source, prefix, &identity, "distribution identity")?;
        (stem, version, "project metadata")
    };
    if tag_version != version {
        return Err(format!(
            "{function}: tag version {tag_version} != {version} from {from}"
        ));
    }
    Ok((stem, version))
}

/// `derive_name_version`: the wheel stem and version of the project in
/// `source`. The shell hands the version file to `python-release metadata`,
/// whose parser reads a leading `-` as an option.
fn project(function: &str, parser: &str, file: &str, source: &str) -> Result<(String, String)> {
    if file.starts_with('-') {
        return Err(format!("{function}: version-file must not begin with '-'"));
    }
    let metadata = derive_metadata(Path::new(source), parser, file).map_err(published)?;
    let text = |key: &str| metadata[key].as_str().unwrap().to_string();
    Ok((text("stem"), text("version")))
}

/// `write_release_input_outputs`: the validated source directory and tag
/// prefix, and where the source sits under `checkout` and the workspace.
pub fn input_outputs(cwd: &Path, source: &str, prefix: &str, checkout: &str) -> Result<()> {
    const FUNCTION: &str = "write_release_input_outputs";
    let source = inputs(cwd, FUNCTION, source, prefix)?;
    let Ok(workspace) = std::env::var("GITHUB_WORKSPACE") else {
        return Err(format!("{FUNCTION}: GITHUB_WORKSPACE is not set"));
    };
    let root = if source == "." {
        checkout.to_string()
    } else {
        format!("{checkout}/{source}")
    };
    let path = format!("{workspace}/{root}");
    let outputs = [
        ("source-directory", source.as_str()),
        ("tag-prefix", prefix),
        ("source-root", &root),
        ("source-path", &path),
    ];
    write_outputs(FUNCTION, &outputs, true)
}

/// The shell's `echo "<name>=<value>" >> "$GITHUB_OUTPUT"`, one line per
/// output, appended in one write. An unset or empty `GITHUB_OUTPUT` skips the
/// write unless `required`. A value holding a line break, which would add an
/// output line, and a symbolic link are refused.
fn write_outputs(function: &str, outputs: &[(&str, &str)], required: bool) -> Result<()> {
    let refuse = |message: String| Err(format!("{function}: {message}"));
    let path = std::env::var_os("GITHUB_OUTPUT").unwrap_or_default();
    if path.is_empty() {
        if required {
            return refuse("GITHUB_OUTPUT is not set".into());
        }
        return Ok(());
    }
    let mut text = String::new();
    for (name, value) in outputs {
        if value.contains(['\n', '\r']) {
            return refuse(format!("output {name} must not hold a line break"));
        }
        text.push_str(&format!("{name}={value}\n"));
    }
    let path = Path::new(&path);
    if symlink(path) {
        return refuse(format!(
            "GITHUB_OUTPUT {} is a symbolic link",
            path.display()
        ));
    }
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .or_else(|error| {
            refuse(format!(
                "cannot write GITHUB_OUTPUT {}: {error}",
                path.display()
            ))
        })
}
