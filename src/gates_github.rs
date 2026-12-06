// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! The release gates that ask GitHub, ported from the shell functions
//! `scripts/gates.sh` once defined. Each calls `gh` (or `$GH`) with the
//! shell's arguments, so gh reads the token and handles the transport as it
//! did for the shell; anything but a clean answer fails.

use crate::{Result, common::*};
use serde_json::Value;
use std::process::{Command, Stdio};

const API_VERSION: &str = "X-GitHub-Api-Version: 2026-03-10";

/// The change statuses GitHub documents for a compared file.
const STATUSES: [&str; 7] = [
    "added",
    "removed",
    "modified",
    "renamed",
    "copied",
    "changed",
    "unchanged",
];

/// `$("$GH" api <args>)`: gh's stdout without trailing newlines, or `None`
/// where gh fails or cannot start. gh's own errors pass through.
fn gh_api(args: &[&str]) -> Option<String> {
    let gh = std::env::var_os("GH")
        .filter(|gh| !gh.is_empty())
        .unwrap_or_else(|| "gh".into());
    let out = match Command::new(&gh)
        .arg("api")
        .args(args)
        .stderr(Stdio::inherit())
        .output()
    {
        Ok(out) => out,
        Err(error) => {
            print(
                &format!("release-policy: {}: {error}\n", gh.to_string_lossy()),
                true,
            );
            return None;
        }
    };
    out.status.success().then(|| {
        String::from_utf8_lossy(&out.stdout)
            .trim_end_matches('\n')
            .to_string()
    })
}

/// The shell hands GitHub any repository; one that is not `owner/name` could
/// point the call at another path.
fn owner_name(function: &str, repo: &str) -> Result<()> {
    if !full(REPOSITORY, repo) || repo.split('/').any(|part| part == "." || part == "..") {
        return Err(format!("{function}: '{repo}' is not owner/name"));
    }
    Ok(())
}

/// The shell's full-commit check, then [`owner_name`].
fn checked(function: &str, expected: &str, repo: &str) -> Result<()> {
    if !full(SHA, expected) {
        return Err(format!("{function}: '{expected}' is not a full commit SHA"));
    }
    owner_name(function, repo)
}

/// `gate_main_matches`: main's head on GitHub is `expected`.
pub fn main_matches(expected: &str, repo: &str) -> Result<()> {
    checked("gate_main_matches", expected, repo)?;
    let main = gh_api(&[
        "-H",
        API_VERSION,
        &format!("repos/{repo}/git/ref/heads/main"),
        "--jq",
        ".object.sha",
    ])
    .unwrap_or_default();
    if main != expected {
        let main = if main.is_empty() { "unreadable" } else { &main };
        return Err(format!(
            "gate_main_matches: origin main {main} != {expected}"
        ));
    }
    Ok(())
}

/// `gate_main_contains`: `expected` is main's head, or an ancestor of it
/// whose source directory and caller workflow main has not changed since.
pub fn main_contains(expected: &str, repo: &str, source: &str) -> Result<()> {
    let refuse = |message: String| Err(format!("gate_main_contains: {message}"));
    let reference = std::env::var("GITHUB_WORKFLOW_REF").unwrap_or_default();
    let caller = reference
        .rfind('@')
        .map_or(&*reference, |at| &reference[..at]);
    let caller = caller.strip_prefix(&format!("{repo}/")).unwrap_or(caller);
    if source.is_empty() {
        return refuse("a source directory is required".into());
    }
    if !reference.starts_with(&format!("{repo}/{caller}@"))
        || !full(r"\.github/workflows/[^/]+\.ya?ml", caller)
    {
        return refuse(format!(
            "GITHUB_WORKFLOW_REF does not name a workflow in {repo}"
        ));
    }
    checked("gate_main_contains", expected, repo)?;
    let main = gh_api(&[
        "-H",
        API_VERSION,
        &format!("repos/{repo}/git/ref/heads/main"),
        "--jq",
        r#"select(.ref == "refs/heads/main" and .object.type == "commit") | .object.sha"#,
    ])
    .unwrap_or_default();
    if !full(SHA, &main) {
        return refuse("origin main is not a readable commit".into());
    }
    if main == expected {
        return Ok(());
    }
    let verdict = gh_api(&[
        "-H",
        API_VERSION,
        &format!("repos/{repo}/compare/{expected}...{main}"),
    ])
    .and_then(|json| serde_json::from_str(&json).ok())
    .and_then(|comparison| compare_verdict(&comparison, expected, source, caller))
    .unwrap_or_else(|| "could not be compared with".into());
    if verdict != "ok" {
        return refuse(format!("{expected} {verdict} origin main {main}"));
    }
    Ok(())
}

/// jq's `.key`: null on null, an error (`None`) on anything but an object.
fn field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Null => Some(&Value::Null),
        Value::Object(map) => Some(map.get(key).unwrap_or(&Value::Null)),
        _ => None,
    }
}

/// The shell's jq verdict on a comparison, `None` where jq fails. GitHub lists
/// at most 300 changed files, so a list that long may be incomplete.
fn compare_verdict(comparison: &Value, base: &str, dir: &str, caller: &str) -> Option<String> {
    let text = |value: &Value| value.as_str() == Some(base);
    if field(comparison, "status")?.as_str() != Some("ahead")
        || !text(field(field(comparison, "merge_base_commit")?, "sha")?)
        || !text(field(field(comparison, "base_commit")?, "sha")?)
    {
        return Some("is not an ancestor of".into());
    }
    let Some(files) = field(comparison, "files")?
        .as_array()
        .filter(|files| files.len() < 300)
    else {
        return Some("has 300 or more changed files, too many to check, before".into());
    };
    fn names(file: &Value) -> Vec<&Value> {
        let mut names = vec![&file["filename"]];
        if file.get("previous_filename").is_some() || file["status"] == "renamed" {
            names.push(&file["previous_filename"]);
        }
        names
    }
    if files.iter().any(|file| {
        !file.is_object()
            || !file["status"]
                .as_str()
                .is_some_and(|status| STATUSES.contains(&status))
            || names(file)
                .iter()
                .any(|name| name.as_str().is_none_or(str::is_empty))
    }) {
        return Some("has an unreadable comparison with".into());
    }
    let owned = |name: &&str| {
        *name == caller || dir == "." || *name == dir || name.starts_with(&format!("{dir}/"))
    };
    let changed = files
        .iter()
        .flat_map(names)
        .filter_map(Value::as_str)
        .find(owned);
    Some(changed.map_or("ok".into(), |name| {
        format!("is older than a change to {name} on")
    }))
}

/// `gate_no_existing_release`: GitHub lists no release for `tag`. The shell
/// writes the tag into a jq string, which only `gate_tag_format` made safe; a
/// tag that would end or escape that string is refused here.
pub fn no_existing_release(tag: &str, repo: &str) -> Result<()> {
    let refuse = |message: String| Err(format!("gate_no_existing_release: {message}"));
    if tag.contains(['"', '\\']) || tag.chars().any(char::is_control) {
        return refuse(format!("'{tag}' cannot be matched in the release list"));
    }
    owner_name("gate_no_existing_release", repo)?;
    let Some(ids) = gh_api(&[
        "--paginate",
        "-H",
        API_VERSION,
        &format!("repos/{repo}/releases?per_page=100"),
        "--jq",
        &format!(r#".[] | select(.tag_name == "{tag}") | .id"#),
    ]) else {
        return refuse(format!("could not list releases for {repo}"));
    };
    if !ids.is_empty() {
        return refuse(format!(
            "a release for {tag} already exists; refusing to replace it"
        ));
    }
    Ok(())
}
