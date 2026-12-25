// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Re-pin consumer workflow callers to a full release-policy commit SHA.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::{Result, common, pin_families, pr_review, repin_issue};

const OPT_IN: [&str; 2] = ["attribution", "virustotal-release"];
const RELEASE: [&str; 4] = [
    "release-python",
    "release-archive",
    "release-binary",
    "release-skills",
];

static USES_PIN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(?P<prefix>[ \t]*(?:-[ \t]+)?uses:[ \t]*ryanduguid/release-policy/)(?P<workflow>\.github/workflows/[a-z0-9.-]+\.yml)@(?P<sha>[0-9a-f]{40})(?:[ \t]+#.*)?[ \t]*$",
    )
});
static CHECKOUT_USES: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(?P<lead>[ \t]*(?:-[ \t]+)?)uses:[ \t]*actions/checkout(?:@|\s|$)"));
static WITH_KEY: LazyLock<Regex> = LazyLock::new(|| re(r"^(?P<lead>[ \t]*)with:[ \t]*(?:#.*)?$"));
static POLICY_REPO: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"^[ \t]*repository:[ \t]*['"]?ryanduguid/release-policy['"]?[ \t]*(?:#.*)?$"#)
});
static OTHER_REPO: LazyLock<Regex> = LazyLock::new(|| re(r"^[ \t]*repository:[ \t]*"));
static REF_PIN: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(?P<head>[ \t]*ref:[ \t]*)(?P<sha>[0-9a-f]{40})(?:[ \t]+#.*)?[ \t]*$"));
static BASELINE_ENTRY: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"^(?P<head>[ \t]*"(?P<path>\.github/workflows/[^"]+)":[ \t]*")(?P<digest>[0-9a-f]{64})(?P<tail>"[ \t]*,?[ \t]*)$"#,
    )
});

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

/// Configuration for a `repin` run.
pub struct Options {
    pub repo: PathBuf,
    pub to: String,
    pub families: Vec<String>,
    pub check: bool,
}

/// Summary of one `repin` run.
pub struct Report {
    /// `(relative_path, changed_pin_count)` in deterministic path order.
    pub files: Vec<(String, usize)>,
    /// Number of `CANONICAL_SHA256` digests updated in `tests/test_repository_baseline.sh`.
    pub baseline_updates: usize,
}

impl Report {
    pub fn format(&self, to: &str, check: bool) -> String {
        if self.files.is_empty() {
            return format!("pins are current at {to}\n");
        }
        let mut lines: Vec<String> = self
            .files
            .iter()
            .map(|(path, count)| {
                format!(
                    "{path}: {}{count}{}",
                    if check { "" } else { "updated " },
                    if check { " stale pin(s)" } else { " pin(s)" }
                )
            })
            .collect();
        if self.baseline_updates > 0 {
            lines.push(format!(
                "{}: updated {} digest(s)",
                repin_issue::BASELINE,
                self.baseline_updates
            ));
        }
        lines.join("\n") + "\n"
    }
}

struct PendingEdit {
    path: PathBuf,
    rel: String,
    content: String,
    count: usize,
}

#[derive(Clone, Copy)]
enum CheckoutState {
    Idle,
    SawUses { key_indent: usize },
    InWith { indent: usize, policy: bool },
}

/// Validate a canonical 40-hex lowercase commit SHA.
pub fn parse_sha(value: &str) -> Result<String> {
    if common::full(common::SHA, value) {
        Ok(value.to_owned())
    } else {
        Err(format!(
            "expected a canonical 40-hex lowercase commit SHA, got {value}"
        ))
    }
}

/// Validate a pin family name against [`pin_families::FAMILIES`].
pub fn parse_family(value: &str) -> Result<String> {
    if pin_families::FAMILIES.iter().any(|(n, _)| *n == value) {
        return Ok(value.to_owned());
    }
    let valid: Vec<&str> = pin_families::FAMILIES.iter().map(|(n, _)| *n).collect();
    Err(format!(
        "unknown family '{value}'; expected one of: {}",
        valid.join(", ")
    ))
}

/// Re-pin matching workflows under `<repo>/.github/workflows/*.yml`.
pub fn run(options: &Options) -> Result<Report> {
    let to = parse_sha(&options.to)?;
    let (selected, check_checkout) = resolve_families(&options.families)?;
    let paths = collect_workflows(&options.repo.join(".github").join("workflows"))?;

    let mut pending = Vec::new();
    for (path, name) in paths {
        let rel = format!(".github/workflows/{name}");
        let text = common::read_utf8(&path, &rel)?;
        let scan = check_checkout && name.starts_with("release-") && name.ends_with(".yml");
        let (content, count) = rewrite_workflow(&text, &to, &selected, scan);
        if count > 0 {
            pending.push(PendingEdit {
                path,
                rel,
                content,
                count,
            });
        }
    }

    let baseline_updates = if !options.check && !pending.is_empty() {
        let baseline = prepare_baseline(&options.repo, &pending)?;
        for edit in &pending {
            atomic_write(&edit.path, edit.content.as_bytes())?;
        }
        if let Some((path, text, updated)) = baseline {
            atomic_write(&path, text.as_bytes())?;
            updated
        } else {
            0
        }
    } else {
        0
    };

    let files = pending.into_iter().map(|e| (e.rel, e.count)).collect();
    Ok(Report {
        files,
        baseline_updates,
    })
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    pr_review::write_atomic_bytes(path, ".repin-", bytes).map_err(|e| common::io_error(e, path))
}

fn prepare_baseline(
    repo: &Path,
    pending: &[PendingEdit],
) -> Result<Option<(PathBuf, String, usize)>> {
    let path = repo.join(repin_issue::BASELINE);
    if !path.is_file() {
        return Ok(None);
    }
    let digests: BTreeMap<String, String> = pending
        .iter()
        .map(|e| {
            (
                e.rel.clone(),
                repin_issue::canonical_digest(e.content.as_bytes()),
            )
        })
        .collect();
    let text = common::read_utf8(&path, repin_issue::BASELINE)?;
    let (rebaselined, updated) = repin_baseline(&text, &digests);
    Ok((updated > 0).then_some((path, rebaselined, updated)))
}

fn resolve_families(requested: &[String]) -> Result<(BTreeSet<&'static str>, bool)> {
    let mut workflows = BTreeSet::new();
    let mut check_checkout = false;
    if requested.is_empty() {
        for (name, path) in pin_families::FAMILIES {
            if !OPT_IN.contains(&name) {
                workflows.insert(path);
                check_checkout |= RELEASE.contains(&name);
            }
        }
        return Ok((workflows, check_checkout));
    }
    for raw in requested {
        let name = parse_family(raw)?;
        let (_, path) = pin_families::FAMILIES
            .iter()
            .find(|(f, _)| *f == name)
            .expect("validated family");
        workflows.insert(*path);
        check_checkout |= RELEASE.contains(&name.as_str());
    }
    Ok((workflows, check_checkout))
}

fn collect_workflows(dir: &Path) -> Result<Vec<(PathBuf, String)>> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| common::io_error(e, dir))? {
        let entry = entry.map_err(|e| common::io_error(e, dir))?;
        let path = entry.path();
        if entry.file_type().is_ok_and(|t| t.is_file())
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(".yml")
        {
            let owned = name.to_owned();
            paths.push((path, owned));
        }
    }
    paths.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(paths)
}

fn split_eol(seg: &str) -> (&str, &str) {
    if let Some(s) = seg.strip_suffix("\r\n") {
        (s, "\r\n")
    } else if let Some(s) = seg.strip_suffix('\n') {
        (s, "\n")
    } else {
        (seg, "")
    }
}

fn rewrite_workflow(
    text: &str,
    to: &str,
    workflows: &BTreeSet<&str>,
    check_checkout: bool,
) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut changes = 0;
    let mut state = CheckoutState::Idle;
    for seg in text.split_inclusive('\n') {
        let (line, eol) = split_eol(seg);
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(seg);
            continue;
        }
        if let Some(caps) = USES_PIN.captures(line)
            && workflows.contains(&caps["workflow"])
        {
            state = CheckoutState::Idle;
            let rewritten = format!("{}{}@{to}", &caps["prefix"], &caps["workflow"]);
            if rewritten != line {
                changes += 1;
            }
            out.push_str(&rewritten);
            out.push_str(eol);
            continue;
        }
        let rewritten = check_checkout
            .then(|| advance_checkout(&mut state, line, trimmed, to))
            .flatten();
        if let Some(new_line) = rewritten {
            changes += 1;
            out.push_str(&new_line);
        } else {
            out.push_str(line);
        }
        out.push_str(eol);
    }
    (out, changes)
}

fn advance_checkout(
    state: &mut CheckoutState,
    line: &str,
    trimmed: &str,
    to: &str,
) -> Option<String> {
    let indent = line
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    match *state {
        CheckoutState::InWith {
            indent: with_indent,
            policy,
        } => {
            if indent <= with_indent {
                *state = CheckoutState::Idle;
            } else if POLICY_REPO.is_match(line) {
                *state = CheckoutState::InWith {
                    indent: with_indent,
                    policy: true,
                };
                return None;
            } else if OTHER_REPO.is_match(line) {
                *state = CheckoutState::InWith {
                    indent: with_indent,
                    policy: false,
                };
                return None;
            } else if policy && let Some(caps) = REF_PIN.captures(line) {
                let rewritten = format!("{}{to}", &caps["head"]);
                return (rewritten != line).then_some(rewritten);
            } else {
                return None;
            }
        }
        CheckoutState::SawUses { key_indent } => {
            if let Some(caps) = WITH_KEY.captures(line)
                && caps["lead"].len() == key_indent
            {
                *state = CheckoutState::InWith {
                    indent: key_indent,
                    policy: false,
                };
                return None;
            }
            if indent < key_indent
                || (indent == key_indent
                    && (trimmed.starts_with("uses:") || trimmed.starts_with("- ")))
            {
                *state = CheckoutState::Idle;
            } else {
                return None;
            }
        }
        CheckoutState::Idle => {}
    }
    if let Some(caps) = CHECKOUT_USES.captures(line) {
        *state = CheckoutState::SawUses {
            key_indent: caps["lead"].len(),
        };
    }
    None
}

fn repin_baseline(text: &str, digests: &BTreeMap<String, String>) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut in_dict = false;
    let mut updated = 0;
    for seg in text.split_inclusive('\n') {
        let (line, eol) = split_eol(seg);
        let trimmed = line.trim();
        if !in_dict && trimmed.starts_with("CANONICAL_SHA256 = {") {
            in_dict = true;
        } else if in_dict && trimmed == "}" {
            in_dict = false;
        } else if in_dict
            && let Some(caps) = BASELINE_ENTRY.captures(line)
            && let Some(digest) = digests.get(&caps["path"])
            && &caps["digest"] != digest.as_str()
        {
            out.push_str(&caps["head"]);
            out.push_str(digest);
            out.push_str(&caps["tail"]);
            out.push_str(eol);
            updated += 1;
            continue;
        }
        out.push_str(line);
        out.push_str(eol);
    }
    (out, updated)
}
