// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Re-pin consumer workflow callers to a full release-policy commit SHA.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::{Result, common, pin_families, repin_issue};

const OPT_IN: [&str; 2] = ["attribution", "virustotal-release"];
const RELEASE: [&str; 4] = [
    "release-python",
    "release-archive",
    "release-binary",
    "release-skills",
];

static USES_PIN: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"^(?P<prefix>[ \t]*(?:-[ \t]+)?uses:[ \t]*ryanduguid/release-policy/)",
        r"(?P<workflow>\.github/workflows/[a-z0-9.-]+\.yml)@(?P<sha>[0-9a-f]{40})",
        r"(?:[ \t]+#.*)?[ \t]*$",
    ))
});
static CHECKOUT_USES: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(?P<lead>[ \t]*(?:-[ \t]+)?)uses:[ \t]*actions/checkout(?:@|\s|$)"));
static WITH_KEY: LazyLock<Regex> = LazyLock::new(|| re(r"^(?P<lead>[ \t]*)with:[ \t]*(?:#.*)?$"));
static REPO_KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r"^[ \t]*repository:[ \t]*(?P<val>.*?)(?:[ \t]+#.*)?[ \t]*$"));
static REF_PIN: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"^(?P<head>[ \t]*ref:[ \t]*)",
        r#"(?P<val>(?:'[0-9a-f]{40}'|"[0-9a-f]{40}"|[0-9a-f]{40}))"#,
        r"(?:[ \t]+#.*)?[ \t]*$",
    ))
});
static BASELINE_ENTRY: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r#"^(?P<lead>[ \t]*)(?P<key>"\.github/workflows/[^"]+"|'\.github/workflows/[^']+')"#,
        r#"(?P<sep>:[ \t]*)(?P<val>"[0-9a-f]{64}"|'[0-9a-f]{64}')"#,
        r"(?P<tail>[ \t]*,?(?:[ \t]+#.*)?[ \t]*)$",
    ))
});

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid regex")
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
    /// Number of `CANONICAL_SHA256` digests updated or stale in `tests/test_repository_baseline.sh`.
    pub baseline_updates: usize,
}

impl Report {
    pub fn format(&self, to: &str, check: bool) -> String {
        if self.files.is_empty() && self.baseline_updates == 0 {
            return format!("pins are current at {to}\n");
        }
        let mut lines: Vec<String> = self
            .files
            .iter()
            .map(|(path, count)| {
                if check {
                    format!("{path}: {count} stale pin(s)")
                } else {
                    format!("{path}: updated {count} pin(s)")
                }
            })
            .collect();
        if self.baseline_updates > 0 {
            let n = self.baseline_updates;
            let line = if check {
                format!("{}: {n} stale digest(s)", repin_issue::BASELINE)
            } else {
                format!("{}: updated {n} digest(s)", repin_issue::BASELINE)
            };
            lines.push(line);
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

fn lookup_family(value: &str) -> Result<(&'static str, &'static str)> {
    if let Some(entry) = pin_families::FAMILIES.iter().find(|(n, _)| *n == value) {
        return Ok(*entry);
    }
    let valid: Vec<&str> = pin_families::FAMILIES.iter().map(|(n, _)| *n).collect();
    Err(format!(
        "unknown family '{value}'; expected one of: {}",
        valid.join(", ")
    ))
}

/// Validate a pin family name against [`pin_families::FAMILIES`].
pub fn parse_family(value: &str) -> Result<String> {
    lookup_family(value).map(|(name, _)| name.to_owned())
}

/// Re-pin matching workflows under `<repo>/.github/workflows/*.yml`.
pub fn run(options: &Options) -> Result<Report> {
    let to = parse_sha(&options.to)?;
    let (selected, check_checkout) = resolve_families(&options.families)?;
    let github_dir = options.repo.join(".github");
    reject_symlink(&github_dir, ".github")?;
    let workflows_dir = github_dir.join("workflows");
    reject_symlink(&workflows_dir, ".github/workflows")?;

    let mut pending = Vec::new();
    let mut digests = BTreeMap::new();
    for (path, name) in collect_workflows(&workflows_dir)? {
        let rel = format!(".github/workflows/{name}");
        let text = common::read_utf8(&path, &rel)?;
        let scan = check_checkout && name.starts_with("release-") && name.ends_with(".yml");
        let (content, count) = rewrite_workflow(&text, &to, &selected, scan);
        digests.insert(
            rel.clone(),
            repin_issue::canonical_digest(content.as_bytes()),
        );
        if count > 0 {
            pending.push(PendingEdit {
                path,
                rel,
                content,
                count,
            });
        }
    }

    let baseline = prepare_baseline(&options.repo, &digests)?;
    let baseline_updates = baseline.as_ref().map_or(0, |(_, _, n)| *n);
    if !options.check {
        for edit in &pending {
            atomic_write(&edit.path, edit.content.as_bytes())?;
        }
        if let Some((path, text, _)) = baseline {
            atomic_write(&path, text.as_bytes())?;
        }
    }

    let files = pending.into_iter().map(|e| (e.rel, e.count)).collect();
    Ok(Report {
        files,
        baseline_updates,
    })
}

fn reject_symlink(path: &Path, label: &str) -> Result<()> {
    if common::symlink(path) {
        return Err(format!("{label} must not be a symbolic link"));
    }
    Ok(())
}

fn write_temp_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let perms = std::fs::metadata(path)?.permissions();
    let mut temp = tempfile::Builder::new()
        .prefix(".repin-")
        .tempfile_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().set_permissions(perms)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    write_temp_atomic(path, bytes).map_err(|e| common::io_error(e, path))
}

fn prepare_baseline(
    repo: &Path,
    digests: &BTreeMap<String, String>,
) -> Result<Option<(PathBuf, String, usize)>> {
    reject_symlink(&repo.join("tests"), "tests")?;
    let path = repo.join(repin_issue::BASELINE);
    reject_symlink(&path, repin_issue::BASELINE)?;
    if !path.is_file() {
        return Ok(None);
    }
    let text = common::read_utf8(&path, repin_issue::BASELINE)?;
    let (rebaselined, updated) = repin_baseline(&text, digests);
    Ok((updated > 0).then_some((path, rebaselined, updated)))
}

fn resolve_families(requested: &[String]) -> Result<(BTreeSet<&'static str>, bool)> {
    let mut workflows = BTreeSet::new();
    let mut check_checkout = false;
    let mut add = |name: &str, path: &'static str| {
        workflows.insert(path);
        check_checkout |= RELEASE.contains(&name);
    };
    if requested.is_empty() {
        for (name, path) in pin_families::FAMILIES {
            if !OPT_IN.contains(&name) {
                add(name, path);
            }
        }
        return Ok((workflows, check_checkout));
    }
    for raw in requested {
        let (name, path) = lookup_family(raw)?;
        add(name, path);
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

fn push_line(out: &mut String, line: &str, eol: &str) {
    out.push_str(line);
    out.push_str(eol);
}

fn line_indent(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count()
}

fn is_ignorable(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.is_empty() || trimmed.starts_with('#')
}

fn rewrite_uses(line: &str, to: &str, workflows: &BTreeSet<&str>) -> Option<String> {
    let caps = USES_PIN.captures(line)?;
    workflows
        .contains(&caps["workflow"])
        .then(|| format!("{}{}@{to}", &caps["prefix"], &caps["workflow"]))
}

fn is_with_at(line: &str, indent: usize) -> bool {
    WITH_KEY
        .captures(line)
        .is_some_and(|caps| caps["lead"].len() == indent)
}

fn next_checkout_indent(current: Option<usize>, line: &str, trimmed: &str) -> Option<usize> {
    if let Some(caps) = CHECKOUT_USES.captures(line) {
        return Some(caps["lead"].len());
    }
    let key_indent = current?;
    let indent = line_indent(line);
    let left_step = indent < key_indent
        || (indent == key_indent && (trimmed.starts_with("uses:") || trimmed.starts_with("- ")));
    (!left_step).then_some(key_indent)
}

fn unquote(val: &str) -> Option<&str> {
    if let Some(inner) = val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        Some(inner)
    } else if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        Some(inner)
    } else if !val.starts_with(['\'', '"']) && !val.ends_with(['\'', '"']) {
        Some(val)
    } else {
        None
    }
}

fn rewrite_ref(line: &str, to: &str) -> Option<String> {
    let caps = REF_PIN.captures(line)?;
    let quote = match caps["val"].as_bytes().first() {
        Some(b'\'') => "'",
        Some(b'"') => "\"",
        _ => "",
    };
    Some(format!("{}{quote}{to}{quote}", &caps["head"]))
}

fn is_policy_block(block: &[(&str, &str)], child_indent: usize) -> bool {
    let mut is_policy = false;
    for &(line, _) in block {
        if !is_ignorable(line)
            && line_indent(line) == child_indent
            && let Some(caps) = REPO_KEY.captures(line)
        {
            is_policy = unquote(&caps["val"]) == Some("ryanduguid/release-policy");
        }
    }
    is_policy
}

fn flush_with_block(
    lines: &[(&str, &str)],
    start: usize,
    with_indent: usize,
    to: &str,
    out: &mut String,
) -> (usize, usize) {
    let mut end = start;
    while end < lines.len()
        && (is_ignorable(lines[end].0) || line_indent(lines[end].0) > with_indent)
    {
        end += 1;
    }
    let block = &lines[start..end];
    let child_indent = block
        .iter()
        .find(|(l, _)| !is_ignorable(l))
        .map(|(l, _)| line_indent(l));
    let is_policy = child_indent.is_some_and(|ci| is_policy_block(block, ci));
    let mut changes = 0;
    for &(line, eol) in block {
        if is_policy
            && Some(line_indent(line)) == child_indent
            && !is_ignorable(line)
            && let Some(rewritten) = rewrite_ref(line, to)
        {
            changes += usize::from(rewritten != line);
            push_line(out, &rewritten, eol);
        } else {
            push_line(out, line, eol);
        }
    }
    (end, changes)
}

fn rewrite_workflow(
    text: &str,
    to: &str,
    workflows: &BTreeSet<&str>,
    check_checkout: bool,
) -> (String, usize) {
    let lines: Vec<(&str, &str)> = text.split_inclusive('\n').map(split_eol).collect();
    let mut out = String::with_capacity(text.len());
    let mut changes = 0;
    let mut checkout_indent: Option<usize> = None;
    let mut i = 0;
    while i < lines.len() {
        let (line, eol) = lines[i];
        if is_ignorable(line) {
            push_line(&mut out, line, eol);
            i += 1;
            continue;
        }
        if let Some(rewritten) = rewrite_uses(line, to, workflows) {
            checkout_indent = None;
            changes += usize::from(rewritten != line);
            push_line(&mut out, &rewritten, eol);
            i += 1;
            continue;
        }
        if check_checkout
            && let Some(key_indent) = checkout_indent
            && is_with_at(line, key_indent)
        {
            push_line(&mut out, line, eol);
            let (end, count) = flush_with_block(&lines, i + 1, key_indent, to, &mut out);
            changes += count;
            checkout_indent = None;
            i = end;
            continue;
        }
        if check_checkout {
            checkout_indent = next_checkout_indent(checkout_indent, line, line.trim_start());
        }
        push_line(&mut out, line, eol);
        i += 1;
    }
    (out, changes)
}

fn rewrite_baseline_entry(line: &str, digests: &BTreeMap<String, String>) -> Option<String> {
    let caps = BASELINE_ENTRY.captures(line)?;
    let (key, val) = (&caps["key"], &caps["val"]);
    let digest = digests.get(&key[1..key.len() - 1])?;
    if &val[1..val.len() - 1] == digest.as_str() {
        return None;
    }
    let q = &val[..1];
    Some(format!(
        "{}{key}{}{q}{digest}{q}{}",
        &caps["lead"], &caps["sep"], &caps["tail"]
    ))
}

fn repin_baseline(text: &str, digests: &BTreeMap<String, String>) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut in_dict = false;
    let mut updated = 0;
    for seg in text.split_inclusive('\n') {
        let (line, eol) = split_eol(seg);
        let code = line.split('#').next().unwrap_or(line).trim();
        if !in_dict && code.starts_with("CANONICAL_SHA256 = {") {
            in_dict = !code.contains('}');
        } else if in_dict && code == "}" {
            in_dict = false;
        } else if in_dict && let Some(rewritten) = rewrite_baseline_entry(line, digests) {
            updated += 1;
            push_line(&mut out, &rewritten, eol);
            continue;
        }
        push_line(&mut out, line, eol);
    }
    (out, updated)
}
