// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Repository audit rules for `check-docs-policy`.

use crate::check_docs_policy::{Config, Finding, MappingRule};
use crate::check_docs_policy_io::{
    canonical_path, io_err, reject_link, resolve_within_repo, to_posix_rel,
};
use crate::check_docs_policy_md::{local_target, matches_any, normalize_heading, parse_markdown};
use crate::{Result, common::run, git_revision::resolve_commit};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

const IGNORED_WALK_DIRS: &[&str] = &[
    ".git",
    ".worktrees",
    ".workingtrees",
    "node_modules",
    "__pycache__",
    "target",
    ".venv",
    "venv",
    "dist",
    "build",
];

pub(crate) type ParsedCache = HashMap<PathBuf, (BTreeSet<String>, Vec<String>)>;

fn sorted_dir_entries(dir: &Path) -> Result<Vec<fs::DirEntry>> {
    let iter = fs::read_dir(dir).map_err(io_err)?;
    let mut entries: Vec<_> = iter
        .collect::<std::result::Result<_, _>>()
        .map_err(io_err)?;
    entries.sort_by_key(|e| e.file_name());
    Ok(entries)
}

fn all_repo_paths(repo_root: &Path) -> Result<Vec<String>> {
    fn walk(dir: &Path, repo_root: &Path, out: &mut Vec<String>) -> Result<()> {
        for entry in sorted_dir_entries(dir)? {
            let name = entry.file_name();
            let path = entry.path();
            if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
                if IGNORED_WALK_DIRS.contains(&name.to_string_lossy().as_ref()) {
                    continue;
                }
                out.push(to_posix_rel(&path, repo_root)?);
                walk(&path, repo_root, out)?;
            } else {
                out.push(to_posix_rel(&path, repo_root)?);
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(repo_root, repo_root, &mut out)?;
    out.sort();
    Ok(out)
}

fn doc_entries(dir: &Path) -> Result<Vec<fs::DirEntry>> {
    let entries = sorted_dir_entries(dir)?;
    for entry in &entries {
        reject_link(&entry.path())?;
    }
    Ok(entries)
}

fn walk_docs_markdown(docs_root: &Path) -> Result<Vec<PathBuf>> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        for entry in doc_entries(dir)? {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let path = entry.path();
            if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
                if !name_str.starts_with('.') && !IGNORED_WALK_DIRS.contains(&name_str.as_ref()) {
                    walk(&path, out)?;
                }
            } else if name_str.to_ascii_lowercase().ends_with(".md") {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(docs_root, &mut out)?;
    out.sort();
    Ok(out)
}

fn get_parsed<'a>(
    repo_root: &Path,
    path: &Path,
    cache: &'a mut ParsedCache,
) -> Result<&'a (BTreeSet<String>, Vec<String>)> {
    let relative = path.strip_prefix(repo_root).unwrap_or(path);
    let resolved = resolve_within_repo(repo_root, relative, "document")?;
    if !resolved.is_file() {
        return Err("documentation path must be a regular file".into());
    }
    if !cache.contains_key(&resolved) {
        let text = fs::read_to_string(&resolved).map_err(|e| e.to_string())?;
        cache.insert(resolved.clone(), parse_markdown(&text));
    }
    Ok(cache.get(&resolved).unwrap())
}

fn expected_index(repo_root: &Path, directory: &Path, config: &Config) -> Result<PathBuf> {
    let docs_root = canonical_path(&repo_root.join(&config.docs_root))?;
    if canonical_path(directory)? == docs_root {
        canonical_path(&repo_root.join(&config.root_index))
    } else {
        Ok(directory.join(&config.folder_index))
    }
}

fn collect_linked_paths(
    index: &Path,
    repo_root: &Path,
    cache: &mut ParsedCache,
) -> Result<BTreeSet<String>> {
    let targets = get_parsed(repo_root, index, cache)?.1.clone();
    let mut linked = BTreeSet::new();
    for target in &targets {
        let (candidate, escaped) = local_target(index, target, repo_root)?;
        if let Some(c) = candidate
            && !escaped
        {
            linked.insert(to_posix_rel(&c, repo_root)?);
        }
    }
    Ok(linked)
}

fn audit_index_child(
    repo_root: &Path,
    child: &Path,
    name_str: &str,
    index_canon: &Path,
    index_rel: &str,
    linked: &BTreeSet<String>,
    config: &Config,
) -> Result<Option<Finding>> {
    let child_rel = to_posix_rel(child, repo_root)?;
    if child.is_file()
        && child
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("md"))
        && canonical_path(child)? != index_canon
    {
        if !linked.contains(&child_rel) {
            return Ok(Some(Finding {
                code: "unindexed-document".into(),
                path: child_rel,
                message: format!("not linked from {index_rel}"),
            }));
        }
    } else if child.is_dir()
        && !config
            .index_exempt_directories
            .iter()
            .any(|d| d == name_str)
    {
        let child_index = expected_index(repo_root, child, config)?;
        if !linked.contains(&to_posix_rel(&child_index, repo_root)?) {
            return Ok(Some(Finding {
                code: "unindexed-folder".into(),
                path: child_rel,
                message: format!("folder index not linked from {index_rel}"),
            }));
        }
    }
    Ok(None)
}

fn audit_one_index(
    repo_root: &Path,
    directory: &Path,
    config: &Config,
    cache: &mut ParsedCache,
) -> Result<Vec<Finding>> {
    let index = expected_index(repo_root, directory, config)?;
    let index_rel = to_posix_rel(&index, repo_root)?;
    if !index.is_file() {
        return Ok(vec![Finding {
            code: "missing-index".into(),
            path: index_rel,
            message: "documentation folder lacks its configured index".into(),
        }]);
    }
    let linked = collect_linked_paths(&index, repo_root, cache)?;
    let index_canon = canonical_path(&index)?;
    let mut findings = Vec::new();
    for entry in doc_entries(directory)? {
        let name_str = entry.file_name().to_string_lossy().into_owned();
        if name_str.starts_with('.') {
            continue;
        }
        if let Some(finding) = audit_index_child(
            repo_root,
            &entry.path(),
            &name_str,
            &index_canon,
            &index_rel,
            &linked,
            config,
        )? {
            findings.push(finding);
        }
    }
    Ok(findings)
}

fn audit_indexes(
    repo_root: &Path,
    config: &Config,
    cache: &mut ParsedCache,
) -> Result<Vec<Finding>> {
    let docs_root = canonical_path(&repo_root.join(&config.docs_root))?;
    if !docs_root.is_dir() {
        return Ok(vec![Finding {
            code: "missing-docs-root".into(),
            path: config.docs_root.clone(),
            message: "configured docs root does not exist".into(),
        }]);
    }
    fn collect_dirs(dir: &Path, exempt: &[String], out: &mut Vec<PathBuf>) -> Result<()> {
        for entry in doc_entries(dir)? {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if entry.file_type().map_err(io_err)?.is_dir()
                && !name.starts_with('.')
                && !exempt.iter().any(|d| d == &name)
            {
                out.push(path.clone());
                collect_dirs(&path, exempt, out)?;
            }
        }
        Ok(())
    }
    let mut dirs = Vec::new();
    collect_dirs(&docs_root, &config.index_exempt_directories, &mut dirs)?;
    dirs.sort();
    let mut findings = Vec::new();
    for dir in dirs {
        findings.extend(audit_one_index(repo_root, &dir, config, cache)?);
    }
    findings.extend(audit_one_index(repo_root, &docs_root, config, cache)?);
    Ok(findings)
}

fn audit_file_links(
    source: &Path,
    relative: &str,
    targets: &[String],
    repo_root: &Path,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    for target in targets {
        let (candidate, escaped) = local_target(source, target, repo_root)?;
        if escaped {
            findings.push(Finding {
                code: "broken-link".into(),
                path: relative.to_owned(),
                message: format!("target escapes repository: {target}"),
            });
        } else if let Some(c) = candidate
            && !c.exists()
        {
            findings.push(Finding {
                code: "broken-link".into(),
                path: relative.to_owned(),
                message: format!("target does not exist: {target}"),
            });
        }
    }
    Ok(())
}

fn audit_links_and_sections(
    repo_root: &Path,
    config: &Config,
    cache: &mut ParsedCache,
) -> Result<Vec<Finding>> {
    let docs_root = canonical_path(&repo_root.join(&config.docs_root))?;
    if !docs_root.is_dir() {
        return Ok(Vec::new());
    }
    let required: Vec<(String, &str)> = config
        .required_sections
        .iter()
        .map(|s| (normalize_heading(s), s.as_str()))
        .collect();
    let mut findings = Vec::new();
    for source in walk_docs_markdown(&docs_root)? {
        let relative = to_posix_rel(&source, repo_root)?;
        let (present_headings, targets) = {
            let parsed = get_parsed(repo_root, &source, cache)?;
            (parsed.0.clone(), parsed.1.clone())
        };
        audit_file_links(&source, &relative, &targets, repo_root, &mut findings)?;
        let is_folder_index = source
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == config.folder_index);
        if relative == config.root_index
            || is_folder_index
            || matches_any(&relative, &config.section_exemptions)
        {
            continue;
        }
        for (normalized, display) in &required {
            if !present_headings.contains(normalized) {
                findings.push(Finding {
                    code: "missing-section".into(),
                    path: relative.clone(),
                    message: format!("missing section: {display}"),
                });
            }
        }
    }
    Ok(findings)
}

fn audit_coverage(config: &Config, paths: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (idx, rule) in config.coverage.iter().enumerate() {
        if paths.iter().any(|p| matches_any(p, &rule.paths))
            && !paths.iter().any(|p| matches_any(p, &rule.docs))
        {
            findings.push(Finding {
                code: "missing-coverage-owner".into(),
                path: format!("coverage[{}]", idx + 1),
                message: format!(
                    "no documentation matches configured owners: {}",
                    rule.docs.join(", ")
                ),
            });
        }
    }
    findings
}

fn run_git_nul(repo_root: &Path, args: &[&str]) -> Result<Vec<String>> {
    let out = run(repo_root, "git", args)?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let fallback = format!("git {} failed", args.join(" "));
        return Err(if err.is_empty() { fallback } else { err });
    }
    let mut paths = Vec::new();
    for chunk in out.stdout.split(|&b| b == 0) {
        if !chunk.is_empty() {
            paths.push(String::from_utf8(chunk.to_vec()).map_err(|e| e.to_string())?);
        }
    }
    Ok(paths)
}

fn changed_paths(repo_root: &Path, base: Option<&str>) -> Result<BTreeMap<String, bool>> {
    let revision = match base {
        Some(rev) if rev.is_empty() || rev.starts_with('-') => {
            return Err(format!("revision is not a commit in this checkout: {rev}"));
        }
        Some(rev) => format!("{}...HEAD", resolve_commit(repo_root, rev)?),
        None => "HEAD".into(),
    };
    // Report moves as a deletion and an addition so both paths trigger rules.
    let fields = run_git_nul(
        repo_root,
        &["diff", "--no-renames", "--raw", "-z", &revision, "--"],
    )?;
    let mut changes = BTreeMap::new();
    // The destination mode describes the selected tree even if the checkout differs.
    for [header, path] in fields.as_chunks::<2>().0 {
        let regular = matches!(
            header.split_ascii_whitespace().nth(1),
            Some("100644" | "100755")
        );
        changes.insert(path.clone(), regular);
    }
    if base.is_none() {
        for path in run_git_nul(
            repo_root,
            &["ls-files", "--others", "--exclude-standard", "-z"],
        )? {
            let regular = repo_root
                .join(&path)
                .symlink_metadata()
                .is_ok_and(|m| m.is_file());
            changes.insert(path, regular);
        }
    }
    Ok(changes)
}

fn audit_change_impact(changed: &BTreeMap<String, bool>, rules: &[MappingRule]) -> Vec<Finding> {
    let updated: Vec<_> = changed
        .iter()
        .filter_map(|(path, regular)| regular.then_some(path))
        .collect();
    let mut findings = Vec::new();
    for (idx, rule) in rules.iter().enumerate() {
        let code_changes: Vec<&str> = changed
            .keys()
            .filter(|p| matches_any(p, &rule.paths))
            .map(String::as_str)
            .collect();
        if !code_changes.is_empty() && !updated.iter().any(|p| matches_any(p, &rule.docs)) {
            let sample: Vec<&str> = code_changes.into_iter().take(5).collect();
            findings.push(Finding {
                code: "missing-documentation-impact".into(),
                path: format!("change_rules[{}]", idx + 1),
                message: format!(
                    "changes to {} require one of: {}",
                    sample.join(", "),
                    rule.docs.join(", ")
                ),
            });
        }
    }
    findings
}

pub fn audit(
    repo_root: &Path,
    config: &Config,
    changed_from: Option<&str>,
    working_tree: bool,
) -> Result<Vec<Finding>> {
    let mut cache = HashMap::new();
    let mut findings = BTreeSet::new();
    for req in &config.required_paths {
        if !repo_root.join(req).exists() {
            findings.insert(Finding {
                code: "missing-required-path".into(),
                path: req.clone(),
                message: "required documentation surface is missing".into(),
            });
        }
    }
    findings.extend(audit_indexes(repo_root, config, &mut cache)?);
    findings.extend(audit_links_and_sections(repo_root, config, &mut cache)?);
    if !config.coverage.is_empty() {
        findings.extend(audit_coverage(config, &all_repo_paths(repo_root)?));
    }
    if changed_from.is_some() || working_tree {
        findings.extend(audit_change_impact(
            &changed_paths(repo_root, changed_from)?,
            &config.change_rules,
        ));
    }
    Ok(findings.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_dir_entries_reports_missing_dir() {
        assert!(sorted_dir_entries(Path::new("nonexistent-dir-for-test")).is_err());
        let repo = tempfile::tempdir().unwrap();
        let root = canonical_path(repo.path()).unwrap();
        assert!(get_parsed(&root, &root.join("missing.md"), &mut HashMap::new()).is_err());
    }
}
