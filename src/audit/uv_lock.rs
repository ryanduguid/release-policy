// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Fail-closed uv workspace `uv.lock` resolution for `audit-python-deps`.

use super::{AuditError, AuditResult, to_posix};
use crate::binary_release::resolve_path;
use crate::common;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

pub(super) fn is_regular_file(path: &Path) -> bool {
    !common::symlink(path) && path.is_file()
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(usize, bool)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negated = p[i] == '!';
    if negated {
        i += 1;
    }
    let mut matched = false;
    let first = i;
    while i < p.len() {
        if p[i] == ']' && i > first {
            return Some((i + 1, if negated { !matched } else { matched }));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            matched |= ch >= p[i] && ch <= p[i + 2];
            i += 3;
        } else {
            matched |= ch == p[i];
            i += 1;
        }
    }
    None
}

fn segment_glob_match(text: &str, pattern: &str) -> bool {
    #[cfg(windows)]
    let (text, pattern) = (text.to_lowercase(), pattern.to_lowercase());
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let mut memo: HashMap<(usize, usize), bool> = HashMap::new();
    fn go(
        ti: usize,
        pi: usize,
        t: &[char],
        p: &[char],
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(&ans) = memo.get(&(ti, pi)) {
            return ans;
        }
        let ans = if pi == p.len() {
            ti == t.len()
        } else if p[pi] == '*' {
            go(ti, pi + 1, t, p, memo) || (ti < t.len() && go(ti + 1, pi, t, p, memo))
        } else if ti < t.len() && p[pi] == '?' {
            go(ti + 1, pi + 1, t, p, memo)
        } else if ti < t.len() && p[pi] == '[' {
            match match_char_class(p, pi, t[ti]) {
                Some((next_pi, ok)) => ok && go(ti + 1, next_pi, t, p, memo),
                None => t[ti] == '[' && go(ti + 1, pi + 1, t, p, memo),
            }
        } else {
            ti < t.len() && t[ti] == p[pi] && go(ti + 1, pi + 1, t, p, memo)
        };
        memo.insert((ti, pi), ans);
        ans
    }
    go(0, 0, &t, &p, &mut memo)
}

pub fn workspace_glob_match(rel_posix: &str, pattern: &str) -> bool {
    let path_segs: Vec<&str> = rel_posix
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let pat_segs: Vec<&str> = pattern
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let mut memo: HashMap<(usize, usize), bool> = HashMap::new();
    fn inner(
        pi: usize,
        qi: usize,
        path_segs: &[&str],
        pat_segs: &[&str],
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(&cached) = memo.get(&(pi, qi)) {
            return cached;
        }
        let ans = if qi == pat_segs.len() {
            pi == path_segs.len()
        } else if pat_segs[qi] == "**" {
            inner(pi, qi + 1, path_segs, pat_segs, memo)
                || (pi < path_segs.len() && inner(pi + 1, qi, path_segs, pat_segs, memo))
        } else {
            pi < path_segs.len()
                && segment_glob_match(path_segs[pi], pat_segs[qi])
                && inner(pi + 1, qi + 1, path_segs, pat_segs, memo)
        };
        memo.insert((pi, qi), ans);
        ans
    }
    inner(0, 0, &path_segs, &pat_segs, &mut memo)
}

fn parse_string_list(
    table: &toml::map::Map<String, toml::Value>,
    key: &str,
    pyproject: &Path,
) -> AuditResult<Vec<String>> {
    let Some(value) = table.get(key) else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(AuditError::fail(format!(
            "malformed [tool.uv.workspace] in {}",
            pyproject.display()
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(AuditError::fail(format!(
                "invalid workspace glob pattern in {}",
                pyproject.display()
            )));
        };
        out.push(text.to_owned());
    }
    Ok(out)
}

fn read_workspace_globs(pyproject: &Path) -> AuditResult<Option<(Vec<String>, Vec<String>)>> {
    let text = std::fs::read_to_string(pyproject)
        .map_err(|e| AuditError::fail(format!("failed to parse {}: {e}", pyproject.display())))?;
    let data: toml::Table = toml::from_str(&text)
        .map_err(|e| AuditError::fail(format!("failed to parse {}: {e}", pyproject.display())))?;
    let mut ws = &data;
    for key in ["tool", "uv", "workspace"] {
        let Some(value) = ws.get(key) else {
            return Ok(None);
        };
        ws = value.as_table().ok_or_else(|| {
            AuditError::fail(format!(
                "malformed [tool.uv.workspace] in {}",
                pyproject.display()
            ))
        })?;
    }
    let members = parse_string_list(ws, "members", pyproject)?;
    let exclude = parse_string_list(ws, "exclude", pyproject)?;
    Ok(Some((members, exclude)))
}

fn workspace_glob_resolves(
    dir: &Path,
    pattern: &[Component<'_>],
    repo_root: &Path,
    target: &Path,
) -> AuditResult<bool> {
    let real = resolve_path(dir);
    if !real.starts_with(repo_root) || !real.is_dir() {
        return Ok(false);
    }
    let Some((head, tail)) = pattern.split_first() else {
        return Ok(real == target);
    };
    let Component::Normal(segment) = head else {
        return workspace_glob_resolves(&real.join(head.as_os_str()), tail, repo_root, target);
    };
    let segment = segment.to_string_lossy();
    if !segment.contains(['*', '?', '[']) {
        return workspace_glob_resolves(&real.join(segment.as_ref()), tail, repo_root, target);
    }
    let recursive = segment == "**";
    if recursive && workspace_glob_resolves(&real, tail, repo_root, target)? {
        return Ok(true);
    }
    for entry in std::fs::read_dir(&real).map_err(super::io_fail)? {
        let entry = entry.map_err(super::io_fail)?;
        if recursive {
            // As with Path.glob("**"), expand real directories recursively.
            // Explicit pattern segments may still select a directory symlink.
            if entry.file_type().map_err(super::io_fail)?.is_dir()
                && workspace_glob_resolves(&entry.path(), pattern, repo_root, target)?
            {
                return Ok(true);
            }
        } else if segment_glob_match(&entry.file_name().to_string_lossy(), &segment)
            && workspace_glob_resolves(&entry.path(), tail, repo_root, target)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn matches_workspace(
    ancestor: &Path,
    repo_root: &Path,
    component: &Path,
    patterns: &[String],
) -> AuditResult<bool> {
    for pattern in patterns {
        let parts: Vec<_> = Path::new(pattern).components().collect();
        if parts
            .iter()
            .any(|part| matches!(part, Component::Prefix(_) | Component::RootDir))
        {
            return Err(AuditError::fail(format!(
                "workspace glob must be relative: {pattern}"
            )));
        }
        if workspace_glob_resolves(ancestor, &parts, repo_root, component)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether ANC is COMPONENT's workspace root, or `None` without a pyproject.toml.
fn check_ancestor_workspace(
    anc: &Path,
    repo_root: &Path,
    component: &Path,
    source_dir: &str,
) -> AuditResult<Option<bool>> {
    let pyproject = anc.join("pyproject.toml");
    if common::symlink(&pyproject) {
        return Err(AuditError::fail(format!(
            "refusing symlinked pyproject.toml: {}",
            pyproject.display()
        )));
    }
    if !pyproject.is_file() {
        return Ok(None);
    }
    let Some((members, exclude)) = read_workspace_globs(&pyproject)? else {
        return Ok(Some(false));
    };
    if matches_workspace(anc, repo_root, component, &exclude)? {
        return Ok(Some(false));
    }
    if matches_workspace(anc, repo_root, component, &members)? {
        return Ok(Some(true));
    }
    let rel_anc = anc.strip_prefix(repo_root).unwrap();
    let rel_anc_posix = if rel_anc.as_os_str().is_empty() {
        ".".to_owned()
    } else {
        to_posix(rel_anc)
    };
    Err(AuditError::fail(format!(
        "ambiguous uv workspace layout: component '{source_dir}' is under \
         workspace root '{rel_anc_posix}' but is neither listed in members nor exclude"
    )))
}

/// The workspace root whose lockfile uv uses for COMPONENT, if it is not its own.
///
/// As uv does, read the component's own workspace table, then only the nearest
/// ancestor pyproject.toml: a workspace further up does not govern it.
fn find_workspace_root(
    repo_root: &Path,
    component: &Path,
    source_dir: &str,
) -> AuditResult<Option<PathBuf>> {
    let own = component.join("pyproject.toml");
    if own.is_file() && read_workspace_globs(&own)?.is_some() {
        return Ok(None);
    }
    let mut cur = component;
    while cur != repo_root {
        cur = cur.parent().unwrap();
        if let Some(governs) = check_ancestor_workspace(cur, repo_root, component, source_dir)? {
            return Ok(governs.then(|| cur.to_path_buf()));
        }
    }
    Ok(None)
}

pub fn resolve_uv_lock(repo_root_arg: &Path, source_dir: &str) -> AuditResult<String> {
    let repo_root = resolve_path(repo_root_arg);
    let component = if source_dir == "." {
        repo_root.clone()
    } else {
        resolve_path(&repo_root.join(source_dir))
    };
    if component.strip_prefix(&repo_root).is_err() {
        return Err(AuditError::fail(format!(
            "component directory escapes repository root: {source_dir}"
        )));
    }
    if !component.is_dir() {
        return Err(AuditError::fail(format!(
            "component directory does not exist: {source_dir}"
        )));
    }
    let component_pyproject = component.join("pyproject.toml");
    if common::symlink(&component_pyproject) {
        return Err(AuditError::fail(format!(
            "refusing symlinked pyproject.toml: {}",
            component_pyproject.display()
        )));
    }
    let (lock, missing_msg) = match find_workspace_root(&repo_root, &component, source_dir)? {
        Some(ws) => {
            let path = ws.join("uv.lock");
            let msg = format!(
                "missing or non-regular workspace uv.lock: {}",
                path.display()
            );
            (path, msg)
        }
        None => (
            component.join("uv.lock"),
            format!("no regular uv.lock found for component '{source_dir}'"),
        ),
    };
    if !is_regular_file(&lock) {
        return Err(AuditError::fail(missing_msg));
    }
    Ok(to_posix(&lock))
}
