// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Fail-closed uv workspace `uv.lock` resolution for `audit-python-deps`.

use super::{AuditError, AuditResult, to_posix};
use crate::binary_release::resolve_path;
use crate::common;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

fn is_regular_file(path: &Path) -> bool {
    !common::symlink(path) && path.is_file()
}

fn lexical_join(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(seg) => out.push(seg),
            Component::RootDir | Component::Prefix(_) => out = PathBuf::from(rel),
        }
    }
    out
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
    let data: toml::Value = toml::from_str(&text)
        .map_err(|e| AuditError::fail(format!("failed to parse {}: {e}", pyproject.display())))?;
    let Some(ws) = data
        .get("tool")
        .and_then(|t| t.get("uv"))
        .and_then(|u| u.get("workspace"))
        .and_then(toml::Value::as_table)
    else {
        return Ok(None);
    };
    let members = parse_string_list(ws, "members", pyproject)?;
    let exclude = parse_string_list(ws, "exclude", pyproject)?;
    Ok(Some((members, exclude)))
}

fn candidate_rels(anc: &Path, component: &Path, lexical: &Path) -> Vec<String> {
    let mut rels = vec![to_posix(component.strip_prefix(anc).unwrap())];
    if lexical != component
        && let Ok(rel_lex) = lexical.strip_prefix(anc)
    {
        rels.push(to_posix(rel_lex));
    }
    rels
}

fn check_ancestor_workspace(
    anc: &Path,
    repo_root: &Path,
    component: &Path,
    lexical: &Path,
    source_dir: &str,
) -> AuditResult<bool> {
    let pyproject = anc.join("pyproject.toml");
    if common::symlink(&pyproject) {
        return Err(AuditError::fail(format!(
            "refusing symlinked pyproject.toml: {}",
            pyproject.display()
        )));
    }
    if !pyproject.is_file() {
        return Ok(false);
    }
    let Some((members, exclude)) = read_workspace_globs(&pyproject)? else {
        return Ok(false);
    };
    let rels = candidate_rels(anc, component, lexical);
    if exclude
        .iter()
        .any(|p| rels.iter().any(|r| workspace_glob_match(r, p)))
    {
        return Ok(false);
    }
    if members
        .iter()
        .any(|p| rels.iter().any(|r| workspace_glob_match(r, p)))
    {
        return Ok(true);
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

fn find_workspace_root(
    repo_root: &Path,
    component: &Path,
    lexical: &Path,
    source_dir: &str,
) -> AuditResult<Option<PathBuf>> {
    let mut cur = component;
    while cur != repo_root {
        cur = cur.parent().unwrap();
        if check_ancestor_workspace(cur, repo_root, component, lexical, source_dir)? {
            return Ok(Some(cur.to_path_buf()));
        }
    }
    Ok(None)
}

pub fn resolve_uv_lock(repo_root_arg: &Path, source_dir: &str) -> AuditResult<String> {
    let repo_root = resolve_path(repo_root_arg);
    let (lexical, component) = if source_dir == "." {
        (repo_root.clone(), repo_root.clone())
    } else {
        (
            lexical_join(&repo_root, source_dir),
            resolve_path(&repo_root.join(source_dir)),
        )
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
    let (lock, missing_msg) =
        match find_workspace_root(&repo_root, &component, &lexical, source_dir)? {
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
