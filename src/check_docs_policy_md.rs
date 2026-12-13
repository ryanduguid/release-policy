// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Glob matching, Markdown parsing and local link target resolution for `check-docs-policy`.

use crate::Result;
use crate::check_docs_policy_io::canonical_path;
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

static FENCE_OPEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^ {0,3}(`{3,}|~{3,})").unwrap());
static HEADING_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^#{1,6}[ \t](.+)$").unwrap());
static LINK_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"!?\[[^\]]*\]\(([^)]+)\)").unwrap());
static SCHEME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*:").unwrap());

fn segment_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] != '*' && (p[pi] == '?' || (t[ti] != '\0' && p[pi] == t[ti])) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn glob_match(path: &str, pattern: &str) -> bool {
    let path_segs: Vec<&str> = path.split('/').collect();
    let pat_segs: Vec<&str> = pattern.split('/').collect();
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
                && segment_match(path_segs[pi], pat_segs[qi])
                && inner(pi + 1, qi + 1, path_segs, pat_segs, memo)
        };
        memo.insert((pi, qi), ans);
        ans
    }

    inner(0, 0, &path_segs, &pat_segs, &mut memo)
}

pub(crate) fn matches_any(path: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| glob_match(path, p))
}

fn strip_inline_code(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let n = bytes.len();
    while i < n {
        if bytes[i] != b'`' {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let mut ticks = 1;
        while i + ticks < n && bytes[i + ticks] == b'`' {
            ticks += 1;
        }
        let needle = "`".repeat(ticks);
        let mut search_from = i + ticks;
        let mut found = None;
        while let Some(rel) = line[search_from..].find(&needle) {
            let pos = search_from + rel;
            let after_tick = pos + ticks < n && bytes[pos + ticks] == b'`';
            let before_tick = pos > i + ticks && bytes[pos - 1] == b'`';
            if !after_tick && !before_tick {
                found = Some(pos);
                break;
            }
            search_from = pos + 1;
        }
        if let Some(close) = found {
            i = close + ticks;
        } else {
            out.push_str(&needle);
            i += ticks;
        }
    }
    out
}

pub fn normalize_heading(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|c| !matches!(c, '`' | '*' | '_' | '~'))
        .collect();
    cleaned
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_closing_fence(line: &str, fchar: char, flen: usize) -> bool {
    let stripped = line.trim_start_matches(' ');
    if line.len() - stripped.len() > 3 {
        return false;
    }
    let run = stripped.chars().take_while(|&c| c == fchar).count();
    run >= flen && stripped[run * fchar.len_utf8()..].trim().is_empty()
}

pub fn parse_markdown(text: &str) -> (BTreeSet<String>, Vec<String>) {
    let mut found_headings = BTreeSet::new();
    let mut found_targets = Vec::new();
    let mut fence: Option<(char, usize)> = None;

    for line in text.split(['\r', '\n']) {
        if let Some((fchar, flen)) = fence {
            if is_closing_fence(line, fchar, flen) {
                fence = None;
            }
            continue;
        }
        if let Some(m) = FENCE_OPEN_RE.captures(line) {
            let marker = &m[1];
            fence = Some((marker.chars().next().unwrap(), marker.len()));
            continue;
        }
        if let Some(caps) = HEADING_RE.captures(line) {
            let raw = caps[1]
                .trim_end_matches([' ', '\t'])
                .trim_end_matches('#')
                .trim_end_matches([' ', '\t']);
            found_headings.insert(normalize_heading(raw));
        }
        for caps in LINK_RE.captures_iter(&strip_inline_code(line)) {
            let mut target = caps[1].trim();
            if target.starts_with('<') && target.ends_with('>') && target.len() >= 2 {
                target = &target[1..target.len() - 1];
            } else if target.contains(" \"") || target.contains(" '") {
                target = target.split_whitespace().next().unwrap_or("");
            }
            found_targets.push(target.to_owned());
        }
    }
    (found_headings, found_targets)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) enum Link {
    Ignored,
    Local(PathBuf),
    Broken(&'static str),
}

pub(crate) fn local_target(source: &Path, target: &str, repo_root: &Path) -> Result<Link> {
    if target.is_empty()
        || target.starts_with('#')
        || target.starts_with("//")
        || SCHEME_RE.is_match(target)
    {
        return Ok(Link::Ignored);
    }
    let cleaned = percent_decode(
        target
            .split('#')
            .next()
            .unwrap_or("")
            .split('?')
            .next()
            .unwrap_or(""),
    );
    if cleaned.is_empty() {
        return Ok(Link::Ignored);
    }
    if cleaned.starts_with('/') || cleaned.starts_with('\\') || Path::new(&cleaned).is_absolute() {
        return Ok(Link::Broken("target escapes repository"));
    }
    if cleaned.contains('\0') {
        return Ok(Link::Broken("target does not exist"));
    }
    let path = source.parent().unwrap_or(repo_root).join(cleaned);
    let candidate = canonical_path(&path)?;
    if !candidate.starts_with(repo_root) {
        return Ok(Link::Broken("target escapes repository"));
    }
    // Resolving missing components before ".." can yield an existing path.
    if !path.exists() {
        return Ok(Link::Broken("target does not exist"));
    }
    Ok(Link::Local(candidate))
}
