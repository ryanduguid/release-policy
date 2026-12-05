// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `check-llms`: keeps a repository's `llms.txt` truthful using only the
//! checkout. The file is untrusted text: reading is bounded, non-UTF-8 is
//! refused and no input panics.

use crate::Result;
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

/// The most bytes read from `llms.txt` or a facts file.
pub const MAX_BYTES: u64 = 1 << 20;

/// `path` as text, refused when larger than [`MAX_BYTES`] or not UTF-8.
pub fn read_text(path: &Path, label: &str) -> Result<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("{label}: cannot read: {error}"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(format!("{label}: larger than {MAX_BYTES} bytes"));
    }
    String::from_utf8(bytes).map_err(|error| {
        let offset = error.utf8_error().valid_up_to();
        format!("{label}: not UTF-8 (invalid byte at offset {offset})")
    })
}

/// Every failure of `root/llms.txt`, and of `facts` when given, one line each
/// as `FILE:LINE: message`. `repo` (`OWNER/NAME`) marks the GitHub blob and
/// tree links that must name paths in the checkout.
pub fn check_checkout(
    root: &Path,
    facts: Option<&Path>,
    repo: Option<&str>,
) -> Result<Vec<String>> {
    let text = read_text(&root.join("llms.txt"), "llms.txt")?;
    let mut failures: Vec<String> = check(&text, repo, |path| root.join(path).exists())
        .into_iter()
        .map(|failure| format!("llms.txt:{failure}"))
        .collect();
    if let Some(facts) = facts {
        let label = facts.display().to_string();
        failures.extend(check_facts(
            &text,
            &read_text(&root.join(facts), &label)?,
            &label,
        ));
    }
    Ok(failures)
}

/// The rule failures in `text` as `LINE: message`. `exists` answers whether a
/// checkout-relative path exists.
pub fn check(text: &str, repo: Option<&str>, exists: impl Fn(&str) -> bool) -> Vec<String> {
    let lines = content(text);
    let mut failures = layout_failures(&lines);
    failures.extend(link_failures(&lines, repo, &exists));
    failures
}

/// The numbered non-blank lines outside fenced code.
fn content(text: &str) -> Vec<(usize, &str)> {
    let mut fenced = false;
    (1..)
        .zip(text.lines())
        .filter(|(_, line)| {
            let fence = line.trim_start().starts_with("```");
            fenced ^= fence;
            !fenced && !fence && !line.trim().is_empty()
        })
        .collect()
}

/// The H1 and blockquote summary rules.
fn layout_failures(lines: &[(usize, &str)]) -> Vec<String> {
    let Some(&(first, line)) = lines.first() else {
        return vec!["1: empty; llms.txt must start with an H1 '# <title>'".into()];
    };
    let mut failures = Vec::new();
    match heading(line) {
        Some((1, title)) => {
            if title.is_empty() {
                failures.push(format!("{first}: the H1 has no title"));
            }
            let (at, summary) = lines.get(1).copied().unwrap_or((first, ""));
            if summary
                .strip_prefix('>')
                .is_none_or(|summary| summary.trim().is_empty())
            {
                failures.push(format!(
                    "{at}: the H1 must be followed by a blockquote summary '> ...'"
                ));
            }
        }
        _ => failures.push(format!(
            "{first}: the first non-blank line must be an H1 '# <title>'"
        )),
    }
    let mut h1s = lines
        .iter()
        .filter(|(_, line)| matches!(heading(line), Some((1, _))));
    if let Some((at, _)) = h1s.next() {
        failures.extend(h1s.map(|(number, _)| {
            format!("{number}: a second H1 (the first is on line {at}); llms.txt has exactly one")
        }));
    }
    failures
}

/// The link text, target and per-section duplicate rules.
fn link_failures(
    lines: &[(usize, &str)],
    repo: Option<&str>,
    exists: &impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut failures = Vec::new();
    let mut section = String::from("(before the first section)");
    let mut targets: HashMap<&str, usize> = HashMap::new();
    for &(number, line) in lines {
        if let Some((2, title)) = heading(line) {
            section = format!("## {title}");
            targets.clear();
        }
        for (label, target) in links(line) {
            if label.trim().is_empty() {
                failures.push(format!("{number}: a link to '{target}' has no text"));
            }
            if let Some(failure) = target_failure(target, repo, exists) {
                failures.push(format!("{number}: {failure}"));
            }
            if let Some(at) = targets.insert(target, number) {
                targets.insert(target, at);
                failures.push(format!(
                    "{number}: duplicate link target '{target}' in {section} (first on line {at})"
                ));
            }
        }
    }
    failures
}

/// Each `key: value` line of `facts` whose value is not verbatim in `text`,
/// and each line that is not `key: value`, as `LABEL:LINE: message`.
pub fn check_facts(text: &str, facts: &str, label: &str) -> Vec<String> {
    let mut failures: Vec<String> = (1..)
        .zip(facts.lines())
        .filter(|(_, line)| !line.trim().is_empty())
        .filter_map(|(number, line)| match line.split_once(':') {
            Some((key, value)) if !key.trim().is_empty() && !value.trim().is_empty() => {
                let (key, value) = (key.trim(), value.trim());
                (!text.contains(value)).then(|| {
                    format!("{label}:{number}: {key}: '{value}' does not appear in llms.txt")
                })
            }
            _ => Some(format!("{label}:{number}: expected 'key: value'")),
        })
        .collect();
    if facts.trim().is_empty() {
        failures.push(format!("{label}: holds no 'key: value' lines"));
    }
    failures
}

/// An ATX heading's level and trimmed title.
fn heading(line: &str) -> Option<(usize, &str)> {
    let level = line.bytes().take_while(|&byte| byte == b'#').count();
    let rest = &line[level..];
    (level > 0 && (rest.is_empty() || rest.starts_with([' ', '\t']))).then(|| (level, rest.trim()))
}

/// Each inline Markdown link's text and target on `line`, outside code spans.
fn links(line: &str) -> Vec<(&str, &str)> {
    let bytes = line.as_bytes();
    let (mut found, mut code, mut at) = (Vec::new(), false, 0);
    while at < bytes.len() {
        if bytes[at] == b'`' {
            code = !code;
        } else if bytes[at] == b'['
            && !code
            && let Some((label, target, end)) = link_at(line, at)
        {
            found.push((label, target));
            at = end;
            continue;
        }
        at += 1;
    }
    found
}

/// The link opening at the `[` at `open`, with the index just past it.
fn link_at(line: &str, open: usize) -> Option<(&str, &str, usize)> {
    let close = matching(line, open, b'[', b']')?;
    if line.as_bytes().get(close + 1) != Some(&b'(') {
        return None;
    }
    let end = matching(line, close + 1, b'(', b')')?;
    let inner = line[close + 2..end].trim();
    let target = match inner.strip_prefix('<') {
        Some(bracketed) => bracketed.split('>').next().unwrap_or_default(),
        None => inner.split_whitespace().next().unwrap_or_default(),
    };
    Some((&line[open + 1..close], target, end + 1))
}

/// The index of the byte closing the `up` at `open`.
fn matching(line: &str, open: usize, up: u8, down: u8) -> Option<usize> {
    let mut depth = 0_usize;
    for (at, &byte) in line.as_bytes().iter().enumerate().skip(open) {
        if byte == up {
            depth += 1;
        } else if byte == down {
            depth -= 1;
            if depth == 0 {
                return Some(at);
            }
        }
    }
    None
}

/// Why `target` fails, if it does: an absolute URL must be well-formed
/// `https`, and a relative path, or a path in this repository named by a
/// GitHub link, must exist in the checkout.
fn target_failure(
    target: &str,
    repo: Option<&str>,
    exists: &impl Fn(&str) -> bool,
) -> Option<String> {
    if target.is_empty() {
        return Some("a link has an empty target".into());
    }
    if let Some(rest) = target.strip_prefix("https://") {
        let host = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
        if !valid_host(host)
            || target
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | '\\'))
        {
            return Some(format!("'{target}' is not a well-formed https URL"));
        }
        let path = repo.and_then(|repo| repo_path(rest, repo))?;
        return (!path.is_empty() && !exists(path))
            .then(|| format!("'{target}' names '{path}', which is not in the checkout"));
    }
    let scheme = target.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    });
    if scheme || target.starts_with("//") {
        return Some(format!("'{target}' is not an absolute https URL"));
    }
    let path = &target[..target.find(['?', '#']).unwrap_or(target.len())];
    if path.contains('\\') {
        return Some(format!("'{target}' is not a well-formed path"));
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.pop().is_none() => {
                return Some(format!("'{target}' leaves the checkout"));
            }
            ".." => {}
            _ => parts.push(part),
        }
    }
    let path = parts.join("/");
    (!exists(&path)).then(|| format!("'{target}' is not in the checkout"))
}

/// A DNS host name with an optional port.
fn valid_host(host: &str) -> bool {
    let (name, port) = host.split_once(':').unwrap_or((host, "1"));
    let label_ok = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    name.contains('.')
        && name.split('.').all(label_ok)
        && (1..=5).contains(&port.len())
        && port.bytes().all(|byte| byte.is_ascii_digit())
}

/// The checkout path a `github.com/OWNER/NAME/(blob|tree)/REF/PATH` URL (after
/// `https://`) names, when it is this repository's.
fn repo_path<'a>(rest: &'a str, repo: &str) -> Option<&'a str> {
    let prefix = format!("github.com/{repo}/");
    let after = rest
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(&prefix))
        .map(|_| &rest[prefix.len()..])?;
    let after = after
        .strip_prefix("blob/")
        .or_else(|| after.strip_prefix("tree/"))?;
    let (_, path) = after.split_once('/')?;
    Some(&path[..path.find(['?', '#']).unwrap_or(path.len())])
}

#[cfg(test)]
#[path = "llms_tests.rs"]
mod tests;
