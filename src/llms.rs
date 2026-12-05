// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `check-llms`: keeps a repository's `llms.txt` truthful using only the
//! checkout. The file is untrusted text: reading is bounded, non-UTF-8 is
//! refused, no input panics and the work grows linearly with the input.
//! Every path the check reads or tests passes through [`locate`], which
//! keeps it inside the checkout, and file text echoed in a failure is
//! escaped and cut short.

use crate::Result;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The most bytes read from `llms.txt` or a facts file.
pub const MAX_BYTES: u64 = 1 << 20;
/// The most facts one file may pin; each is one linear search of `llms.txt`.
pub const MAX_FACTS: usize = 100;
/// The most characters of file text echoed in one failure.
const MAX_SHOWN: usize = 80;
const OUTSIDE: &str = "is not a relative path inside the checkout";
const MALFORMED: &str = "is not a well-formed path";

/// `path` as text, refused when larger than [`MAX_BYTES`] or not UTF-8. A
/// leading byte-order mark is dropped.
pub fn read_text(path: &Path, label: &str) -> Result<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("{label}: cannot read: {error}"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(format!("{label}: larger than {MAX_BYTES} bytes"));
    }
    let mut text = String::from_utf8(bytes).map_err(|error| {
        let offset = error.utf8_error().valid_up_to();
        format!("{label}: not UTF-8 (invalid byte at offset {offset})")
    })?;
    if text.starts_with('\u{feff}') {
        text.drain(..'\u{feff}'.len_utf8());
    }
    Ok(text)
}

/// The regular file `name` names in the checkout, as text.
fn read_checkout_file(root: &Path, name: &str, label: &str) -> Result<String> {
    match locate(root, name) {
        Ok(Some(path)) if path.is_file() => read_text(&path, label),
        Ok(Some(_)) => Err(format!("{label}: not a regular file")),
        Ok(None) => Err(format!("{label}: not in the checkout")),
        Err(reason) => Err(format!("{label}: {reason}")),
    }
}

/// The checkout entry `path` (relative, percent-encoded as in a URL) names,
/// or `None` when there is none. The one gate for every path the check
/// touches: `path` is refused by its text alone when it could leave `root`,
/// then walked from `root` one component at a time, refusing any symbolic
/// link, so nothing outside `root` is read or tested.
pub fn locate(root: &Path, path: &str) -> std::result::Result<Option<PathBuf>, &'static str> {
    let path = checkout_relative(path)?;
    let mut current = root.to_path_buf();
    for part in path.split('/').filter(|part| !matches!(*part, "" | ".")) {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(entry) if entry.file_type().is_symlink() => return Err("traverses a symbolic link"),
            Ok(_) => {}
            Err(_) => return Ok(None),
        }
    }
    Ok(Some(current))
}

/// `path` percent-decoded once, refused when it is malformed, still encoded
/// or could name anything outside the checkout: a `..` component, a leading
/// `/`, a backslash or a colon (drive letters, UNC paths, data streams).
fn checkout_relative(path: &str) -> std::result::Result<String, &'static str> {
    let path = percent_decoded(path).ok_or(MALFORMED)?;
    if path.chars().any(|c| c.is_control() || c == '%') {
        return Err(MALFORMED);
    }
    if path.starts_with('/') || path.contains(['\\', ':']) || path.split('/').any(|p| p == "..") {
        return Err(OUTSIDE);
    }
    Ok(path)
}

/// `text` with each `%XX` escape decoded, if every escape is two hex digits
/// and the result is UTF-8.
fn percent_decoded(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let hex = bytes.get(at + 1..at + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            decoded.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            at += 3;
        } else {
            decoded.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

/// `text` for a failure line: control characters escaped, so the file cannot
/// forge or erase output lines, and cut to [`MAX_SHOWN`] characters, so the
/// failures stay linear in the input.
fn shown(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().take(MAX_SHOWN) {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    if text.chars().nth(MAX_SHOWN).is_some() {
        out.push('…');
    }
    out
}

/// Every failure of `root/llms.txt`, and of `facts` (a checkout file) when
/// given, one line each as `FILE:LINE: message` or `FILE: message`. `repo`
/// (`OWNER/NAME`) marks the GitHub blob and tree links that must name paths
/// in the checkout.
pub fn check_checkout(
    root: &Path,
    facts: Option<&Path>,
    repo: Option<&str>,
) -> Result<Vec<String>> {
    let text = read_checkout_file(root, "llms.txt", "llms.txt")?;
    let mut failures: Vec<String> = check(&text, repo, root)
        .into_iter()
        .map(|failure| format!("llms.txt:{failure}"))
        .collect();
    if let Some(facts) = facts {
        let name = facts.to_string_lossy();
        let label = shown(&name);
        match read_checkout_file(root, &name, &label) {
            Ok(facts) => failures.extend(check_facts(&text, &facts, &label)),
            Err(error) => failures.push(error),
        }
    }
    Ok(failures)
}

/// The rule failures in `text` as `LINE: message`; named paths are looked up
/// under `root`.
pub fn check(text: &str, repo: Option<&str>, root: &Path) -> Vec<String> {
    let lines = content(text);
    let mut failures = layout_failures(&lines);
    failures.extend(link_failures(&lines, repo, root));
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

/// The link text, target, bare `http://` and per-section duplicate rules.
fn link_failures(lines: &[(usize, &str)], repo: Option<&str>, root: &Path) -> Vec<String> {
    let mut failures = Vec::new();
    let mut targets: HashMap<&str, usize> = HashMap::new();
    for &(number, line) in lines {
        if let Some((2, _)) = heading(line) {
            targets.clear();
        }
        let (found, insecure) = links(line);
        for (label, target) in found {
            let shown_target = shown(target);
            if label.trim().is_empty() {
                failures.push(format!("{number}: a link to '{shown_target}' has no text"));
            }
            if let Some(failure) = target_failure(target, repo, root) {
                failures.push(format!("{number}: '{shown_target}' {failure}"));
            }
            if let Some(at) = targets.insert(target, number) {
                targets.insert(target, at);
                failures.push(format!(
                    "{number}: duplicate link target '{shown_target}' in this section (first on line {at})"
                ));
            }
        }
        failures.extend(
            insecure
                .into_iter()
                .map(|url| format!("{number}: '{}' is not https", shown(url))),
        );
    }
    failures
}

/// Each `key: value` line of `facts` whose value is not in the visible text
/// of `text` as whole words, and each line that is not `key: value`, repeats
/// a key or passes [`MAX_FACTS`], as `LABEL:LINE: message`.
pub fn check_facts(text: &str, facts: &str, label: &str) -> Vec<String> {
    let shown_words = words(&visible(text));
    let mut keys: HashMap<&str, usize> = HashMap::new();
    let mut failures = Vec::new();
    for (number, line) in (1..).zip(facts.lines()) {
        let Some((key, value)) = line.split_once(':') else {
            if !line.trim().is_empty() {
                failures.push(format!("{label}:{number}: expected 'key: value'"));
            }
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let (key_shown, value_shown) = (shown(key), shown(value));
        if key.is_empty() || value.is_empty() {
            failures.push(format!("{label}:{number}: expected 'key: value'"));
        } else if let Some(&first) = keys.get(key) {
            failures.push(format!(
                "{label}:{number}: duplicate key '{key_shown}' (first on line {first})"
            ));
        } else if keys.len() == MAX_FACTS {
            failures.push(format!("{label}:{number}: more than {MAX_FACTS} facts"));
            break;
        } else {
            keys.insert(key, number);
            let wanted = words(value);
            if wanted.len() == 1 {
                failures.push(format!(
                    "{label}:{number}: {key_shown}: '{value_shown}' holds no word to match"
                ));
            } else if !shown_words.contains(&wanted) {
                failures.push(format!(
                    "{label}:{number}: {key_shown}: '{value_shown}' does not appear in llms.txt as whole words"
                ));
            }
        }
    }
    if facts.trim().is_empty() {
        failures.push(format!("{label}: holds no 'key: value' lines"));
    }
    failures
}

/// `text` without fenced code or HTML comments, so a figure kept only there
/// cannot satisfy a fact.
fn visible(text: &str) -> String {
    let mut out = String::new();
    let mut commented = false;
    for (_, mut rest) in content(text) {
        loop {
            let marker = if commented { "-->" } else { "<!--" };
            let Some(at) = rest.find(marker) else {
                if !commented {
                    out.push_str(rest);
                }
                break;
            };
            if !commented {
                out.push_str(&rest[..at]);
            }
            rest = &rest[at + marker.len()..];
            commented = !commented;
        }
        out.push('\n');
    }
    out
}

/// The words of `text`, each closed by `\u{1}` and the whole opened by one,
/// so a substring search matches whole words only. A word is a run of
/// alphanumeric characters joined across a `.`, `,`, `-`, `_`, `/` or `:`
/// with an alphanumeric character on each side: `1.2.30`, `1,830` and
/// `2026-12-06` are single words.
fn words(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::from('\u{1}');
    for (at, &c) in chars.iter().enumerate() {
        let joins = matches!(c, '.' | ',' | '-' | '_' | '/' | ':')
            && at > 0
            && chars[at - 1].is_alphanumeric()
            && chars.get(at + 1).is_some_and(|next| next.is_alphanumeric());
        if c.is_alphanumeric() || joins {
            out.push(c);
        } else if !out.ends_with('\u{1}') {
            out.push('\u{1}');
        }
    }
    if !out.ends_with('\u{1}') {
        out.push('\u{1}');
    }
    out
}

/// An ATX heading's level and trimmed title.
fn heading(line: &str) -> Option<(usize, &str)> {
    let level = line.bytes().take_while(|&byte| byte == b'#').count();
    let rest = &line[level..];
    (level > 0 && (rest.is_empty() || rest.starts_with([' ', '\t']))).then(|| (level, rest.trim()))
}

/// Each inline Markdown link's text and target on `line`, and each bare
/// `http://` URL, outside code spans. One pass: brackets are paired first.
fn links(line: &str) -> (Vec<(&str, &str)>, Vec<&str>) {
    let bytes = line.as_bytes();
    let partner = partners(bytes);
    let (mut found, mut insecure, mut code, mut at) = (Vec::new(), Vec::new(), false, 0);
    while at < bytes.len() {
        if bytes[at] == b'`' {
            code = !code;
        } else if !code {
            if bytes[at] == b'['
                && let Some((label, target, end)) = link_at(line, &partner, at)
            {
                found.push((label, target));
                at = end;
                continue;
            }
            if bytes[at..].starts_with(b"http://") {
                let end = line[at..]
                    .find(|c: char| c.is_whitespace() || "<>()\"'`".contains(c))
                    .map_or(line.len(), |length| at + length);
                insecure.push(&line[at..end]);
                at = end;
                continue;
            }
        }
        at += 1;
    }
    (found, insecure)
}

/// For each `[` and `(` in `bytes`, the index of the `]` or `)` closing it,
/// paired with one stack for each kind.
fn partners(bytes: &[u8]) -> Vec<Option<usize>> {
    let mut partner = vec![None; bytes.len()];
    let (mut square, mut round) = (Vec::new(), Vec::new());
    for (at, &byte) in bytes.iter().enumerate() {
        let open = match byte {
            b'[' => {
                square.push(at);
                None
            }
            b'(' => {
                round.push(at);
                None
            }
            b']' => square.pop(),
            b')' => round.pop(),
            _ => None,
        };
        if let Some(open) = open {
            partner[open] = Some(at);
        }
    }
    partner
}

/// The link opening at the `[` at `open`, with the index just past it.
fn link_at<'a>(
    line: &'a str,
    partner: &[Option<usize>],
    open: usize,
) -> Option<(&'a str, &'a str, usize)> {
    let close = partner[open]?;
    if line.as_bytes().get(close + 1) != Some(&b'(') {
        return None;
    }
    let end = partner[close + 1]?;
    let inner = line[close + 2..end].trim();
    let target = match inner.strip_prefix('<') {
        Some(bracketed) => bracketed.split('>').next().unwrap_or_default(),
        None => inner.split_whitespace().next().unwrap_or_default(),
    };
    Some((&line[open + 1..close], target, end + 1))
}

/// Why `target` fails, if it does: an absolute URL must be well-formed
/// `https`, and a relative path, or a path in this repository named by a
/// GitHub link, must exist in the checkout.
fn target_failure(target: &str, repo: Option<&str>, root: &Path) -> Option<String> {
    if target.is_empty() {
        return Some("is an empty target".into());
    }
    let path = if let Some(rest) = target.strip_prefix("https://") {
        let host = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
        if !valid_host(host)
            || target
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | '\\'))
        {
            return Some("is not a well-formed https URL".into());
        }
        repo.and_then(|repo| repo_path(rest, repo))?
    } else {
        let scheme = target.split_once(':').is_some_and(|(scheme, _)| {
            scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        });
        if scheme || target.starts_with("//") {
            return Some("is not an absolute https URL".into());
        }
        &target[..target.find(['?', '#']).unwrap_or(target.len())]
    };
    match locate(root, path) {
        Ok(Some(_)) => None,
        Ok(None) => Some("is not in the checkout".into()),
        Err(reason) => Some(reason.into()),
    }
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

#[cfg(test)]
#[path = "llms_safety_tests.rs"]
mod safety_tests;
