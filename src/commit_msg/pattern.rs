// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Python `re` and `unicodedata` behaviour for the commit-msg check.

use crate::py;
use crate::pyunicodedata as data;
use fancy_regex::{Captures, Regex, RegexBuilder};

/// Python's `re` has no backtracking limit; fancy-regex's default would
/// refuse a long line that Python checks.
pub(super) fn compile(pattern: &str, ignore_case: bool) -> Regex {
    RegexBuilder::new(&py_re(pattern, ignore_case))
        .backtrack_limit(usize::MAX)
        .build()
        .expect("the attribution patterns compile")
}

/// A match's result. fancy-regex's VM stack holds 1,000,000 entries, so a
/// line of more word characters than that fails where Python's re answers;
/// the failure unwinds to `run`, past the panic hook, and refuses the commit.
pub(super) fn checked<T>(result: Result<T, fancy_regex::Error>) -> T {
    result.unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error)))
}

/// `re.match`: anchored at the start.
pub(super) fn compile_match(pattern: &str, ignore_case: bool) -> Regex {
    compile(&format!(r"\A(?:{pattern})"), ignore_case)
}

/// `re.fullmatch`: anchored at both ends.
pub(super) fn compile_full(pattern: &str, ignore_case: bool) -> Regex {
    compile(&format!(r"\A(?:{pattern})\z"), ignore_case)
}

/// The stand-in for every non-ASCII word character but U+0131 in the text the
/// patterns match: a letter with no case partner and no decomposition.
const STAND_IN: char = '\u{1C0}';

/// Python's `\w` on text `for_matching` gave: ASCII word characters, U+0131
/// (an `i` under `re.I`) and the stand-in. CPython's own table has 779 ranges,
/// and copying it into each `\w` made building the patterns the cost of a run.
const WORD: &str = r"0-9A-Za-z_\x{131}\x{1C0}";

/// The text the patterns match: each non-ASCII word character except U+0131
/// becomes the stand-in. No pattern names a non-ASCII word character
/// (`assert_not_word`), so the patterns tell them apart only as word
/// characters and answer the same on either text. Other characters stay.
pub(super) fn for_matching(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii() || c == '\u{131}' || !py::in_table(c as u32, crate::pyunicode::WORD) {
                c
            } else {
                STAND_IN
            }
        })
        .collect()
}

/// A pattern literal must not be a non-ASCII word character, which
/// `for_matching` replaces.
fn assert_not_word(c: char) {
    assert!(
        c.is_ascii() || !py::in_table(c as u32, crate::pyunicode::WORD),
        "a pattern names the word character {c:?}, which for_matching replaces"
    );
}

/// One escape after a backslash: `\w` and `\b` for `for_matching` text, `\s`
/// as CPython's table gives it, `\uXXXX` and `\UXXXXXXXX` in fancy-regex's
/// spelling.
fn push_escape(out: &mut String, chars: &mut std::str::Chars, class: bool) {
    let escape = chars.next().expect("no pattern ends on a backslash");
    match escape {
        'w' | 's' => {
            let body = if escape == 'w' {
                WORD.to_string()
            } else {
                py::class_body(crate::pyunicode::SPACE)
            };
            if class {
                out.push_str(&body);
            } else {
                out.push_str(&format!("[{body}]"));
            }
        }
        'b' => out.push_str(&format!(
            "(?:(?<=[{WORD}])(?![{WORD}])|(?<![{WORD}])(?=[{WORD}]))"
        )),
        'u' | 'U' => {
            let digits: String = chars.take(if escape == 'u' { 4 } else { 8 }).collect();
            let literal = u32::from_str_radix(&digits, 16).expect("a hexadecimal escape");
            assert_not_word(char::from_u32(literal).expect("a scalar value"));
            out.push_str(&format!("\\x{{{digits}}}"));
        }
        _ => {
            out.push('\\');
            out.push(escape);
        }
    }
}

/// A Python `str` pattern as a fancy-regex pattern for `for_matching` text.
pub(super) fn py_re(pattern: &str, ignore_case: bool) -> String {
    let pattern = pattern.replace(r"[\W_]", &format!("(?:[^{WORD}]|_)"));
    let mut out = String::from(if ignore_case { "(?i)" } else { "" });
    let mut chars = pattern.chars();
    let mut class = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => push_escape(&mut out, &mut chars, class),
            // A group name is copied as written, never case-widened.
            '<' if out.ends_with("(?P") => {
                out.push('<');
                for name in chars.by_ref() {
                    out.push(name);
                    if name == '>' {
                        break;
                    }
                }
            }
            '[' if !class => {
                class = true;
                out.push('[');
            }
            ']' if class => {
                class = false;
                out.push(']');
            }
            'i' | 'I' if ignore_case && !class => out.push_str("[i\u{131}]"),
            'z' if ignore_case && class && out.ends_with("a-") => out.push_str("z\u{131}"),
            _ => {
                assert_not_word(c);
                out.push(c);
            }
        }
    }
    out
}

/// `re.finditer`, returning each match's captures. After an empty match the
/// search moves on one character, as Python's does.
pub(super) fn finditer<'t>(regex: &Regex, text: &'t str) -> Vec<Captures<'t, str>> {
    let mut found = Vec::new();
    let mut pos = 0;
    while pos <= text.len() {
        let Some(captures) = checked(regex.captures_from_pos(text, pos)) else {
            break;
        };
        let (start, end) = span(&captures);
        pos = end;
        if start == end {
            pos += text[end..].chars().next().map_or(1, char::len_utf8);
        }
        found.push(captures);
    }
    found
}

pub(super) fn search(regex: &Regex, text: &str) -> bool {
    checked(regex.is_match(text))
}

/// The end of a `re.match` on `text`, if it matches.
pub(super) fn match_end(regex: &Regex, text: &str) -> Option<usize> {
    checked(regex.find(text)).map(|found| found.end())
}

/// `re.split(regex, text)[-1]`.
pub(super) fn last_split<'t>(regex: &Regex, text: &'t str) -> &'t str {
    let end = finditer(regex, text)
        .last()
        .map_or(0, |found| found.get(0).expect("group 0 is the match").end());
    &text[end..]
}

pub(super) fn span(captures: &Captures<'_, str>) -> (usize, usize) {
    let whole = captures.get(0).expect("group 0 is the match");
    (whole.start(), whole.end())
}

pub(super) fn lstrip(text: &str) -> &str {
    text.trim_start_matches(py::is_space)
}

/// Visible letters without hidden characters or combining marks: NFKD, then
/// whitespace as a space and dashes as a hyphen.
pub(super) fn comparable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut keep = |c: char| {
        if (py::is_printable(c) || py::is_space(c)) && !py::in_table(c as u32, data::MARK) {
            out.push(if py::is_space(c) {
                ' '
            } else if py::in_table(c as u32, data::DASH) {
                '-'
            } else {
                c
            });
        }
    };
    for c in text.chars() {
        let cp = c as u32;
        if (0xAC00..=0xD7A3).contains(&cp) {
            // Hangul syllables decompose by arithmetic, not by table.
            let s = cp - 0xAC00;
            keep(char::from_u32(0x1100 + s / 588).expect("a leading jamo"));
            keep(char::from_u32(0x1161 + s % 588 / 28).expect("a vowel jamo"));
            if !s.is_multiple_of(28) {
                keep(char::from_u32(0x11A7 + s % 28).expect("a trailing jamo"));
            }
        } else {
            match data::NFKD.binary_search_by_key(&cp, |&(key, _)| key) {
                Ok(index) => data::NFKD[index].1.chars().for_each(&mut keep),
                Err(_) => keep(c),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// For every scalar value, the narrow `\w` on the `for_matching` text
    /// answers as CPython's `\w` table does on the character itself, in both
    /// case modes and inside a class, and only word characters are replaced.
    #[test]
    fn the_word_class_on_mapped_text_is_pythons_on_the_original() {
        let word = [false, true].map(|i| [compile_full(r"\w", i), compile_full(r"[\w]", i)]);
        let not_word = [false, true].map(|i| compile_full(r"[\W_]", i));
        for c in (0..=0x10FFFF).filter_map(char::from_u32) {
            let python = py::in_table(c as u32, crate::pyunicode::WORD);
            let mapped = for_matching(c.encode_utf8(&mut [0; 4]));
            let kept = !python || c.is_ascii() || c == '\u{131}';
            assert_eq!(mapped.chars().eq([c]), kept, "{c:?}");
            assert!(kept || mapped == STAND_IN.to_string(), "{c:?}");
            for rx in word.iter().flatten() {
                assert_eq!(search(rx, &mapped), python, "{c:?}");
            }
            for rx in &not_word {
                assert_eq!(search(rx, &mapped), !python || c == '_', "{c:?}");
            }
        }
        // The stand-in matches no ASCII letter, however the case is set.
        assert!(!search(&compile("[a-z]", true), &STAND_IN.to_string()));
    }

    #[test]
    #[should_panic(expected = "a pattern names the word character")]
    fn a_pattern_may_not_name_a_word_character_for_matching_replaces() {
        py_re("caf\u{e9}", false);
    }
}
