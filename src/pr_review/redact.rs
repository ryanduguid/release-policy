// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! JSON-escape-aware API error redaction and workflow command hardening.

use std::io::Read;
use std::sync::LazyLock;

use regex::Regex;

use crate::py;

static SECRET_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:sk-ant-|gh[pousr]_|github_pat_)[A-Za-z0-9_-]+").expect("valid secret regex")
});
static WORKFLOW_DELIM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r":{2,}|#{2,}\[").expect("valid workflow delimiter regex"));

/// Verify a single RFC 9110 decimal-digit Content-Length matches `actual_bytes`.
pub fn content_length_ok(raw_values: &[Option<&str>], actual_bytes: usize) -> bool {
    if raw_values.is_empty() {
        return true;
    }
    if raw_values.len() != 1 {
        return false;
    }
    let Some(raw) = raw_values[0] else {
        return false;
    };
    let token = raw.trim_matches([' ', '\t']);
    !token.is_empty()
        && token.len() <= 18
        && token.bytes().all(|b| b.is_ascii_digit())
        && token.parse::<usize>().ok() == Some(actual_bytes)
}

fn read_hex4(chars: &[char]) -> Option<u32> {
    if chars.len() < 4 {
        return None;
    }
    let mut val = 0u32;
    for &ch in &chars[..4] {
        val = (val << 4) | ch.to_digit(16)?;
    }
    Some(val)
}

fn decode_escape_at(chars: &[char], idx: usize) -> Option<(char, usize)> {
    if chars[idx] != '\\' || idx + 1 >= chars.len() {
        return None;
    }
    let simple = match chars[idx + 1] {
        '"' => Some('"'),
        '\\' => Some('\\'),
        '/' => Some('/'),
        'b' => Some('\x08'),
        'f' => Some('\x0c'),
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        _ => None,
    };
    if let Some(ch) = simple {
        return Some((ch, 2));
    }
    if chars[idx + 1] != 'u' {
        return None;
    }
    let first = read_hex4(&chars[idx + 2..])?;
    if (0xD800..=0xDBFF).contains(&first)
        && idx + 12 <= chars.len()
        && chars[idx + 6] == '\\'
        && chars[idx + 7] == 'u'
        && let Some(low) = read_hex4(&chars[idx + 8..]).filter(|v| (0xDC00..=0xDFFF).contains(v))
    {
        let code = 0x10000 + (((first - 0xD800) << 10) | (low - 0xDC00));
        return Some((char::from_u32(code).unwrap_or('\u{FFFD}'), 12));
    }
    Some((char::from_u32(first).unwrap_or('\u{FFFD}'), 6))
}

/// Decode JSON escapes and map each raw char index to its decoded char index.
pub fn decode_json_escapes(raw_text: &str) -> (Vec<char>, Vec<usize>) {
    let raw: Vec<char> = raw_text.chars().collect();
    let mut decoded = Vec::with_capacity(raw.len());
    let mut raw_to_dec = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let dec_idx = decoded.len();
        if let Some((ch, consumed)) = decode_escape_at(&raw, i) {
            decoded.push(ch);
            raw_to_dec.extend(std::iter::repeat_n(dec_idx, consumed));
            i += consumed;
        } else {
            decoded.push(raw[i]);
            raw_to_dec.push(dec_idx);
            i += 1;
        }
    }
    (decoded, raw_to_dec)
}

fn byte_to_char_map(text: &str) -> Vec<usize> {
    let mut map = vec![0; text.len() + 1];
    let mut char_idx = 0;
    for (byte_idx, ch) in text.char_indices() {
        for slot in &mut map[byte_idx..byte_idx + ch.len_utf8()] {
            *slot = char_idx;
        }
        char_idx += 1;
    }
    map[text.len()] = char_idx;
    map
}

fn find_spans(text: &str, key: &str) -> Vec<(usize, usize)> {
    let b2c = byte_to_char_map(text);
    let mut spans: Vec<(usize, usize)> = SECRET_TOKEN_RE
        .find_iter(text)
        .map(|m| (b2c[m.start()], b2c[m.end()]))
        .collect();
    if !key.is_empty() {
        let key_chars = key.chars().count();
        for (char_idx, (byte_idx, _)) in text.char_indices().enumerate() {
            if text[byte_idx..].starts_with(key) {
                spans.push((char_idx, char_idx + key_chars));
            }
        }
    }
    spans
}

fn apply_spans(chars: &[char], mut spans: Vec<(usize, usize)>, safe_len: usize) -> String {
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in spans {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    let mut out = String::new();
    let mut pos = 0;
    for (start, end) in merged {
        if start >= safe_len {
            break;
        }
        out.extend(&chars[pos..start]);
        out.push_str("[redacted]");
        pos = end;
    }
    if pos < safe_len {
        out.extend(&chars[pos..safe_len]);
    }
    out
}

fn harden_workflow_delims(text: &str) -> String {
    WORKFLOW_DELIM_RE
        .replace_all(text, |caps: &regex::Captures<'_>| {
            let mut spaced = String::with_capacity(caps[0].len() * 2);
            for (idx, ch) in caps[0].chars().enumerate() {
                if idx > 0 {
                    spaced.push(' ');
                }
                spaced.push(ch);
            }
            spaced
        })
        .into_owned()
}

/// Read up to the bounded error window from `reader`, enforcing `Content-Length`.
pub fn read_api_error_reader(
    reader: &mut dyn Read,
    cl_headers: &[Option<&str>],
    key: &str,
) -> Option<(Vec<u8>, bool)> {
    let read_limit = 16_384 + (key.len() * 6).max(1024);
    let mut raw = Vec::new();
    if reader
        .take((read_limit + 1) as u64)
        .read_to_end(&mut raw)
        .is_err()
    {
        return None;
    }
    let truncated = raw.len() > read_limit;
    if truncated {
        raw.truncate(read_limit);
    }
    if !truncated && !content_length_ok(cl_headers, raw.len()) {
        return None;
    }
    Some((raw, truncated))
}

/// Read up to the bounded error window from `reader` and sanitise it.
pub fn sanitise_api_error_reader(
    reader: &mut dyn Read,
    cl_headers: &[Option<&str>],
    key: &str,
) -> String {
    let Some((raw, truncated)) = read_api_error_reader(reader, cl_headers, key) else {
        return String::new();
    };
    sanitise_api_error_bytes(&raw, truncated, cl_headers, key)
}

/// Bounded single-line API error text for stderr without credentials or workflow commands.
pub fn sanitise_api_error_bytes(
    raw: &[u8],
    truncated: bool,
    cl_headers: &[Option<&str>],
    key: &str,
) -> String {
    if !truncated && !content_length_ok(cl_headers, raw.len()) {
        return String::new();
    }
    let raw_text = String::from_utf8_lossy(raw);
    let (decoded_chars, raw_to_dec) = decode_json_escapes(&raw_text);
    let decoded_text: String = decoded_chars.iter().collect();
    let mut spans = find_spans(&decoded_text, key);
    for (s, e) in find_spans(&raw_text, key) {
        spans.push((raw_to_dec[s], raw_to_dec[e - 1] + 1));
    }
    let safe_len = if truncated {
        decoded_chars
            .len()
            .saturating_sub(key.chars().count() + 256)
    } else {
        decoded_chars.len()
    };
    let redacted = apply_spans(&decoded_chars, spans, safe_len);
    let collapsed = py::splitlines(&redacted).join(" ");
    let hardened = harden_workflow_delims(&collapsed);
    py::prefix_chars(&hardened, 4096).to_owned()
}
