// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Strict JSON reading (duplicate-key rejection, no NaN/Infinity, exact Decimal
//! floats) and compact canonical JSON writing (`separators=(",", ":")`,
//! `ensure_ascii=False`, `sort_keys=True`, `allow_nan=False`).

use std::collections::HashMap;

use num_bigint::BigInt;
use serde_json::Value;

use super::ReviewError;
use super::money::Decimal;
use crate::{common, py, pyjson};

/// A strictly parsed JSON value keeping integers distinct from decimal floats.
#[derive(Debug)]
pub enum StrictValue {
    Null,
    Bool(bool),
    Int(BigInt),
    Decimal(Decimal),
    Str(String),
    Array(Vec<StrictValue>),
    Object(HashMap<String, StrictValue>),
}

impl Drop for StrictValue {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        drain_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            drain_children(&mut node, &mut stack);
        }
    }
}

fn drain_children(value: &mut StrictValue, stack: &mut Vec<StrictValue>) {
    match value {
        StrictValue::Array(items) => stack.extend(std::mem::take(items)),
        StrictValue::Object(map) => stack.extend(std::mem::take(map).into_values()),
        _ => {}
    }
}

enum Frame {
    Array(Vec<StrictValue>),
    Object(HashMap<String, StrictValue>, String),
}

enum ParseErr {
    Syntax,
    DuplicateKey,
    NonFinite,
}

fn invalid() -> ReviewError {
    ReviewError::new("invalid_measurement_input")
}

fn map_api_err(err: ParseErr) -> ReviewError {
    match err {
        ParseErr::Syntax => ReviewError::new("api_transport_or_json_error"),
        ParseErr::DuplicateKey => ReviewError::new("duplicate_api_json_key"),
        ParseErr::NonFinite => ReviewError::new("non_finite_api_json_number"),
    }
}

/// Detect UTF-8/UTF-16/UTF-32 encoding as Python's `json.loads(bytes)` does.
pub fn decode_json_bytes(raw: &[u8]) -> Result<String, ReviewError> {
    if let Some(rest) = raw.strip_prefix(b"\x00\x00\xfe\xff") {
        return decode_utf32(rest, true);
    }
    if let Some(rest) = raw.strip_prefix(b"\xff\xfe\x00\x00") {
        return decode_utf32(rest, false);
    }
    if let Some(rest) = raw.strip_prefix(b"\xfe\xff") {
        return decode_utf16(rest, true);
    }
    if let Some(rest) = raw.strip_prefix(b"\xff\xfe") {
        return decode_utf16(rest, false);
    }
    if let Some(rest) = raw.strip_prefix(b"\xef\xbb\xbf") {
        return std::str::from_utf8(rest)
            .map(str::to_owned)
            .map_err(|_| invalid());
    }
    if raw.len() >= 4 && raw[0] == 0 {
        return if raw[1] != 0 {
            decode_utf16(raw, true)
        } else {
            decode_utf32(raw, true)
        };
    }
    if raw.len() >= 4 && raw[1] == 0 {
        return if raw[2] != 0 || raw[3] != 0 {
            decode_utf16(raw, false)
        } else {
            decode_utf32(raw, false)
        };
    }
    if raw.len() == 2 && (raw[0] == 0 || raw[1] == 0) {
        return decode_utf16(raw, raw[0] == 0);
    }
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|_| invalid())
}

fn decode_utf16(raw: &[u8], big: bool) -> Result<String, ReviewError> {
    let (chunks, rem) = raw.as_chunks::<2>();
    if !rem.is_empty() {
        return Err(invalid());
    }
    let units = chunks.iter().map(|&c| {
        if big {
            u16::from_be_bytes(c)
        } else {
            u16::from_le_bytes(c)
        }
    });
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .map_err(|_| invalid())
}

fn decode_utf32(raw: &[u8], big: bool) -> Result<String, ReviewError> {
    let (chunks, rem) = raw.as_chunks::<4>();
    if !rem.is_empty() {
        return Err(invalid());
    }
    chunks
        .iter()
        .map(|&bytes| {
            let code = if big {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            };
            char::from_u32(code).ok_or_else(invalid)
        })
        .collect()
}

/// Parse bytes as strict JSON without duplicate keys or NaN/Infinity constants.
pub fn parse_strict_bytes(raw: &[u8]) -> Result<StrictValue, ReviewError> {
    parse_strict_inner(raw).map_err(|_| invalid())
}

/// Parse API response bytes, keeping duplicate-key and non-finite error codes distinct.
pub fn parse_api_json_bytes(raw: &[u8]) -> Result<StrictValue, ReviewError> {
    parse_strict_inner(raw).map_err(map_api_err)
}

fn parse_strict_inner(raw: &[u8]) -> Result<StrictValue, ParseErr> {
    let text = decode_json_bytes(raw).map_err(|_| ParseErr::Syntax)?;
    let chars: Vec<char> = text.chars().collect();
    let mut idx = skip_ws(&chars, 0);
    let mut stack: Vec<Frame> = Vec::new();
    loop {
        let mut value = match next_value_or_open(&chars, &mut idx, &mut stack)? {
            Some(v) => v,
            None => continue,
        };
        if let Some(root) = close_frames(&chars, &mut idx, &mut stack, &mut value)? {
            return Ok(root);
        }
    }
}

fn skip_ws(s: &[char], mut idx: usize) -> usize {
    while idx < s.len() && matches!(s[idx], ' ' | '\t' | '\n' | '\r') {
        idx += 1;
    }
    idx
}

fn read_key(s: &[char], idx: &mut usize) -> Result<String, ParseErr> {
    if *idx >= s.len() || s[*idx] != '"' {
        return Err(ParseErr::Syntax);
    }
    *idx += 1;
    let key = scan_string(s, idx)?;
    *idx = skip_ws(s, *idx);
    if *idx >= s.len() || s[*idx] != ':' {
        return Err(ParseErr::Syntax);
    }
    *idx = skip_ws(s, *idx + 1);
    Ok(key)
}

fn next_value_or_open(
    s: &[char],
    idx: &mut usize,
    stack: &mut Vec<Frame>,
) -> Result<Option<StrictValue>, ParseErr> {
    if *idx >= s.len() {
        return Err(ParseErr::Syntax);
    }
    match s[*idx] {
        '"' => {
            *idx += 1;
            Ok(Some(StrictValue::Str(scan_string(s, idx)?)))
        }
        '{' => {
            *idx = skip_ws(s, *idx + 1);
            if *idx < s.len() && s[*idx] == '}' {
                *idx += 1;
                Ok(Some(StrictValue::Object(HashMap::new())))
            } else {
                let key = read_key(s, idx)?;
                stack.push(Frame::Object(HashMap::new(), key));
                Ok(None)
            }
        }
        '[' => {
            *idx = skip_ws(s, *idx + 1);
            if *idx < s.len() && s[*idx] == ']' {
                *idx += 1;
                Ok(Some(StrictValue::Array(Vec::new())))
            } else {
                stack.push(Frame::Array(Vec::new()));
                Ok(None)
            }
        }
        _ => scan_literal_or_number(s, idx).map(Some),
    }
}

fn close_frames(
    s: &[char],
    idx: &mut usize,
    stack: &mut Vec<Frame>,
    value: &mut StrictValue,
) -> Result<Option<StrictValue>, ParseErr> {
    loop {
        let Some(frame) = stack.last_mut() else {
            if skip_ws(s, *idx) != s.len() {
                return Err(ParseErr::Syntax);
            }
            return Ok(Some(std::mem::replace(value, StrictValue::Null)));
        };
        let closed = match frame {
            Frame::Array(items) => close_array_frame(s, idx, items, value)?,
            Frame::Object(map, key) => close_object_frame(s, idx, map, key, value)?,
        };
        if closed {
            stack.pop();
        } else {
            return Ok(None);
        }
    }
}

fn close_array_frame(
    s: &[char],
    idx: &mut usize,
    items: &mut Vec<StrictValue>,
    value: &mut StrictValue,
) -> Result<bool, ParseErr> {
    items.push(std::mem::replace(value, StrictValue::Null));
    *idx = skip_ws(s, *idx);
    if *idx < s.len() && s[*idx] == ']' {
        *idx += 1;
        *value = StrictValue::Array(std::mem::take(items));
        return Ok(true);
    }
    if *idx >= s.len() || s[*idx] != ',' {
        return Err(ParseErr::Syntax);
    }
    *idx = skip_ws(s, *idx + 1);
    Ok(false)
}

fn close_object_frame(
    s: &[char],
    idx: &mut usize,
    map: &mut HashMap<String, StrictValue>,
    key: &mut String,
    value: &mut StrictValue,
) -> Result<bool, ParseErr> {
    let k = std::mem::take(key);
    let v = std::mem::replace(value, StrictValue::Null);
    if map.insert(k, v).is_some() {
        return Err(ParseErr::DuplicateKey);
    }
    *idx = skip_ws(s, *idx);
    if *idx < s.len() && s[*idx] == '}' {
        *idx += 1;
        *value = StrictValue::Object(std::mem::take(map));
        return Ok(true);
    }
    if *idx >= s.len() || s[*idx] != ',' {
        return Err(ParseErr::Syntax);
    }
    *idx = skip_ws(s, *idx + 1);
    *key = read_key(s, idx)?;
    Ok(false)
}

fn scan_literal_or_number(s: &[char], idx: &mut usize) -> Result<StrictValue, ParseErr> {
    let matches_word = |word: &str| {
        let n = word.len();
        *idx + n <= s.len() && s[*idx..*idx + n].iter().copied().eq(word.chars())
    };
    if matches_word("null") {
        *idx += 4;
        return Ok(StrictValue::Null);
    }
    if matches_word("true") {
        *idx += 4;
        return Ok(StrictValue::Bool(true));
    }
    if matches_word("false") {
        *idx += 5;
        return Ok(StrictValue::Bool(false));
    }
    if matches_word("NaN") || matches_word("Infinity") || matches_word("-Infinity") {
        return Err(ParseErr::NonFinite);
    }
    scan_number(s, idx)
}

fn consume_digits(s: &[char], idx: &mut usize) -> Result<(), ParseErr> {
    if *idx >= s.len() || !s[*idx].is_ascii_digit() {
        return Err(ParseErr::Syntax);
    }
    while *idx < s.len() && s[*idx].is_ascii_digit() {
        *idx += 1;
    }
    Ok(())
}

fn scan_number(s: &[char], idx: &mut usize) -> Result<StrictValue, ParseErr> {
    let start = *idx;
    if s[*idx] == '-' {
        *idx += 1;
        if *idx >= s.len() {
            return Err(ParseErr::Syntax);
        }
    }
    if ('1'..='9').contains(&s[*idx]) {
        consume_digits(s, idx)?;
    } else if s[*idx] == '0' {
        *idx += 1;
    } else {
        return Err(ParseErr::Syntax);
    }
    let mut is_float = false;
    if *idx < s.len() && s[*idx] == '.' {
        is_float = true;
        *idx += 1;
        consume_digits(s, idx)?;
    }
    if *idx < s.len() && matches!(s[*idx], 'e' | 'E') {
        is_float = true;
        *idx += 1;
        if *idx < s.len() && matches!(s[*idx], '+' | '-') {
            *idx += 1;
        }
        consume_digits(s, idx)?;
    }
    let token: String = s[start..*idx].iter().collect();
    if is_float {
        return Ok(StrictValue::Decimal(
            Decimal::parse(&token).map_err(|_| ParseErr::Syntax)?,
        ));
    }
    let digits = token.strip_prefix('-').unwrap_or(&token);
    if digits.len() > py::INT_MAX_STR_DIGITS {
        return Err(ParseErr::Syntax);
    }
    let int = BigInt::parse_bytes(token.as_bytes(), 10).ok_or(ParseErr::Syntax)?;
    Ok(StrictValue::Int(int))
}

fn scan_string(s: &[char], idx: &mut usize) -> Result<String, ParseErr> {
    let mut out = String::new();
    while *idx < s.len() {
        let c = s[*idx];
        *idx += 1;
        if c == '"' {
            return Ok(out);
        }
        if (c as u32) <= 0x1f {
            return Err(ParseErr::Syntax);
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        if *idx >= s.len() {
            return Err(ParseErr::Syntax);
        }
        let esc = s[*idx];
        *idx += 1;
        let ch = match esc {
            '"' => '"',
            '\\' => '\\',
            '/' => '/',
            'b' => '\x08',
            'f' => '\x0c',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => scan_unicode_escape(s, idx)?,
            _ => return Err(ParseErr::Syntax),
        };
        out.push(ch);
    }
    Err(ParseErr::Syntax)
}

fn scan_unicode_escape(s: &[char], idx: &mut usize) -> Result<char, ParseErr> {
    let mut code = read_hex4(s, idx)?;
    if (0xd800..=0xdbff).contains(&code)
        && *idx + 6 <= s.len()
        && s[*idx] == '\\'
        && s[*idx + 1] == 'u'
    {
        *idx += 2;
        let low = read_hex4(s, idx)?;
        if !(0xdc00..=0xdfff).contains(&low) {
            return Err(ParseErr::Syntax);
        }
        code = 0x10000 + (((code - 0xd800) << 10) | (low - 0xdc00));
    }
    char::from_u32(code).ok_or(ParseErr::Syntax)
}

fn read_hex4(s: &[char], idx: &mut usize) -> Result<u32, ParseErr> {
    if *idx + 4 > s.len() {
        return Err(ParseErr::Syntax);
    }
    let mut val = 0u32;
    for &ch in &s[*idx..*idx + 4] {
        val = (val << 4) | ch.to_digit(16).ok_or(ParseErr::Syntax)?;
    }
    *idx += 4;
    Ok(val)
}

/// Compact canonical JSON (`sort_keys=True`, `separators=(",", ":")`,
/// `ensure_ascii=False`, `allow_nan=False`).
pub fn canonical(value: &Value) -> Result<Vec<u8>, ReviewError> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out.into_bytes())
}

pub fn digest(value: &Value) -> Result<String, ReviewError> {
    Ok(common::sha256(&canonical(value)?))
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), ReviewError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::String(s) => pyjson::dump_str(s, false, out),
        Value::Number(n) => {
            let s = n.to_string();
            if s.contains(['.', 'e', 'E']) {
                let f: f64 = s.parse().unwrap_or(f64::INFINITY);
                if !f.is_finite() {
                    return Err(ReviewError::new("non_finite_json_number"));
                }
                out.push_str(&py::float_repr(f));
            } else {
                out.push_str(&s);
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut pairs: Vec<(&String, &Value)> = map.iter().collect();
            pairs.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (k, v)) in pairs.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                pyjson::dump_str(k, false, out);
                out.push(':');
                write_canonical(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}
