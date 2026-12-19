// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! PR review policy primitives and subcommands.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::common;

pub mod benchmark;
pub mod capture;
pub mod gitleaks_v2;
pub mod http;
pub mod json;
pub mod measurements;
pub mod money;
pub mod policy;
pub mod public;
pub mod publish;
pub mod receipts;
pub mod redact;
pub mod scan;

pub const MODELS: [&str; 2] = ["claude-opus-5-5", "claude-sonnet-5-5"];
pub const PR_AGENT_SHA: &str = "06a2991c0ce6b055c77fbcbd7f09faf4c5acfcaf";
pub const GITHUB_API: &str = "https://api.github.com/";
pub const ANTHROPIC_API: &str = "https://api.anthropic.com/v1/";
pub const ANTHROPIC_VERSION: &str = "2026-10-21";
pub const CONTEXT: &str = "Independent PR review (advisory)";
pub const SCANNER_VERSION: &str = "betterleaks/2.0.3";
// config/gitleaks.toml of Gitleaks 8.30.1: the rules this scan ran before Betterleaks.
pub const GITLEAKS_RULES_SHA256: &str =
    "e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf";
// Those rules in Betterleaks v2 syntax, as gitleaks_v2::translate writes them.
pub const GITLEAKS_RULES_V2_SHA256: &str =
    "b3bddf883b8dbd38dcabaffd49a5eeb4d5bf3664605e593774d92fdb748a56f9";
pub const DEFAULT_BETTERLEAKS_CONFIG: &str = ".github/pr-review-betterleaks.toml";
pub const COPY_STRETCH_BYTES: usize = 16_000;
pub const MAX_RESPONSE_BYTES: usize = 12_000_000;
pub const SNAPSHOT_KIND_INSTALLED: &str = "installed_pr_review_v1";
pub const PUBLICATION_CAPABILITY_STATUS: &str = "status";

pub const MAX_JOURNAL_BYTES: usize = 131_072;
pub const RECEIPT_SCHEMA: &str = "receipt_journal_v5";
pub const MEASUREMENTS_SCHEMA: &str = "review_measurements_v2";
pub const MAX_TOKENS: u64 = 1_000_000_000;

pub const STOP_REASONS: [&str; 7] = [
    "end_turn",
    "max_tokens",
    "stop_sequence",
    "tool_use",
    "pause_turn",
    "refusal",
    "model_context_window_exceeded",
];

pub const CALL_FIELDS: [&str; 10] = [
    "model",
    "chunk_hash",
    "transport_state",
    "output_state",
    "diagnostic_category",
    "generation_id_sha256",
    "generation_id_valid",
    "model_matches",
    "stop_reason",
    "usage",
];

pub const REJECTIONS: [&str; 5] = [
    "completion_contract",
    "json_syntax",
    "duplicate_keys",
    "root_or_nesting",
    "strict_schema",
];

pub const TRANSPORT_STATES: [&str; 4] = [
    "not_started",
    "request_intended",
    "response_observed",
    "response_received",
];

pub const OUTPUT_STATES: [&str; 4] = ["not_checked", "valid", "invalid", "indeterminate"];

pub const USAGE_FIELDS: [&str; 4] = ["input_tokens", "output_tokens", "thinking_tokens", "cost"];

/// A sanitised failure code; no remote body or source excerpt belongs here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewError(pub String);

impl ReviewError {
    pub fn new(code: impl Into<String>) -> Self {
        Self(code.into())
    }

    pub fn code(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ReviewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ReviewError {}

pub fn require(condition: bool, code: &str) -> Result<(), ReviewError> {
    if condition {
        Ok(())
    } else {
        Err(ReviewError::new(code))
    }
}

pub(crate) fn runtime_err() -> ReviewError {
    ReviewError::new("invalid_input_or_runtime")
}

pub(crate) fn io_runtime(_: std::io::Error) -> ReviewError {
    runtime_err()
}

pub fn is_full_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_repository(s: &str) -> bool {
    let Some((owner, name)) = s.split_once('/') else {
        return false;
    };
    let valid = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    valid(owner) && valid(name)
}

pub fn is_run_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=20).contains(&bytes.len())
        && (b'1'..=b'9').contains(&bytes[0])
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

pub fn identity_path(snapshot: &Path) -> PathBuf {
    snapshot.with_extension("identity.json")
}

pub fn check_run_attempt() -> Result<(), ReviewError> {
    let attempt = std::env::var("GITHUB_RUN_ATTEMPT").ok();
    let actions = std::env::var("GITHUB_ACTIONS").ok();
    let ok = attempt.as_deref() == Some("1")
        || (attempt.is_none() && actions.as_deref() != Some("true"));
    require(ok, "workflow_rerun_requires_fresh_dispatch")
}

pub(crate) fn read_bounded_bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut raw = Vec::new();
    file.take((MAX_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    Ok(raw)
}

pub fn read_json(path: &Path) -> Result<Value, ReviewError> {
    let raw = read_bounded_bytes(path).map_err(io_runtime)?;
    require(raw.len() <= MAX_RESPONSE_BYTES, "oversized_json")?;
    let Ok(text) = json::decode_json_bytes(&raw) else {
        return Err(runtime_err());
    };
    serde_json::from_str(&text).or(Err(runtime_err()))
}

pub(crate) fn write_atomic_bytes(path: &Path, prefix: &str, bytes: &[u8]) -> std::io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut temp = tempfile::Builder::new()
        .prefix(prefix)
        .tempfile_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

pub fn write_json(path: &Path, value: &Value) -> Result<(), ReviewError> {
    let mut bytes = json::canonical(value)?;
    bytes.push(b'\n');
    write_atomic_bytes(path, ".pr-review-", &bytes).map_err(io_runtime)
}

pub(crate) fn update_context_hash(snapshot: &mut Value) -> Result<(), ReviewError> {
    let map = snapshot.as_object_mut().ok_or_else(runtime_err)?;
    map.shift_remove("context_hash");
    let hash = json::digest(&Value::Object(map.clone()))?;
    map.insert("context_hash".into(), Value::String(hash));
    Ok(())
}

fn write_text_inner(path: &Path, text: &str, append: bool) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if append {
        opts.append(true);
    } else {
        opts.truncate(true);
    }
    let mut file = opts.open(path)?;
    file.write_all(&common::text_bytes(text))
}

pub(crate) fn write_text_file(path: &Path, text: &str, append: bool) -> Result<(), ReviewError> {
    write_text_inner(path, text, append).map_err(io_runtime)
}

pub(crate) fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value, ReviewError> {
    value.get(key).ok_or_else(runtime_err)
}

pub(crate) fn field_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, ReviewError> {
    field(value, key)?.as_str().ok_or_else(runtime_err)
}

pub(crate) fn as_json_int(value: &Value) -> Option<i64> {
    let raw = value.as_number()?.to_string();
    (!raw.contains(['.', 'e', 'E']))
        .then(|| raw.parse::<i64>().ok())
        .flatten()
}

pub(crate) fn as_finite_f64(value: &Value) -> Option<f64> {
    value
        .as_number()?
        .to_string()
        .parse::<f64>()
        .ok()
        .filter(|f| f.is_finite())
}

pub(crate) fn has_exact_keys(map: &Map<String, Value>, keys: &[&str]) -> bool {
    map.len() == keys.len() && keys.iter().all(|k| map.contains_key(*k))
}
