// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! PR review policy primitives and subcommands.

use std::fmt;

pub mod json;
pub mod measurements;
pub mod money;
pub mod receipts;

pub const MODELS: [&str; 2] = ["claude-opus-5-5", "claude-sonnet-5-5"];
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
