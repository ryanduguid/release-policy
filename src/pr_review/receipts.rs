// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Sanitised `receipt_journal_v5` schema validation.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use num_traits::ToPrimitive;

use super::json::{StrictValue, parse_strict_bytes};
use super::money::Money;
use super::{
    CALL_FIELDS, MAX_JOURNAL_BYTES, MAX_TOKENS, MODELS, OUTPUT_STATES, RECEIPT_SCHEMA, REJECTIONS,
    ReviewError, STOP_REASONS, TRANSPORT_STATES, USAGE_FIELDS, require,
};
use crate::py;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub thinking_tokens: Option<u64>,
    pub cost: Option<Money>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptCall {
    pub model: String,
    pub chunk_hash: String,
    pub transport_state: String,
    pub output_state: String,
    pub diagnostic_category: Option<String>,
    pub generation_id_sha256: Option<String>,
    pub generation_id_valid: bool,
    pub model_matches: Option<bool>,
    pub stop_reason: Option<String>,
    pub usage: ReceiptUsage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub schema: String,
    pub context_hash: String,
    pub reservation_usd: Money,
    pub finished: bool,
    pub calls: Vec<ReceiptCall>,
    pub updated_at: Option<String>,
}

fn invalid() -> ReviewError {
    ReviewError::new("invalid_measurement_input")
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_updated_at(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() != 20 {
        return false;
    }
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    digits.iter().all(|&i| py::is_decimal(chars[i]))
        && chars[4] == '-'
        && chars[7] == '-'
        && chars[10] == 'T'
        && chars[13] == ':'
        && chars[16] == ':'
        && chars[19] == 'Z'
}

fn as_object(value: &StrictValue) -> Result<&HashMap<String, StrictValue>, ReviewError> {
    match value {
        StrictValue::Object(map) => Ok(map),
        _ => Err(invalid()),
    }
}

fn as_str(value: &StrictValue) -> Result<&str, ReviewError> {
    match value {
        StrictValue::Str(s) => Ok(s),
        _ => Err(invalid()),
    }
}

fn as_opt_str(value: &StrictValue) -> Result<Option<&str>, ReviewError> {
    match value {
        StrictValue::Null => Ok(None),
        StrictValue::Str(s) => Ok(Some(s)),
        _ => Err(invalid()),
    }
}

fn as_bool(value: &StrictValue) -> Result<bool, ReviewError> {
    match value {
        StrictValue::Bool(b) => Ok(*b),
        _ => Err(invalid()),
    }
}

fn as_opt_bool(value: &StrictValue) -> Result<Option<bool>, ReviewError> {
    match value {
        StrictValue::Null => Ok(None),
        StrictValue::Bool(b) => Ok(Some(*b)),
        _ => Err(invalid()),
    }
}

fn as_money(value: &StrictValue) -> Result<Money, ReviewError> {
    let m = match value {
        StrictValue::Int(n) => Money::Int(n.clone()),
        StrictValue::Decimal(d) => Money::Decimal(d.clone()),
        _ => return Err(invalid()),
    };
    require(m.is_valid(), "invalid_measurement_input")?;
    Ok(m)
}

fn as_opt_tokens(value: &StrictValue) -> Result<Option<u64>, ReviewError> {
    match value {
        StrictValue::Null => Ok(None),
        StrictValue::Int(n) => {
            let count = n.to_u64().ok_or_else(invalid)?;
            require(count <= MAX_TOKENS, "invalid_measurement_input")?;
            Ok(Some(count))
        }
        _ => Err(invalid()),
    }
}

fn require_exact_keys(
    map: &HashMap<String, StrictValue>,
    keys: &[&str],
) -> Result<(), ReviewError> {
    require(
        map.len() == keys.len() && keys.iter().all(|k| map.contains_key(*k)),
        "invalid_measurement_input",
    )
}

fn read_bounded(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut raw = Vec::new();
    file.take((MAX_JOURNAL_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    Ok(raw)
}

/// Read and validate one `receipt_journal_v5` file (<= 128 KiB).
pub fn read_receipt(path: &Path) -> Result<Receipt, ReviewError> {
    let raw = read_bounded(path).map_err(|_| invalid())?;
    require(raw.len() <= MAX_JOURNAL_BYTES, "invalid_measurement_input")?;
    let parsed = parse_strict_bytes(&raw)?;
    validate_receipt(&parsed)
}

fn validate_receipt(parsed: &StrictValue) -> Result<Receipt, ReviewError> {
    let map = as_object(parsed)?;
    let has_updated = map.contains_key("updated_at");
    let expected = if has_updated { 6 } else { 5 };
    let required = [
        "schema",
        "context_hash",
        "reservation_usd",
        "finished",
        "calls",
    ];
    require(
        map.len() == expected && required.iter().all(|k| map.contains_key(*k)),
        "invalid_measurement_input",
    )?;
    let schema = as_str(&map["schema"])?;
    let context_hash = as_str(&map["context_hash"])?;
    require(
        schema == RECEIPT_SCHEMA && is_hex64(context_hash),
        "invalid_measurement_input",
    )?;
    let reservation_usd = as_money(&map["reservation_usd"])?;
    let finished = as_bool(&map["finished"])?;
    let updated_at = if has_updated {
        let ts = as_str(&map["updated_at"])?;
        require(is_updated_at(ts), "invalid_measurement_input")?;
        Some(ts.to_owned())
    } else {
        None
    };
    let calls = validate_calls(&map["calls"], finished)?;
    Ok(Receipt {
        schema: schema.to_owned(),
        context_hash: context_hash.to_owned(),
        reservation_usd,
        finished,
        calls,
        updated_at,
    })
}

fn validate_calls(raw: &StrictValue, finished: bool) -> Result<Vec<ReceiptCall>, ReviewError> {
    let StrictValue::Array(items) = raw else {
        return Err(invalid());
    };
    require(
        !items.is_empty() && items.len() <= 24 && items.len().is_multiple_of(2),
        "invalid_measurement_input",
    )?;
    let mut calls = Vec::with_capacity(items.len());
    for item in items {
        calls.push(validate_call(item)?);
    }
    let half = calls.len() / 2;
    let first_ok = calls[..half].iter().all(|c| c.model == MODELS[0]);
    let second_ok = calls[half..].iter().all(|c| c.model == MODELS[1]);
    let chunks_match = calls[..half]
        .iter()
        .zip(&calls[half..])
        .all(|(a, b)| a.chunk_hash == b.chunk_hash);
    require(
        first_ok && second_ok && chunks_match,
        "invalid_measurement_input",
    )?;
    require(
        !finished || calls.iter().all(|c| c.output_state == "valid"),
        "invalid_measurement_input",
    )?;
    Ok(calls)
}

fn validate_call(raw: &StrictValue) -> Result<ReceiptCall, ReviewError> {
    let map = as_object(raw)?;
    require_exact_keys(map, &CALL_FIELDS)?;
    let model = as_str(&map["model"])?;
    let chunk_hash = as_str(&map["chunk_hash"])?;
    let transport = as_str(&map["transport_state"])?;
    let output = as_str(&map["output_state"])?;
    let stop = as_opt_str(&map["stop_reason"])?;
    let gen_valid = as_bool(&map["generation_id_valid"])?;
    let model_matches = as_opt_bool(&map["model_matches"])?;
    let gen_sha = as_opt_str(&map["generation_id_sha256"])?;
    let category = as_opt_str(&map["diagnostic_category"])?;
    require(
        MODELS.contains(&model)
            && is_hex64(chunk_hash)
            && TRANSPORT_STATES.contains(&transport)
            && OUTPUT_STATES.contains(&output)
            && stop.is_none_or(|s| STOP_REASONS.contains(&s))
            && gen_sha.is_none_or(is_hex64),
        "invalid_measurement_input",
    )?;
    validate_diagnostic(transport, output, category)?;
    let usage = validate_usage(&map["usage"])?;
    let call = ReceiptCall {
        model: model.to_owned(),
        chunk_hash: chunk_hash.to_owned(),
        transport_state: transport.to_owned(),
        output_state: output.to_owned(),
        diagnostic_category: category.map(str::to_owned),
        generation_id_sha256: gen_sha.map(str::to_owned),
        generation_id_valid: gen_valid,
        model_matches,
        stop_reason: stop.map(str::to_owned),
        usage,
    };
    validate_call_invariants(&call)?;
    Ok(call)
}

fn validate_diagnostic(
    transport: &str,
    output: &str,
    category: Option<&str>,
) -> Result<(), ReviewError> {
    let ok = (matches!(output, "not_checked" | "valid") && category.is_none())
        || (transport == "response_received"
            && ((output == "invalid" && category.is_some_and(|c| REJECTIONS.contains(&c)))
                || (output == "indeterminate" && category == Some("unexpected_runtime"))));
    require(ok, "invalid_measurement_input")
}

fn validate_call_invariants(call: &ReceiptCall) -> Result<(), ReviewError> {
    if call.transport_state == "not_started" {
        let u = &call.usage;
        require(
            call.output_state == "not_checked"
                && call.stop_reason.is_none()
                && call.generation_id_sha256.is_none()
                && !call.generation_id_valid
                && call.model_matches != Some(true)
                && u.input_tokens.is_none()
                && u.output_tokens.is_none()
                && u.thinking_tokens.is_none()
                && u.cost.is_none(),
            "invalid_measurement_input",
        )?;
    }
    if call.output_state == "valid" {
        let u = &call.usage;
        require(
            call.transport_state == "response_received"
                && call.stop_reason.as_deref() == Some("end_turn")
                && call.generation_id_valid
                && call.generation_id_sha256.is_some()
                && call.model_matches == Some(true)
                && u.input_tokens.is_some()
                && u.output_tokens.is_some()
                && u.cost.is_some(),
            "invalid_measurement_input",
        )?;
    }
    Ok(())
}

fn validate_usage(raw: &StrictValue) -> Result<ReceiptUsage, ReviewError> {
    let map = as_object(raw)?;
    require_exact_keys(map, &USAGE_FIELDS)?;
    let input_tokens = as_opt_tokens(&map["input_tokens"])?;
    let output_tokens = as_opt_tokens(&map["output_tokens"])?;
    let thinking_tokens = as_opt_tokens(&map["thinking_tokens"])?;
    let cost = match &map["cost"] {
        StrictValue::Null => None,
        other => Some(as_money(other)?),
    };
    if let Some(thinking) = thinking_tokens {
        require(
            output_tokens.is_some_and(|out| thinking <= out),
            "invalid_measurement_input",
        )?;
    }
    Ok(ReceiptUsage {
        input_tokens,
        output_tokens,
        thinking_tokens,
        cost,
    })
}
