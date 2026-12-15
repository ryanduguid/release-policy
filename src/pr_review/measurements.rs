// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Summarise explicitly selected sanitised receipts without source or model calls.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use super::json::canonical;
use super::money::{Decimal, MONEY_PREC};
pub use super::receipts::{Receipt, ReceiptCall, ReceiptUsage, read_receipt};
use super::{MEASUREMENTS_SCHEMA, MODELS, ReviewError, require};
use crate::py;

fn is_attempt_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn ratio(numerator: u64, denominator: u64) -> Value {
    let fraction = if denominator == 0 {
        Value::Null
    } else {
        json!(numerator as f64 / denominator as f64)
    };
    json!({
        "numerator": numerator,
        "denominator": denominator,
        "fraction": fraction,
    })
}

/// Read and deduplicate receipts by immutable local attempt identifier.
pub fn read_attempts(
    inputs: &[(String, PathBuf)],
) -> Result<(Vec<(String, Receipt)>, usize), ReviewError> {
    let mut order: Vec<(String, Receipt)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut copies = 0usize;
    for (identifier, path) in inputs {
        require(is_attempt_id(identifier), "invalid_measurement_attempt")?;
        let data = read_receipt(path)?;
        if let Some(&slot) = index.get(identifier) {
            require(order[slot].1 == data, "conflicting_measurement_attempt")?;
            copies += 1;
        } else {
            index.insert(identifier.clone(), order.len());
            order.push((identifier.clone(), data));
        }
    }
    require(!order.is_empty(), "empty_measurement_input")?;
    Ok((order, copies))
}

#[derive(Default)]
struct ModelStats {
    planned: u64,
    attempted: u64,
    unstarted: u64,
    received: u64,
    normal_stop: u64,
    valid: u64,
    invalid: u64,
    indeterminate: u64,
    not_checked: u64,
    known_bills: u64,
    unknown_bills: u64,
    rejections: BTreeMap<String, u64>,
}

fn tally_model(
    model: &str,
    attempts: &[(String, Receipt)],
    generations: &mut HashMap<String, u64>,
) -> (Value, Decimal, u64) {
    let mut stats = ModelStats::default();
    let mut cost = Decimal::zero();
    for (_, journal) in attempts {
        for call in journal.calls.iter().filter(|c| c.model == model) {
            record_call(call, &mut stats, &mut cost, generations);
        }
    }
    let summary = json!({
        "counts": {
            "planned": stats.planned,
            "attempted": stats.attempted,
            "unstarted": stats.unstarted,
            "received": stats.received,
            "normal_stop": stats.normal_stop,
            "valid": stats.valid,
            "invalid": stats.invalid,
            "indeterminate": stats.indeterminate,
            "not_checked": stats.not_checked,
            "known_bills": stats.known_bills,
            "unknown_bills": stats.unknown_bills,
        },
        "rejections": stats.rejections,
        "known_billed_subtotal_usd": cost.to_string(),
        "accepted_per_planned_call": ratio(stats.valid, stats.planned),
        "accepted_per_received_call": ratio(stats.valid, stats.received),
    });
    (summary, cost, stats.unknown_bills)
}

fn record_call(
    call: &ReceiptCall,
    stats: &mut ModelStats,
    cost: &mut Decimal,
    generations: &mut HashMap<String, u64>,
) {
    stats.planned += 1;
    let started = call.transport_state != "not_started";
    if started {
        stats.attempted += 1;
    } else {
        stats.unstarted += 1;
    }
    stats.received += u64::from(call.transport_state == "response_received");
    match call.output_state.as_str() {
        "valid" => stats.valid += 1,
        "invalid" => stats.invalid += 1,
        "indeterminate" => stats.indeterminate += 1,
        _ => stats.not_checked += 1,
    }
    stats.normal_stop += u64::from(call.stop_reason.as_deref() == Some("end_turn"));
    if let Some(cat) = &call.diagnostic_category {
        *stats.rejections.entry(cat.clone()).or_insert(0) += 1;
    }
    if let Some(bill) = &call.usage.cost {
        *cost = cost.add_nonneg(&bill.to_decimal(), MONEY_PREC);
        stats.known_bills += 1;
    } else if started {
        stats.unknown_bills += 1;
    }
    if let Some(id) = &call.generation_id_sha256 {
        *generations.entry(id.clone()).or_insert(0) += 1;
    }
}

/// Produce the `review_measurements_v2` projection for the selected journals.
pub fn summarise(inputs: &[(String, PathBuf)]) -> Result<Value, ReviewError> {
    let (attempts, copies) = read_attempts(inputs)?;
    let mut models = Map::new();
    let mut generations: HashMap<String, u64> = HashMap::new();
    let mut total = Decimal::zero();
    let mut unknown = 0u64;
    for model in MODELS {
        let (entry, cost, model_unknown) = tally_model(model, &attempts, &mut generations);
        total = total.add_nonneg(&cost, MONEY_PREC);
        unknown += model_unknown;
        models.insert(model.to_owned(), entry);
    }
    let paired = attempts.iter().filter(|(_, data)| data.finished).count();
    let repeated: u64 = generations.values().map(|&c| c - 1).sum();
    Ok(json!({
        "schema": MEASUREMENTS_SCHEMA,
        "attempts": attempts.len(),
        "duplicate_evidence_copies": copies,
        "models": Value::Object(models),
        "fully_completed_pairs": paired,
        "known_billed_subtotal_usd": total.to_string(),
        "unknown_bills": unknown,
        "accounting_complete": unknown == 0,
        "repeated_generation_occurrences": repeated,
        "qualification": "operational_observations_only",
        "human_accuracy": "not_measured",
    }))
}

/// Parse one `--journal ATTEMPT=PATH` argument.
pub fn parse_journal_spec(spec: &str) -> Result<(String, PathBuf), ReviewError> {
    let Some((identifier, path)) = spec.split_once('=') else {
        return Err(ReviewError::new("invalid_measurement_input"));
    };
    require(!path.is_empty(), "invalid_measurement_input")?;
    Ok((identifier.to_owned(), PathBuf::from(path)))
}

#[cfg(unix)]
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let id = |p: &Path| std::fs::metadata(p).map(|m| (m.dev(), m.ino()));
    id(a).is_ok_and(|x| id(b).is_ok_and(|y| x == y))
}

#[cfg(windows)]
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let id = |p: &Path| -> Option<(u32, u32, u32)> {
        let file = std::fs::File::open(p).ok()?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `file` stays open for the call and `info` is a valid out-pointer.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) };
        (ok != 0).then_some((
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ))
    };
    id(a).is_some_and(|x| id(b).is_some_and(|y| x == y))
}

/// Refuse overwriting any input evidence file, including symlinks and hard links.
pub fn check_output_distinct(
    output: &Path,
    inputs: &[(String, PathBuf)],
) -> Result<(), ReviewError> {
    let out_resolved = py::resolve(output);
    let out_exists = output.exists();
    for (_, path) in inputs {
        let distinct =
            out_resolved != py::resolve(path) && (!out_exists || !same_file(output, path));
        require(distinct, "measurement_output_overwrites_evidence")?;
    }
    Ok(())
}

fn write_temp(parent: &Path, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut temp = tempfile::Builder::new()
        .prefix(".batch-")
        .tempfile_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Atomically write compact canonical JSON followed by LF (`save_manifest`).
pub fn write_projection(path: &Path, projection: &Value) -> Result<(), ReviewError> {
    let mut bytes = canonical(projection)?;
    bytes.push(b'\n');
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    write_temp(parent, path, &bytes).map_err(|_| ReviewError::new("measurement_write_failed"))
}

/// Run the full offline measurements workflow behind `release-policy pr-review measurements`.
pub fn run_measurements(journals: &[String], output: &Path) -> Result<(), ReviewError> {
    let inputs: Vec<(String, PathBuf)> = journals
        .iter()
        .map(|spec| parse_journal_spec(spec))
        .collect::<Result<_, _>>()?;
    check_output_distinct(output, &inputs)?;
    let projection = summarise(&inputs)?;
    write_projection(output, &projection)
}
