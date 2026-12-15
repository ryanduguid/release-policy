// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Tests and live differential parity checks for `release-policy pr-review measurements`.

mod support;

use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use num_bigint::BigInt;
use release_policy::common::sha256;
use release_policy::pr_review::json::{
    StrictValue, canonical, decode_json_bytes, digest, parse_strict_bytes,
};
use release_policy::pr_review::measurements::{
    check_output_distinct, parse_journal_spec, read_attempts, read_receipt, run_measurements,
    summarise, write_projection,
};
use release_policy::pr_review::money::{
    Decimal, MONEY_PREC, Money, call_cost, guard_amount, is_valid_money_decimal, is_valid_money_int,
};
use release_policy::pr_review::{
    MAX_JOURNAL_BYTES, MEASUREMENTS_SCHEMA, MODELS, RECEIPT_SCHEMA, ReviewError, require,
};
use serde_json::{Value, json};
use support::{cli, tempdir};

fn policy() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/pr-review-policy.json");
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn chunk_hash(path_name: &str) -> String {
    digest(&json!([{"path": path_name}])).unwrap()
}

fn unstarted_call(model: &str, chunk: &str) -> Value {
    json!({
        "model": model,
        "chunk_hash": chunk,
        "transport_state": "not_started",
        "output_state": "not_checked",
        "diagnostic_category": null,
        "generation_id_sha256": null,
        "generation_id_valid": false,
        "model_matches": null,
        "stop_reason": null,
        "usage": {
            "input_tokens": null,
            "output_tokens": null,
            "thinking_tokens": null,
            "cost": null
        }
    })
}

fn journal_for_chunks(chunks: &[&str]) -> Value {
    let hashes: Vec<String> = chunks.iter().map(|c| chunk_hash(c)).collect();
    let mut calls = Vec::new();
    for model in MODELS {
        for hash in &hashes {
            calls.push(unstarted_call(model, hash));
        }
    }
    json!({
        "schema": RECEIPT_SCHEMA,
        "context_hash": "a".repeat(64),
        "reservation_usd": 1,
        "finished": false,
        "calls": calls
    })
}

fn journal() -> Value {
    journal_for_chunks(&["file.py"])
}

fn computed_cost(model: &str, input_tokens: u64, output_tokens: u64) -> f64 {
    let pol = policy();
    let prices = &pol["prices"][model];
    let pin = Decimal::parse(&prices["input"].to_string()).unwrap();
    let pout = Decimal::parse(&prices["output"].to_string()).unwrap();
    guard_amount(&call_cost(input_tokens, output_tokens, &pin, &pout))
}

fn set_received(data: &mut Value, index: usize, valid: bool, bill: Option<Value>) {
    let gen_id = format!("msg_control-{index}");
    let gen_sha = sha256(gen_id.as_bytes());
    let cost = match bill {
        Some(v) => v,
        None => Value::Null,
    };
    let call = data["calls"][index].as_object_mut().unwrap();
    call.insert("transport_state".into(), json!("response_received"));
    call.insert(
        "output_state".into(),
        json!(if valid { "valid" } else { "invalid" }),
    );
    call.insert(
        "diagnostic_category".into(),
        if valid {
            Value::Null
        } else {
            json!("strict_schema")
        },
    );
    call.insert("generation_id_sha256".into(), json!(gen_sha));
    call.insert("generation_id_valid".into(), json!(true));
    call.insert("model_matches".into(), json!(true));
    call.insert("stop_reason".into(), json!("end_turn"));
    call.insert(
        "usage".into(),
        json!({
            "input_tokens": 10,
            "output_tokens": 20,
            "thinking_tokens": null,
            "cost": cost
        }),
    );
}

fn save_json(dir: &Path, name: &str, data: &Value) -> PathBuf {
    let path = dir.join(name);
    let mut raw = canonical(data).unwrap();
    raw.push(b'\n');
    fs::write(&path, raw).unwrap();
    path
}

fn find_python() -> String {
    let candidates: &[&str] = if cfg!(windows) {
        &["python", "python3"]
    } else {
        &["python3", "python"]
    };
    for prog in candidates {
        if let Ok(out) = Command::new(prog).arg("--version").output()
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).starts_with("Python 3.")
        {
            return (*prog).to_owned();
        }
    }
    panic!("no Python 3 interpreter found on PATH for differential parity tests");
}

#[test]
fn review_error_display_and_require_contract() {
    let err = ReviewError::new("sample_code");
    assert_eq!(err.code(), "sample_code");
    assert_eq!(err.to_string(), "sample_code");
    assert!(require(true, "unused").is_ok());
    assert_eq!(
        require(false, "failed_code").unwrap_err().code(),
        "failed_code"
    );
}

#[test]
fn known_costs_use_recorded_decimals_and_unstarted_is_not_zero_cost() {
    let dir = tempdir();
    let mut data = journal();
    set_received(&mut data, 0, true, Some(json!(0.1)));
    let path = save_json(dir.path(), "receipts.json", &data);
    let result = summarise(&[("attempt1".into(), path.clone())]).unwrap();
    assert_eq!(result["schema"], MEASUREMENTS_SCHEMA);
    assert_eq!(result["known_billed_subtotal_usd"], "0.1");
    assert_eq!(result["accounting_complete"], true);
    assert_eq!(result["fully_completed_pairs"], 0);
    assert_eq!(result["models"][MODELS[1]]["counts"]["unstarted"], 1);
    assert_eq!(
        result["models"][MODELS[1]]["accepted_per_received_call"],
        json!({"numerator": 0, "denominator": 0, "fraction": null})
    );

    set_received(&mut data, 1, true, Some(json!(0.2)));
    data["finished"] = json!(true);
    let path = save_json(dir.path(), "receipts.json", &data);
    let result = summarise(&[("attempt1".into(), path)]).unwrap();
    assert_eq!(result["known_billed_subtotal_usd"], "0.3");
    assert_eq!(result["fully_completed_pairs"], 1);
    assert_eq!(result["human_accuracy"], "not_measured");
    assert_eq!(result["qualification"], "operational_observations_only");
    assert_eq!(
        result["models"][MODELS[0]]["accepted_per_received_call"]["numerator"],
        1
    );
}

#[test]
fn recorded_cost_is_the_computed_upper_bound() {
    let dir = tempdir();
    let mut data = journal();
    let c0 = computed_cost(MODELS[0], 10, 20);
    let c1 = computed_cost(MODELS[1], 10, 20);
    set_received(&mut data, 0, true, Some(json!(c0)));
    set_received(&mut data, 1, true, Some(json!(c1)));
    data["finished"] = json!(true);
    let path = save_json(dir.path(), "receipts.json", &data);
    let result = summarise(&[("attempt1".into(), path)]).unwrap();
    let total = Decimal::parse(result["known_billed_subtotal_usd"].as_str().unwrap()).unwrap();
    let floor = Decimal::parse("0.00066").unwrap();
    let ceiling = floor.add_nonneg(&Decimal::parse("1e-18").unwrap(), MONEY_PREC);
    assert_ne!(total.cmp_numeric(&floor), Ordering::Less);
    assert_eq!(total.cmp_numeric(&ceiling), Ordering::Less);
}

#[test]
fn pending_transport_and_rejection_keep_unknown_bills_unknown() {
    let dir = tempdir();
    let mut data = journal();
    for state in ["request_intended", "response_observed", "response_received"] {
        data = journal();
        data["calls"][0]["transport_state"] = json!(state);
        set_received(&mut data, 1, false, None);
        let path = save_json(dir.path(), "receipts.json", &data);
        let result = summarise(&[("attempt1".into(), path)]).unwrap();
        assert_eq!(result["unknown_bills"], 2);
        assert_eq!(result["accounting_complete"], false);
        assert_eq!(
            result["models"][MODELS[1]]["rejections"],
            json!({"strict_schema": 1})
        );
    }
    data["calls"][1]["output_state"] = json!("indeterminate");
    data["calls"][1]["diagnostic_category"] = json!("unexpected_runtime");
    let path = save_json(dir.path(), "receipts.json", &data);
    let result = summarise(&[("attempt1".into(), path)]).unwrap();
    assert_eq!(result["models"][MODELS[1]]["counts"]["indeterminate"], 1);
    assert_eq!(
        result["models"][MODELS[1]]["rejections"],
        json!({"unexpected_runtime": 1})
    );
}

#[test]
fn missing_usage_leaves_cost_unknown_and_accounting_incomplete() {
    let dir = tempdir();
    let mut data = journal();
    data["calls"][0]["transport_state"] = json!("response_received");
    data["calls"][0]["output_state"] = json!("invalid");
    data["calls"][0]["diagnostic_category"] = json!("completion_contract");
    data["calls"][0]["usage"]["input_tokens"] = json!(100);
    let path = save_json(dir.path(), "receipts.json", &data);
    let projection = summarise(&[("attempt1".into(), path)]).unwrap();
    assert_eq!(projection["known_billed_subtotal_usd"], "0");
    assert_eq!(projection["unknown_bills"], 1);
    assert_eq!(projection["accounting_complete"], false);
    assert_eq!(projection["fully_completed_pairs"], 0);
}

#[test]
fn replayed_artifacts_deduplicate_by_attempt_but_separate_attempts_are_billed() {
    let dir = tempdir();
    let mut data = journal();
    set_received(&mut data, 0, true, Some(json!(0.1)));
    let path = save_json(dir.path(), "receipts.json", &data);
    let result = summarise(&[
        ("attempt1".into(), path.clone()),
        ("attempt1".into(), path.clone()),
        ("attempt2".into(), path.clone()),
    ])
    .unwrap();
    assert_eq!(result["attempts"], 2);
    assert_eq!(result["duplicate_evidence_copies"], 1);
    assert_eq!(result["known_billed_subtotal_usd"], "0.2");
    assert_eq!(result["repeated_generation_occurrences"], 1);

    // Numerically equal representation (`1.0` vs `1`, `0.10` vs `0.1`) deduplicates cleanly.
    let raw_alt = fs::read_to_string(&path)
        .unwrap()
        .replace("\"reservation_usd\":1", "\"reservation_usd\":1.0")
        .replace("\"cost\":0.1", "\"cost\":0.10");
    let alt_path = dir.path().join("alt.json");
    fs::write(&alt_path, raw_alt).unwrap();
    let dedup = summarise(&[
        ("attempt1".into(), path.clone()),
        ("attempt1".into(), alt_path),
    ])
    .unwrap();
    assert_eq!(dedup["attempts"], 1);
    assert_eq!(dedup["duplicate_evidence_copies"], 1);
    assert_eq!(dedup["known_billed_subtotal_usd"], "0.1");

    let mut changed = data.clone();
    changed["calls"][0]["usage"]["cost"] = json!(0.11);
    let changed_path = save_json(dir.path(), "changed.json", &changed);
    assert_eq!(
        summarise(&[
            ("attempt1".into(), path.clone()),
            ("attempt1".into(), changed_path),
        ])
        .unwrap_err()
        .code(),
        "conflicting_measurement_attempt"
    );
    assert_eq!(
        summarise(&[("../private".into(), path)])
            .unwrap_err()
            .code(),
        "invalid_measurement_attempt"
    );
    assert_eq!(
        summarise(&[]).unwrap_err().code(),
        "empty_measurement_input"
    );
    assert_eq!(
        read_attempts(&[]).unwrap_err().code(),
        "empty_measurement_input"
    );
}

#[test]
fn numeric_only_usage_and_extreme_precision() {
    let dir = tempdir();
    let mut data = journal();
    data["updated_at"] = json!("2026-10-03T01:00:00Z");
    set_received(&mut data, 0, true, Some(json!(0.1)));
    data["calls"][0]["usage"]["thinking_tokens"] = json!(15);
    let path = save_json(dir.path(), "receipts.json", &data);
    let raw = fs::read_to_string(&path)
        .unwrap()
        .replace("\"cost\":0.1", "\"cost\":5e-324");
    fs::write(&path, raw).unwrap();
    let total = summarise(&[
        ("first".into(), path.clone()),
        ("second".into(), path),
    ])
    .unwrap()["known_billed_subtotal_usd"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(total, "1.0E-323");

    data["calls"][0]["usage"]["thinking_tokens"] = json!(21);
    assert_eq!(
        read_receipt(&save_json(dir.path(), "bad_thinking.json", &data))
            .unwrap_err()
            .code(),
        "invalid_measurement_input"
    );

    // Money boundary checks
    assert!(!is_valid_money_int(&BigInt::from(-1)));
    assert!(is_valid_money_int(&BigInt::from(0)));
    assert!(!is_valid_money_int(
        &BigInt::parse_bytes(b"1000000000000000000000000", 10).unwrap()
    ));
    assert!(!is_valid_money_decimal(&Decimal::parse("1e-325").unwrap()));
    assert!(!is_valid_money_decimal(&Decimal::parse("1e309").unwrap()));
    assert!(!is_valid_money_decimal(&Decimal::parse("-0.1").unwrap()));
    assert!(is_valid_money_decimal(&Decimal::parse("-0.0").unwrap()));
    assert!(is_valid_money_decimal(
        &Decimal::parse("1.7976931348623157e308").unwrap()
    ));
    assert!(!is_valid_money_decimal(
        &Decimal::parse("1.7976931348623158e308").unwrap()
    ));
    let too_many_digits = format!("1{}", "0".repeat(350));
    assert!(!is_valid_money_decimal(
        &Decimal::parse(&too_many_digits).unwrap()
    ));

    let mut overspend = journal();
    set_received(&mut overspend, 0, false, Some(json!(1e100)));
    set_received(&mut overspend, 1, true, Some(json!(0.1)));
    let overspend_path = save_json(dir.path(), "overspend.json", &overspend);
    let total =
        summarise(&[("overspend".into(), overspend_path)]).unwrap()["known_billed_subtotal_usd"]
            .as_str()
            .unwrap()
            .to_owned();
    assert_eq!(total, format!("1{}.1", "0".repeat(100)));
}

#[test]
fn decimal_arithmetic_comparison_formatting_and_guard_amount_boundaries() {
    // Parse failures
    for bad in [
        "",
        "-",
        ".",
        "1.2.3",
        "1a",
        "1e",
        "1e+",
        "1e-",
        "1eabc",
        "1e99999999999999999999",
        "1e1000000000000000000",
        "0.0e-999999999999999999",
    ] {
        assert!(Decimal::parse(bad).is_err(), "should fail: {bad}");
    }

    // Construction & exponent/digits
    let zero_big = Decimal::from_bigint(&BigInt::from(0));
    assert_eq!(zero_big.to_string(), "0");
    assert_eq!(zero_big.exponent(), 0);
    let neg_big = Decimal::from_bigint(&BigInt::from(-42));
    assert_eq!(neg_big.to_string(), "-42");
    assert_eq!(Decimal::parse("0.000").unwrap().to_string(), "0.000");
    assert_eq!(Decimal::parse("0e+7").unwrap().to_string(), "0E+7");
    assert_eq!(Decimal::parse("1e-6").unwrap().to_string(), "0.000001");
    assert_eq!(Decimal::parse("1e-7").unwrap().to_string(), "1E-7");
    assert_eq!(Decimal::parse("1.2e+3").unwrap().to_string(), "1.2E+3");
    assert_eq!(Decimal::parse("12.34").unwrap().to_string(), "12.34");
    assert_eq!(Decimal::parse("-0.0").unwrap().to_string(), "-0.0");

    // Ordering covering zeros, signs, adjusted exponents and digit tie-breakers
    let neg_small = Decimal::parse("-2").unwrap();
    let neg_big_d = Decimal::parse("-1").unwrap();
    let neg_zero = Decimal::parse("-0.0").unwrap();
    let pos_zero = Decimal::zero();
    let p1 = Decimal::parse("0.1").unwrap();
    let p10 = Decimal::parse("0.10").unwrap();
    let p11 = Decimal::parse("0.11").unwrap();
    let p2 = Decimal::parse("2").unwrap();
    assert_eq!(neg_zero.cmp_numeric(&pos_zero), Ordering::Equal);
    assert_eq!(pos_zero.cmp_numeric(&p1), Ordering::Less);
    assert_eq!(p1.cmp_numeric(&pos_zero), Ordering::Greater);
    assert_eq!(pos_zero.cmp_numeric(&neg_small), Ordering::Greater);
    assert_eq!(neg_small.cmp_numeric(&pos_zero), Ordering::Less);
    assert_eq!(neg_small.cmp_numeric(&p1), Ordering::Less);
    assert_eq!(p1.cmp_numeric(&neg_small), Ordering::Greater);
    assert_eq!(neg_small.cmp_numeric(&neg_big_d), Ordering::Less);
    assert_eq!(p1.cmp_numeric(&p10), Ordering::Equal);
    assert_eq!(p1.cmp_numeric(&p11), Ordering::Less);
    assert_eq!(p1.cmp_numeric(&p2), Ordering::Less);

    // Money equality (Int vs Decimal)
    assert_eq!(
        Money::Int(BigInt::from(1)),
        Money::Decimal(Decimal::parse("1.0").unwrap())
    );

    // Non-negative addition across zero alignments, ordering, rounding & sticky bit
    let z0 = Decimal::zero();
    let z_m2 = Decimal::parse("0.00").unwrap();
    let z_m1000 = Decimal::parse("0e-1000").unwrap();
    assert_eq!(z0.add_nonneg(&z_m2, MONEY_PREC).to_string(), "0.00");
    assert_eq!(z0.add_nonneg(&p1, MONEY_PREC).to_string(), "0.1");
    assert_eq!(p1.add_nonneg(&z0, MONEY_PREC).to_string(), "0.1");
    assert_eq!(p1.add_nonneg(&z_m2, MONEY_PREC).to_string(), "0.10");
    let big = Decimal::parse("1e308").unwrap();
    assert_eq!(
        big.add_nonneg(&z_m1000, MONEY_PREC).digits().len(),
        MONEY_PREC
    );
    assert_eq!(
        p10.add_nonneg(&Decimal::parse("0.2").unwrap(), MONEY_PREC)
            .to_string(),
        "0.30"
    );

    // Precision rounding (prec=4): below half, half-to-even down, half-to-even up, >half, carry-out, sticky bit
    let base_even = Decimal::parse("1000").unwrap();
    let base_odd = Decimal::parse("1001").unwrap();
    assert_eq!(
        base_even
            .add_nonneg(&Decimal::parse("0.4").unwrap(), 4)
            .to_string(),
        "1000"
    );
    assert_eq!(
        base_even
            .add_nonneg(&Decimal::parse("0.5").unwrap(), 4)
            .to_string(),
        "1000"
    );
    assert_eq!(
        base_odd
            .add_nonneg(&Decimal::parse("0.5").unwrap(), 4)
            .to_string(),
        "1002"
    );
    assert_eq!(
        base_even
            .add_nonneg(&Decimal::parse("0.6").unwrap(), 4)
            .to_string(),
        "1001"
    );
    let nines = Decimal::parse("9999").unwrap();
    assert_eq!(
        nines
            .add_nonneg(&Decimal::parse("1").unwrap(), 4)
            .to_string(),
        "1.000E+4"
    );
    assert_eq!(
        nines
            .add_nonneg(&Decimal::parse("0.6").unwrap(), 4)
            .to_string(),
        "1.000E+4"
    );
    // Sticky bit branch: extreme negative exponent + over-precision operands + overlapping digits
    let hi_tie = Decimal::parse("1e10").unwrap();
    let tiny = Decimal::parse("1e-5").unwrap();
    assert_eq!(hi_tie.add_nonneg(&tiny, 4).to_string(), "1.000E+10");
    let min_tiny = Decimal::parse("1e-999999999999999999").unwrap();
    assert_eq!(
        Decimal::parse("123450")
            .unwrap()
            .add_nonneg(&min_tiny, 4)
            .to_string(),
        "1.235E+5"
    );
    assert_eq!(
        min_tiny
            .add_nonneg(&Decimal::parse("123450").unwrap(), 4)
            .to_string(),
        "1.235E+5"
    );
    assert_eq!(
        Decimal::parse("123456")
            .unwrap()
            .add_nonneg(&min_tiny, 4)
            .to_string(),
        "1.235E+5"
    );
    assert_eq!(
        Decimal::parse("123449")
            .unwrap()
            .add_nonneg(&min_tiny, 4)
            .to_string(),
        "1.234E+5"
    );
    assert_eq!(
        Decimal::parse("99995")
            .unwrap()
            .add_nonneg(&min_tiny, 4)
            .to_string(),
        "1.000E+5"
    );
    // Overlapping digits where lo.exp > hi.exp must add exactly without truncating lo
    assert_eq!(
        Decimal::parse("123449.9999999999")
            .unwrap()
            .add_nonneg(&Decimal::parse("0.9").unwrap(), 4)
            .to_string(),
        "1.235E+5"
    );

    // mul_u64 and div_million
    assert_eq!(Decimal::zero().mul_u64(5, MONEY_PREC).to_string(), "0");
    assert_eq!(p1.mul_u64(0, MONEY_PREC).to_string(), "0.0");
    assert_eq!(
        Decimal::parse("0.0").unwrap().div_million().to_string(),
        "0.0"
    );
    assert_eq!(
        Decimal::parse("1000000.00")
            .unwrap()
            .div_million()
            .to_string(),
        "1.00"
    );
    assert_eq!(
        call_cost(
            10,
            20,
            &Decimal::parse("4").unwrap(),
            &Decimal::parse("20").unwrap(),
        )
        .to_string(),
        "0.00044"
    );

    // guard_amount across positive, negative, zero, subnormal, normal, huge and overflow
    assert_eq!(guard_amount(&Decimal::zero()), 0.0);
    assert_eq!(guard_amount(&Decimal::parse("-0.0").unwrap()), -0.0);
    assert_eq!(guard_amount(&Decimal::parse("1e-400").unwrap()), 5e-324);
    let neg_under = guard_amount(&Decimal::parse("-1e-400").unwrap());
    assert_eq!(neg_under, 0.0);
    assert!(neg_under.is_sign_negative());
    assert_eq!(guard_amount(&Decimal::parse("5e-324").unwrap()), 1e-323);
    assert_eq!(guard_amount(&Decimal::parse("4.9e-324").unwrap()), 5e-324);
    assert_eq!(guard_amount(&Decimal::parse("-5e-324").unwrap()), -5e-324);
    let neg_sub_bumped = guard_amount(&Decimal::parse("-4.9e-324").unwrap());
    assert_eq!(neg_sub_bumped, 0.0);
    assert!(neg_sub_bumped.is_sign_negative());
    assert_eq!(guard_amount(&Decimal::parse("-0.5").unwrap()), -0.5);
    assert_eq!(guard_amount(&Decimal::parse("-0.3").unwrap()), -0.3);
    assert_eq!(
        guard_amount(&Decimal::parse("-0.2").unwrap()),
        -0.19999999999999998
    );
    assert_eq!(
        guard_amount(&Decimal::parse("-0.1").unwrap()),
        -0.09999999999999999
    );
    assert_eq!(guard_amount(&Decimal::parse("0.1").unwrap()), 0.1);
    assert_eq!(
        guard_amount(&Decimal::parse("0.3").unwrap()),
        0.30000000000000004
    );
    assert_eq!(guard_amount(&Decimal::parse("0.00044").unwrap()), 0.00044);
    assert_eq!(
        guard_amount(&Decimal::parse("16.274064").unwrap()),
        16.274064000000003
    );
    assert_eq!(
        guard_amount(&Decimal::parse("1.7976931348623157e308").unwrap()),
        1.7976931348623157e308
    );
    assert_eq!(
        guard_amount(&Decimal::parse("-1.7976931348623157e308").unwrap()),
        -1.7976931348623155e308
    );
    assert_eq!(
        guard_amount(&Decimal::parse("-1e400").unwrap()),
        -1.7976931348623157e308
    );
    assert!(guard_amount(&Decimal::parse("1e400").unwrap()).is_infinite());
}

#[test]
fn deeply_nested_strict_json_drops_iteratively_without_stack_overflow() {
    let dir = tempdir();
    let arr_path = dir.path().join("deep_array.json");
    let obj_path = dir.path().join("deep_object.json");
    let deep_arr = format!("{}{}", "[".repeat(65_536), "]".repeat(65_536));
    let deep_obj = format!("{}1{}", "{\"a\":".repeat(21_845), "}".repeat(21_845));
    assert_eq!(deep_arr.len(), MAX_JOURNAL_BYTES);
    assert!(deep_obj.len() <= MAX_JOURNAL_BYTES);
    fs::write(&arr_path, &deep_arr).unwrap();
    fs::write(&obj_path, &deep_obj).unwrap();

    // Run on a constrained 512 KiB stack to prove Drop and parsing are strictly iterative.
    let handle = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            let v_arr = parse_strict_bytes(deep_arr.as_bytes()).unwrap();
            drop(v_arr);
            let v_obj = parse_strict_bytes(deep_obj.as_bytes()).unwrap();
            drop(v_obj);
            assert_eq!(
                read_receipt(&arr_path).unwrap_err().code(),
                "invalid_measurement_input"
            );
            assert_eq!(
                read_receipt(&obj_path).unwrap_err().code(),
                "invalid_measurement_input"
            );
        })
        .unwrap();
    handle.join().unwrap();
}

#[test]
fn strict_json_encodings_escapes_errors_and_canonical_rendering() {
    // Encoding detection: UTF-8, UTF-8 BOM, UTF-16 BE/LE (with and without BOM, len 2 & >=4), UTF-32 BE/LE (with and without BOM)
    assert_eq!(decode_json_bytes(b"\xef\xbb\xbf{}").unwrap(), "{}");
    assert_eq!(decode_json_bytes(b"\xfe\xff\x00{\x00}").unwrap(), "{}");
    assert_eq!(decode_json_bytes(b"\xff\xfe{\x00}\x00").unwrap(), "{}");
    assert_eq!(
        decode_json_bytes(b"\x00\x00\xfe\xff\x00\x00\x00{\x00\x00\x00}").unwrap(),
        "{}"
    );
    assert_eq!(
        decode_json_bytes(b"\xff\xfe\x00\x00{\x00\x00\x00}\x00\x00\x00").unwrap(),
        "{}"
    );
    // BOM-less UTF-16 & UTF-32
    assert_eq!(decode_json_bytes(b"\x00{\x00}").unwrap(), "{}");
    assert_eq!(decode_json_bytes(b"{\x00}\x00").unwrap(), "{}");
    assert_eq!(decode_json_bytes(b"\x001").unwrap(), "1");
    assert_eq!(decode_json_bytes(b"1\x00").unwrap(), "1");
    assert_eq!(
        decode_json_bytes(b"\x00\x00\x00{\x00\x00\x00}").unwrap(),
        "{}"
    );
    assert_eq!(
        decode_json_bytes(b"{\x00\x00\x00}\x00\x00\x00").unwrap(),
        "{}"
    );
    // Bad encodings
    for bad in [
        b"\xef\xbb\xbf\x80".as_slice(),
        b"\x80".as_slice(),
        b"\xfe\xff\x00".as_slice(),
        b"\xfe\xff\xd8\x00".as_slice(),
        b"\x00\x00\xfe\xff\x00".as_slice(),
        b"\x00\x00\xfe\xff\x00\x11\x00\x00".as_slice(),
    ] {
        assert!(decode_json_bytes(bad).is_err());
    }

    // Valid escapes, empty containers, literals, numbers
    let parsed = parse_strict_bytes(
        br#"{"a":[null,true,false,{},[],0,-0,12,1e+2,1.5E-1,"\b\f\n\r\t\"\\\/\u0041\uD83D\uDE00"]}"#,
    )
    .unwrap();
    let StrictValue::Object(root) = &parsed else {
        panic!("expected object");
    };
    let StrictValue::Array(items) = &root["a"] else {
        panic!("expected array");
    };
    let StrictValue::Str(s) = items.last().unwrap() else {
        panic!("expected string");
    };
    assert_eq!(s, "\x08\x0c\n\r\t\"\\/A\u{1f600}");

    // Strict JSON rejections
    let huge_int = "9".repeat(4301);
    let bad_inputs: Vec<&[u8]> = vec![
        b"",
        b"   ",
        b"{1:2}",
        b"{\"a\" 1}",
        b"{\"a\":1,\"a\":2}",
        b"{\"a\":1,}",
        b"{\"a\":1 \"b\":2}",
        b"[1,]",
        b"[1 2]",
        b"{} {}",
        b"-",
        b"-a",
        b"x",
        b"1.",
        b"1.a",
        b"1e",
        b"1e+",
        b"01",
        b"NaN",
        b"Infinity",
        b"-Infinity",
        b"\"unterminated",
        b"\"a\x01b\"",
        b"\"\\",
        b"\"\\q\"",
        b"\"\\u12\"",
        b"\"\\uZZZZ\"",
        b"\"\\uD800\"",
        b"\"\\uD800\\u0041\"",
        b"\"\\uDC00\"",
        huge_int.as_bytes(),
    ];
    for raw in bad_inputs {
        assert!(
            parse_strict_bytes(raw).is_err(),
            "expected parse error for {:?}",
            String::from_utf8_lossy(raw)
        );
    }

    // Compact canonical JSON: ensure_ascii=False, sort_keys=True, separators=(",", ":"), float_repr, allow_nan=False
    let sample = json!({
        "z": [null, true, false, 1, 0.0, 1e-5, "caf\u{e9}"],
        "a": {"b": 2, "a": 1}
    });
    assert_eq!(
        String::from_utf8(canonical(&sample).unwrap()).unwrap(),
        r#"{"a":{"a":1,"b":2},"z":[null,true,false,1,0.0,1e-05,"café"]}"#
    );
    // Overflowing arbitrary-precision number triggers non_finite_json_number
    let overflow: Value = serde_json::from_str("1e400").unwrap();
    assert_eq!(
        canonical(&overflow).unwrap_err().code(),
        "non_finite_json_number"
    );
}

#[test]
fn untrusted_fields_and_contradictory_completion_are_rejected() {
    let dir = tempdir();
    type Mutation = (&'static str, Box<dyn Fn(&mut Value)>);
    let mutations: Vec<Mutation> = vec![
        (
            "extra root field",
            Box::new(|d| {
                d["source"] = json!("private source");
            }),
        ),
        (
            "finished without valid calls",
            Box::new(|d| {
                d["finished"] = json!(true);
            }),
        ),
        (
            "odd calls length",
            Box::new(|d| {
                d["calls"] = json!([d["calls"][0]]);
            }),
        ),
        (
            "empty calls",
            Box::new(|d| {
                d["calls"] = json!([]);
            }),
        ),
        (
            "calls not array",
            Box::new(|d| {
                d["calls"] = json!({});
            }),
        ),
        (
            "too many calls",
            Box::new(|d| {
                let mut calls = Vec::new();
                for _ in 0..26 {
                    calls.push(d["calls"][0].clone());
                }
                d["calls"] = Value::Array(calls);
            }),
        ),
        (
            "wrong schema",
            Box::new(|d| {
                d["schema"] = json!("receipt_journal_v4");
            }),
        ),
        (
            "bad context_hash",
            Box::new(|d| {
                d["context_hash"] = json!("z".repeat(64));
            }),
        ),
        (
            "bad reservation type",
            Box::new(|d| {
                d["reservation_usd"] = json!("1");
            }),
        ),
        (
            "bad finished type",
            Box::new(|d| {
                d["finished"] = json!(1);
            }),
        ),
        (
            "bad updated_at len",
            Box::new(|d| {
                d["updated_at"] = json!("2026-10-03");
            }),
        ),
        (
            "bad updated_at sep",
            Box::new(|d| {
                d["updated_at"] = json!("2026/10/03T01:00:00Z");
            }),
        ),
        (
            "bad updated_at type",
            Box::new(|d| {
                d["updated_at"] = json!(123);
            }),
        ),
        (
            "extra call field",
            Box::new(|d| {
                d["calls"][0]["provider"] = json!("other");
            }),
        ),
        (
            "call not object",
            Box::new(|d| {
                d["calls"][0] = json!("bad");
            }),
        ),
        (
            "bad model order",
            Box::new(|d| {
                d["calls"][0]["model"] = json!(MODELS[1]);
                d["calls"][1]["model"] = json!(MODELS[0]);
            }),
        ),
        (
            "bad stop_reason",
            Box::new(|d| {
                d["calls"][0]["stop_reason"] = json!("private-value");
            }),
        ),
        (
            "bad stop_reason type",
            Box::new(|d| {
                d["calls"][0]["stop_reason"] = json!(1);
            }),
        ),
        (
            "bad model_matches type",
            Box::new(|d| {
                d["calls"][0]["model_matches"] = json!("yes");
            }),
        ),
        (
            "not_started with model_matches true",
            Box::new(|d| {
                d["calls"][0]["model_matches"] = json!(true);
            }),
        ),
        (
            "extra usage field",
            Box::new(|d| {
                d["calls"][0]["usage"]["reasoning_tokens"] = Value::Null;
            }),
        ),
        (
            "not_started with cost 0",
            Box::new(|d| {
                d["calls"][0]["usage"]["cost"] = json!(0);
            }),
        ),
        (
            "valid while not_started",
            Box::new(|d| {
                d["calls"][0]["output_state"] = json!("valid");
            }),
        ),
        (
            "mismatched chunk_hash",
            Box::new(|d| {
                d["calls"][1]["chunk_hash"] = json!("b".repeat(64));
            }),
        ),
        (
            "raw generation_id",
            Box::new(|d| {
                d["calls"][0]["generation_id_sha256"] = json!("msg_raw");
            }),
        ),
        (
            "bool output_tokens",
            Box::new(|d| {
                d["calls"][0]["usage"]["output_tokens"] = json!(true);
            }),
        ),
        (
            "huge input_tokens",
            Box::new(|d| {
                set_received(d, 0, false, None);
                d["calls"][0]["usage"]["input_tokens"] = json!(1_000_000_001u64);
            }),
        ),
        (
            "negative input_tokens",
            Box::new(|d| {
                set_received(d, 0, false, None);
                d["calls"][0]["usage"]["input_tokens"] = json!(-1);
            }),
        ),
        (
            "thinking without output_tokens",
            Box::new(|d| {
                set_received(d, 0, false, None);
                d["calls"][0]["usage"]["output_tokens"] = Value::Null;
                d["calls"][0]["usage"]["thinking_tokens"] = json!(1);
            }),
        ),
        (
            "valid missing cost",
            Box::new(|d| {
                set_received(d, 0, true, None);
            }),
        ),
        (
            "invalid without response_received",
            Box::new(|d| {
                d["calls"][0]["transport_state"] = json!("response_observed");
                d["calls"][0]["output_state"] = json!("invalid");
                d["calls"][0]["diagnostic_category"] = json!("strict_schema");
            }),
        ),
        (
            "invalid bad diagnostic",
            Box::new(|d| {
                set_received(d, 0, false, None);
                d["calls"][0]["diagnostic_category"] = json!("unexpected_runtime");
            }),
        ),
        (
            "not_checked with diagnostic",
            Box::new(|d| {
                d["calls"][0]["diagnostic_category"] = json!("strict_schema");
            }),
        ),
    ];
    for (label, mutate) in mutations {
        let mut data = journal();
        mutate(&mut data);
        let path = save_json(dir.path(), "mutated.json", &data);
        assert_eq!(
            read_receipt(&path).unwrap_err().code(),
            "invalid_measurement_input",
            "mutation should fail: {label}"
        );
    }

    // Valid edge cases: not_started with model_matches=false, updated_at with Unicode digits
    let mut allowed = journal();
    allowed["calls"][0]["model_matches"] = json!(false);
    allowed["updated_at"] = json!("\u{0662}\u{0660}\u{0662}\u{0666}-10-03T01:00:00Z");
    assert!(read_receipt(&save_json(dir.path(), "allowed.json", &allowed)).is_ok());

    // Raw malformed & oversized files
    let oversized = " ".repeat(MAX_JOURNAL_BYTES + 1);
    for raw in [
        r#"{"schema":1,"schema":2}"#,
        r#"{"usage":NaN}"#,
        r#""source text""#,
        oversized.as_str(),
    ] {
        let path = dir.path().join("malformed.json");
        fs::write(&path, raw).unwrap();
        assert_eq!(
            read_receipt(&path).unwrap_err().code(),
            "invalid_measurement_input"
        );
    }
    assert_eq!(
        read_receipt(&dir.path().join("missing.json"))
            .unwrap_err()
            .code(),
        "invalid_measurement_input"
    );
    // Reading a directory hits the read_to_end error path on Unix and File::open error on Windows
    assert_eq!(
        read_receipt(dir.path()).unwrap_err().code(),
        "invalid_measurement_input"
    );
}

#[test]
fn cli_writes_only_summary_and_has_fixed_failure_text() {
    let dir = tempdir();
    let path = save_json(dir.path(), "receipts.json", &journal());
    let output = dir.path().join("summary.json");
    let spec = format!("attempt1={}", path.display());
    let out_str = output.to_string_lossy().into_owned();

    // Success via hyphenated and underscored command aliases
    for sub in ["pr-review", "pr_review"] {
        let res = cli(
            dir.path(),
            &[
                sub,
                "measurements",
                "--journal",
                &spec,
                "--output",
                &out_str,
            ],
            "",
        );
        assert_eq!(res.code, 0, "stderr: {}", res.stderr);
        assert_eq!(
            res.stdout,
            "Operational receipt summary saved; human accuracy is unmeasured\n"
        );
        assert!(res.stderr.is_empty());
        let written: Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
        assert_eq!(written["attempts"], 1);
    }

    // Relative output with empty parent directory ("relative.json") works cleanly
    let rel_res = cli(
        dir.path(),
        &[
            "pr-review",
            "measurements",
            "--journal",
            &spec,
            "--output",
            "relative.json",
        ],
        "",
    );
    assert_eq!(rel_res.code, 0, "stderr: {}", rel_res.stderr);
    assert!(dir.path().join("relative.json").is_file());

    // Refuse overwriting input directly
    let before = fs::read(&path).unwrap();
    let path_str = path.to_string_lossy().into_owned();
    let same = cli(
        dir.path(),
        &[
            "pr-review",
            "measurements",
            "--journal",
            &spec,
            "--output",
            &path_str,
        ],
        "",
    );
    assert_eq!(same.code, 1);
    assert!(same.stdout.is_empty());
    assert_eq!(
        same.stderr,
        "Measurement stopped; invalid or conflicting evidence\n"
    );
    assert_eq!(fs::read(&path).unwrap(), before);

    // Refuse overwriting via hard link
    let alias = dir.path().join("linked-output.json");
    fs::hard_link(&path, &alias).unwrap();
    let alias_str = alias.to_string_lossy().into_owned();
    let linked = cli(
        dir.path(),
        &[
            "pr-review",
            "measurements",
            "--journal",
            &spec,
            "--output",
            &alias_str,
        ],
        "",
    );
    assert_eq!(linked.code, 1);
    assert_eq!(
        linked.stderr,
        "Measurement stopped; invalid or conflicting evidence\n"
    );
    assert_eq!(fs::read(&path).unwrap(), before);

    // Bad journal spec, empty path spec, missing file (no path leak), unwritable output
    assert_eq!(
        parse_journal_spec("bad").unwrap_err().code(),
        "invalid_measurement_input"
    );
    assert_eq!(
        parse_journal_spec("attempt1=").unwrap_err().code(),
        "invalid_measurement_input"
    );
    assert_eq!(
        check_output_distinct(&alias, &[("attempt1".into(), path.clone())])
            .unwrap_err()
            .code(),
        "measurement_output_overwrites_evidence"
    );
    assert_eq!(
        write_projection(&dir.path().join("no-such-dir/out.json"), &json!({}))
            .unwrap_err()
            .code(),
        "measurement_write_failed"
    );
    let blocked = dir.path().join("blocked_dir");
    fs::create_dir(&blocked).unwrap();
    assert_eq!(
        write_projection(&blocked, &json!({})).unwrap_err().code(),
        "measurement_write_failed"
    );

    for bad_spec in ["bad", "attempt1=", "attempt1=private-missing.json"] {
        let failed = cli(
            dir.path(),
            &[
                "pr-review",
                "measurements",
                "--journal",
                bad_spec,
                "--output",
                &out_str,
            ],
            "",
        );
        assert_eq!(failed.code, 1);
        assert!(failed.stdout.is_empty());
        assert_eq!(
            failed.stderr,
            "Measurement stopped; invalid or conflicting evidence\n"
        );
        assert!(!failed.stderr.contains("private"));
    }

    // Missing required flags exit 2 (clap usage error)
    let usage = cli(dir.path(), &["pr-review", "measurements"], "");
    assert_eq!(usage.code, 2);

    // Direct run_measurements API smoke test
    let direct_out = dir.path().join("direct.json");
    assert!(run_measurements(&[spec], &direct_out).is_ok());
    assert!(direct_out.is_file());
}

#[test]
fn differential_parity_with_python_script() {
    let python = find_python();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/pr_review_measurements.py");
    let dir = tempdir();

    // Fixture 1: single valid call + unstarted call
    let mut f1 = journal();
    set_received(&mut f1, 0, true, Some(json!(0.1)));
    let p1 = save_json(dir.path(), "f1.json", &f1);

    // Fixture 2: completed pair with updated_at and thinking_tokens
    let mut f2 = f1.clone();
    f2["updated_at"] = json!("2026-10-03T01:00:00Z");
    f2["calls"][0]["usage"]["thinking_tokens"] = json!(15);
    set_received(&mut f2, 1, true, Some(json!(0.2)));
    f2["finished"] = json!(true);
    let p2 = save_json(dir.path(), "f2.json", &f2);

    // Fixture 3: multi-chunk (4 calls) with rejections, indeterminate, unknown bills, repeated gen
    let mut f3 = journal_for_chunks(&["a.py", "b.py"]);
    set_received(&mut f3, 0, true, Some(json!(0.00044)));
    f3["calls"][1]["transport_state"] = json!("response_observed");
    set_received(&mut f3, 2, false, None);
    f3["calls"][2]["diagnostic_category"] = json!("json_syntax");
    set_received(&mut f3, 3, false, Some(json!(0.00022)));
    f3["calls"][3]["output_state"] = json!("indeterminate");
    f3["calls"][3]["diagnostic_category"] = json!("unexpected_runtime");
    let p3 = save_json(dir.path(), "f3.json", &f3);

    // Fixture 4: subnormal 5e-324
    let p4 = dir.path().join("f4.json");
    fs::write(
        &p4,
        fs::read_to_string(&p1)
            .unwrap()
            .replace("\"cost\":0.1", "\"cost\":5e-324"),
    )
    .unwrap();

    // Fixture 5: extreme magnitude + 0.1
    let mut f5 = journal();
    set_received(&mut f5, 0, false, Some(json!(1e100)));
    set_received(&mut f5, 1, true, Some(json!(0.1)));
    let p5 = save_json(dir.path(), "f5.json", &f5);

    // Fixture 6: semantically equal numeric spelling (`1.0` & `0.10`) for f1
    let p6 = dir.path().join("f6.json");
    fs::write(
        &p6,
        fs::read_to_string(&p1)
            .unwrap()
            .replace("\"reservation_usd\":1", "\"reservation_usd\":1.0")
            .replace("\"cost\":0.1", "\"cost\":0.10"),
    )
    .unwrap();

    // Fixture 7: -0.0 and 0e-10 bills
    let p7 = dir.path().join("f7.json");
    fs::write(
        &p7,
        fs::read_to_string(&p2)
            .unwrap()
            .replace("\"cost\":0.1", "\"cost\":-0.0")
            .replace("\"cost\":0.2", "\"cost\":0e-10"),
    )
    .unwrap();

    // Fixture 8: duplicate JSON keys (invalid)
    let p_dup = dir.path().join("dup.json");
    fs::write(&p_dup, r#"{"schema":1,"schema":2}"#).unwrap();

    // Fixture 9: hard link to p1
    let p_link = dir.path().join("hardlink.json");
    fs::hard_link(&p1, &p_link).unwrap();

    let s = |name: &str, p: &Path| format!("{name}={}", p.display());
    let cases: Vec<(&str, Vec<String>, Option<PathBuf>)> = vec![
        ("single_partial", vec![s("attempt1", &p1)], None),
        ("completed_pair", vec![s("attempt1", &p2)], None),
        ("multi_chunk_mixed", vec![s("a1", &p3), s("a2", &p2)], None),
        (
            "subnormal_sum",
            vec![s("first", &p4), s("second", &p4)],
            None,
        ),
        ("extreme_1e100", vec![s("overspend", &p5)], None),
        (
            "dedup_numeric_eq",
            vec![s("attempt1", &p1), s("attempt1", &p6), s("attempt2", &p1)],
            None,
        ),
        ("signed_and_scaled_zeros", vec![s("zeros", &p7)], None),
        // Failure parity cases
        ("conflict", vec![s("a1", &p1), s("a1", &p2)], None),
        ("bad_attempt", vec![s("../bad", &p1)], None),
        ("bad_spec", vec!["no_equals".into()], None),
        ("missing_file", vec!["a1=missing-private.json".into()], None),
        ("duplicate_keys", vec![s("a1", &p_dup)], None),
        ("overwrite_same", vec![s("a1", &p1)], Some(p1.clone())),
        (
            "overwrite_hardlink",
            vec![s("a1", &p1)],
            Some(p_link.clone()),
        ),
    ];

    for (idx, (label, journals, forced_out)) in cases.iter().enumerate() {
        let rust_out = forced_out
            .clone()
            .unwrap_or_else(|| dir.path().join(format!("rust_{idx}.json")));
        let py_out = forced_out
            .clone()
            .unwrap_or_else(|| dir.path().join(format!("py_{idx}.json")));

        let mut rust_args: Vec<String> = vec!["pr-review".into(), "measurements".into()];
        let mut py_args: Vec<String> = vec![script.to_string_lossy().into_owned()];
        for j in journals {
            rust_args.push("--journal".into());
            rust_args.push(j.clone());
            py_args.push("--journal".into());
            py_args.push(j.clone());
        }
        rust_args.push("--output".into());
        rust_args.push(rust_out.to_string_lossy().into_owned());
        py_args.push("--output".into());
        py_args.push(py_out.to_string_lossy().into_owned());

        let rust_refs: Vec<&str> = rust_args.iter().map(String::as_str).collect();
        let rust_res = cli(dir.path(), &rust_refs, "");

        let py_raw = Command::new(&python)
            .args(&py_args)
            .current_dir(dir.path())
            .output()
            .unwrap();
        let py_code = py_raw.status.code().unwrap_or(-1);
        let py_stdout = String::from_utf8(py_raw.stdout)
            .unwrap()
            .replace("\r\n", "\n");
        let py_stderr = String::from_utf8(py_raw.stderr)
            .unwrap()
            .replace("\r\n", "\n");

        assert_eq!(rust_res.code, py_code, "exit code mismatch on {label}");
        assert_eq!(rust_res.stdout, py_stdout, "stdout mismatch on {label}");
        assert_eq!(rust_res.stderr, py_stderr, "stderr mismatch on {label}");
        if py_code == 0 {
            let rust_bytes = fs::read(&rust_out).unwrap();
            let py_bytes = fs::read(&py_out).unwrap();
            assert_eq!(
                rust_bytes,
                py_bytes,
                "output JSON bytes mismatch on {label}:\nrust: {}\npy:   {}",
                String::from_utf8_lossy(&rust_bytes),
                String::from_utf8_lossy(&py_bytes)
            );
        }
    }
}
