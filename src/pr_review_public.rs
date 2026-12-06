// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `pr-review-public gate` (scripts/pr_review_public.py `gate`): the dispatch,
//! policy and pull request URL checks the central public review runs before
//! any request. Each refusal is the script's sanitised code; a failure the
//! script met as an unexpected exception is `invalid_input_or_runtime`.

use crate::common::print;
use crate::pyjson::{self, Json};
use num_bigint::{BigInt, BigUint, Sign};
use regex::Regex;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const MODE: &str = "central_public_report_v1";
const MODELS: [&str; 2] = ["claude-opus-5-5", "claude-sonnet-5-5"];
const MAX_JSON_BYTES: u64 = 12_000_000;
const RUNTIME: &str = "invalid_input_or_runtime";
/// The variables `caller_context` requires, with their only accepted values.
const CALLER: [(&str, &str); 9] = [
    ("GITHUB_ACTIONS", "true"),
    ("GITHUB_EVENT_NAME", "workflow_dispatch"),
    ("GITHUB_REPOSITORY", "ryanduguid/release-policy"),
    ("GITHUB_REPOSITORY_ID", "1336599635"),
    ("GITHUB_REPOSITORY_OWNER_ID", "152749594"),
    ("GITHUB_ACTOR_ID", "152749594"),
    ("GITHUB_REF", "refs/heads/main"),
    ("GITHUB_RUN_ATTEMPT", "1"),
    (
        "GITHUB_WORKFLOW_REF",
        "ryanduguid/release-policy/.github/workflows/pr-review-central.yml@refs/heads/main",
    ),
];

static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\Ahttps://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)/",
        r"([A-Za-z0-9_.-]{1,100})/pull/([1-9][0-9]{0,9})\z"
    ))
    .unwrap()
});
static FULL_SHA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[0-9a-f]{40}\z").unwrap());
static RUN_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[1-9][0-9]{0,19}\z").unwrap());

/// A refusal: the code the script printed after `Public PR review failed: `.
pub type Check<T> = std::result::Result<T, &'static str>;

fn require(condition: bool, code: &'static str) -> Check<()> {
    if condition { Ok(()) } else { Err(code) }
}

/// The `gate` arguments as given; the script's other options are not read.
pub struct Gate<'a> {
    pub mode: &'a OsStr,
    pub url: &'a OsStr,
    pub policy: &'a Path,
    pub policy_sha: &'a OsStr,
}

/// `main` for `gate`: exit 0 silently, or print the refusal code and exit 1.
pub fn run(gate: &Gate) -> i32 {
    match check(gate, &|key| std::env::var_os(key)) {
        Ok(()) => 0,
        Err(code) => {
            print(&format!("Public PR review failed: {code}\n"), true);
            1
        }
    }
}

/// The script's checks in its order; `env` reads one environment variable.
pub fn check(gate: &Gate, env: &dyn Fn(&str) -> Option<OsString>) -> Check<()> {
    require(gate.mode == MODE, "unknown_review_mode")?;
    caller_context(env)?;
    validate_policy(&read_json(gate.policy)?)?;
    require(
        FULL_SHA.is_match(&gate.policy_sha.to_string_lossy()),
        "invalid_policy_sha",
    )?;
    parse_url(&gate.url.to_string_lossy())
}

/// The workflow dispatch identity: every fixed value, then a commit and run id.
pub fn caller_context(env: &dyn Fn(&str) -> Option<OsString>) -> Check<()> {
    let fixed = CALLER
        .iter()
        .all(|(key, value)| env(key).as_deref() == Some(OsStr::new(value)));
    require(fixed, "untrusted_central_dispatch")?;
    let text = |key: &str| {
        env(key)
            .and_then(|v| v.into_string().ok())
            .unwrap_or_default()
    };
    require(
        FULL_SHA.is_match(&text("GITHUB_WORKFLOW_SHA")) && RUN_ID.is_match(&text("GITHUB_RUN_ID")),
        "invalid_caller_identity",
    )
}

/// A public pull request URL on github.com, as the script's pattern reads it.
pub fn parse_url(url: &str) -> Check<()> {
    let refused = "invalid_public_pr_url";
    require(url.chars().count() <= 512, refused)?;
    let Some(found) = URL.captures(url) else {
        return Err(refused);
    };
    let number: u64 = found[3].parse().map_err(|_| refused)?;
    require(
        !matches!(&found[2], "." | "..") && number <= 2_147_483_647,
        refused,
    )
}

/// `read_json(Path(path))`: a pathlib path drops `.` parts and a trailing
/// separator, the size bound comes first and any other failure is runtime.
pub fn read_json(path: &Path) -> Check<Json> {
    let path: PathBuf = path.components().collect();
    let size = std::fs::metadata(&path).map_err(|_| RUNTIME)?.len();
    require(size <= MAX_JSON_BYTES, "oversized_json")?;
    let raw = std::fs::read(&path).map_err(|_| RUNTIME)?;
    pyjson::loads_bytes(&raw).map_err(|_| RUNTIME)
}

/// `value[key]`: a missing key or a value that is not an object is runtime.
fn index<'a>(value: &'a Json, key: &str) -> Check<&'a Json> {
    value.get(key).ok_or(RUNTIME)
}

/// The items `tuple(value)` or `set(value)` iterates, or runtime.
fn items(value: &Json) -> Check<Vec<Json>> {
    match value {
        Json::Array(items) => Ok(items.clone()),
        Json::Object(pairs) => Ok(pairs.iter().map(|(k, _)| Json::str_obj(k)).collect()),
        Json::Str(s) => Ok(s.chars().map(|c| Json::Str(c.into())).collect()),
        _ => Err(RUNTIME),
    }
}

/// `set(value) == set(expected)`; a list or object item is unhashable.
fn same_set(value: &Json, expected: &[&str]) -> Check<bool> {
    let items = items(value)?;
    require(
        !items
            .iter()
            .any(|item| matches!(item, Json::Array(_) | Json::Object(_))),
        RUNTIME,
    )?;
    let names: Vec<Option<&str>> = items.iter().map(Json::as_str).collect();
    Ok(names
        .iter()
        .all(|name| name.is_some_and(|n| expected.contains(&n)))
        && expected.iter().all(|e| names.contains(&Some(e))))
}

/// `type(v) in (int, float) and math.isfinite(v) and 0 < v <= ceiling`.
/// `math.isfinite` raises on an int too large for a float.
fn bounded(value: &Json, ceiling: u32) -> Check<bool> {
    match value {
        Json::Int(i) => {
            let overflow = (BigUint::from(1u8) << 1024u32) - (BigUint::from(1u8) << 970u32);
            require(*i.magnitude() < overflow, RUNTIME)?;
            Ok(i.sign() == Sign::Plus && *i <= BigInt::from(ceiling))
        }
        Json::Float(f) => Ok(f.is_finite() && *f > 0.0 && *f <= f64::from(ceiling)),
        _ => Ok(false),
    }
}

/// `value == 1` for a JSON value: `True` and `1.0` equal 1 in Python.
fn equals_one(value: &Json) -> bool {
    match value {
        Json::Int(i) => *i == BigInt::from(1),
        Json::Float(f) => *f == 1.0,
        Json::Bool(b) => *b,
        _ => false,
    }
}

/// `validate_policy`, its checks and their side effects in order.
pub fn validate_policy(policy: &Json) -> Check<()> {
    let supported =
        equals_one(index(policy, "schema")?) && index(policy, "mode")?.as_str() == Some("advisory");
    require(supported, "unsupported_policy")?;
    let models = items(index(policy, "models")?)?;
    require(
        models.len() == 2
            && models
                .iter()
                .zip(MODELS)
                .all(|(m, e)| m.as_str() == Some(e)),
        "forbidden_model_or_fallback",
    )?;
    require(
        *index(policy, "private_repositories")? == Json::Bool(false),
        "private_routes_not_qualified",
    )?;
    let limits = [
        ("max_review_usd", 3),
        ("max_chunks", 12),
        ("chunk_bytes", 180_000),
        ("output_tokens", 16_000),
    ];
    for (field, ceiling) in limits {
        require(
            bounded(index(policy, field)?, ceiling)?,
            "invalid_budget_or_size_limit",
        )?;
    }
    let integers = limits[1..]
        .iter()
        .all(|(field, _)| matches!(policy.get(field), Some(Json::Int(_))));
    require(integers, "non_integer_size_limit")?;
    let instructions = index(policy, "instructions")?;
    require(
        instructions
            .as_str()
            .is_some_and(|s| s.chars().count() <= 8000),
        "invalid_review_instructions",
    )?;
    validate_prices(index(policy, "prices")?)
}

/// Exactly the two models, each with exactly an input and output price in (0, 25].
fn validate_prices(prices: &Json) -> Check<()> {
    let refused = "invalid_price_ceiling";
    require(same_set(prices, &MODELS)?, refused)?;
    for model in MODELS {
        let entry = index(prices, model)?;
        require(same_set(entry, &["input", "output"])?, refused)?;
        for field in items(entry)? {
            let name = field.as_str().unwrap_or_default();
            require(bounded(index(entry, name)?, 25)?, refused)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(text: &str) -> Json {
        pyjson::loads(text).unwrap()
    }

    fn policy_with(field: &str, value: &str) -> Json {
        let mut text = String::from(concat!(
            r#"{"schema":1,"mode":"advisory","models":["claude-opus-5-5","claude-sonnet-5-5"],"#,
            r#""prices":{"claude-opus-5-5":{"input":4,"output":20},"claude-sonnet-5-5":{"input":2,"output":10}},"#,
            r#""private_repositories":false,"max_review_usd":3,"max_chunks":12,"chunk_bytes":180000,"#,
            r#""output_tokens":16000,"instructions":"Review.""#
        ));
        if !field.is_empty() {
            text.push_str(&format!(r#","{field}":{value}"#));
        }
        json(&(text + "}"))
    }

    #[test]
    fn policy_checks_follow_python_equality_and_types() {
        let ok = |field: &str, value: &str| validate_policy(&policy_with(field, value));
        assert_eq!(ok("", ""), Ok(()));
        assert_eq!(ok("schema", "true"), Ok(()));
        assert_eq!(ok("schema", "1.0"), Ok(()));
        assert_eq!(ok("schema", "false"), Err("unsupported_policy"));
        assert_eq!(ok("schema", r#""1""#), Err("unsupported_policy"));
        assert_eq!(
            ok("models", r#"{"claude-opus-5-5":0,"claude-sonnet-5-5":0}"#),
            Ok(())
        );
        assert_eq!(ok("models", r#""ab""#), Err("forbidden_model_or_fallback"));
        assert_eq!(ok("models", "null"), Err(RUNTIME));
        assert_eq!(
            ok("private_repositories", "0"),
            Err("private_routes_not_qualified")
        );
        assert_eq!(ok("max_review_usd", "2.5"), Ok(()));
        assert_eq!(
            ok("max_review_usd", "true"),
            Err("invalid_budget_or_size_limit")
        );
        assert_eq!(
            ok("max_review_usd", "1e400"),
            Err("invalid_budget_or_size_limit")
        );
        assert_eq!(
            ok("max_review_usd", "-1"),
            Err("invalid_budget_or_size_limit")
        );
        assert_eq!(ok("max_chunks", "12.0"), Err("non_integer_size_limit"));
        assert_eq!(ok("instructions", "7"), Err("invalid_review_instructions"));
        assert_eq!(validate_policy(&json("[]")), Err(RUNTIME));
        assert_eq!(validate_policy(&json(r#"{"schema":1}"#)), Err(RUNTIME));
    }

    #[test]
    fn a_huge_int_raises_where_math_isfinite_does() {
        let edge = (BigUint::from(1u8) << 1024u32) - (BigUint::from(1u8) << 970u32);
        let below = format!("-{}", &edge - 1u8);
        let check = |n: &str| validate_policy(&policy_with("max_review_usd", n));
        assert_eq!(check(&below), Err("invalid_budget_or_size_limit"));
        assert_eq!(check(&edge.to_string()), Err(RUNTIME));
    }

    #[test]
    fn prices_need_both_models_and_both_bounded_fields() {
        let check = |v: &str| validate_policy(&policy_with("prices", v));
        let entry = r#"{"input":25,"output":0.5}"#;
        assert_eq!(
            check(&format!(
                r#"{{"claude-opus-5-5":{entry},"claude-sonnet-5-5":{entry}}}"#
            )),
            Ok(())
        );
        assert_eq!(check(r#""x""#), Err("invalid_price_ceiling"));
        assert_eq!(
            check(r#"["claude-opus-5-5","claude-sonnet-5-5"]"#),
            Err(RUNTIME)
        );
        assert_eq!(
            check(r#"["claude-opus-5-5",null]"#),
            Err("invalid_price_ceiling")
        );
        assert_eq!(check(r#"[["claude-opus-5-5"]]"#), Err(RUNTIME));
        assert_eq!(check("1"), Err(RUNTIME));
        let one = |e: &str| {
            check(&format!(
                r#"{{"claude-opus-5-5":{e},"claude-sonnet-5-5":{entry}}}"#
            ))
        };
        assert_eq!(one(r#"{"input":4}"#), Err("invalid_price_ceiling"));
        assert_eq!(
            one(r#"{"input":4,"output":25.5}"#),
            Err("invalid_price_ceiling")
        );
        assert_eq!(one(r#"["input","output"]"#), Err(RUNTIME));
    }

    #[test]
    fn urls_follow_the_script_pattern_and_bounds() {
        let base = "https://github.com/ryanduguid/release-policy/pull/";
        assert_eq!(parse_url(&format!("{base}2147483647")), Ok(()));
        assert_eq!(parse_url("https://github.com/a/.../pull/1"), Ok(()));
        for bad in [
            format!("{base}2147483648"),
            format!("{base}0"),
            format!("{base}1/"),
            "https://github.com/a/../pull/1".into(),
            "https://github.com/-a/b/pull/1".into(),
            format!("https://github.com/a/{}/pull/1", "x".repeat(498)),
            String::new(),
        ] {
            assert_eq!(parse_url(&bad), Err("invalid_public_pr_url"), "{bad}");
        }
    }

    fn caller(overrides: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let mut env: Vec<(String, String)> = CALLER
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        env.push(("GITHUB_WORKFLOW_SHA".into(), "a".repeat(40)));
        env.push(("GITHUB_RUN_ID".into(), "12".into()));
        for (k, v) in overrides {
            env.retain(|(key, _)| key != k);
            if !v.is_empty() {
                env.push((k.to_string(), v.to_string()));
            }
        }
        move |key| env.iter().find(|(k, _)| k == key).map(|(_, v)| v.into())
    }

    #[test]
    fn caller_needs_every_fixed_value_then_a_commit_and_run() {
        assert_eq!(caller_context(&caller(&[])), Ok(()));
        let untrusted = Err("untrusted_central_dispatch");
        assert_eq!(caller_context(&caller(&[("GITHUB_REF", "")])), untrusted);
        assert_eq!(
            caller_context(&caller(&[("GITHUB_RUN_ATTEMPT", "2")])),
            untrusted
        );
        let bad = Err("invalid_caller_identity");
        assert_eq!(caller_context(&caller(&[("GITHUB_RUN_ID", "012")])), bad);
        assert_eq!(caller_context(&caller(&[("GITHUB_WORKFLOW_SHA", "")])), bad);
    }

    #[test]
    fn check_runs_in_the_script_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(
            &path,
            pyjson::dumps(&policy_with("", ""), Default::default()),
        )
        .unwrap();
        let sha = "b".repeat(40);
        let gate = |mode: &'static str, url: &'static str, p: &Path, s: &str| {
            let g = Gate {
                mode: OsStr::new(mode),
                url: OsStr::new(url),
                policy: p,
                policy_sha: OsStr::new(s),
            };
            check(&g, &caller(&[]))
        };
        let url = "https://github.com/a/b/pull/1";
        assert_eq!(gate(MODE, url, &path, &sha), Ok(()));
        assert_eq!(gate("x", url, &path, &sha), Err("unknown_review_mode"));
        assert_eq!(gate(MODE, url, dir.path(), &sha), Err(RUNTIME));
        assert_eq!(gate(MODE, url, &path, "B"), Err("invalid_policy_sha"));
        assert_eq!(gate(MODE, "", &path, &sha), Err("invalid_public_pr_url"));
        std::fs::write(&path, b"{").unwrap();
        assert_eq!(gate(MODE, url, &path, &sha), Err(RUNTIME));
        std::fs::File::create(&path)
            .unwrap()
            .set_len(MAX_JSON_BYTES + 1)
            .unwrap();
        assert_eq!(gate(MODE, url, &path, &sha), Err("oversized_json"));
        assert_eq!(
            gate(MODE, url, &dir.path().join("missing"), &sha),
            Err(RUNTIME)
        );
    }

    #[test]
    fn run_prints_only_the_code() {
        let gate = Gate {
            mode: OsStr::new("x"),
            url: OsStr::new(""),
            policy: Path::new(""),
            policy_sha: OsStr::new(""),
        };
        assert_eq!(run(&gate), 1);
    }
}
