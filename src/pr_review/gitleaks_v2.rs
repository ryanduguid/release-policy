// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Translates Gitleaks 8.30.1's `config/gitleaks.toml` into Betterleaks v2
//! config syntax, following Betterleaks' `docs/v2_migration.md` and Gitleaks
//! 8.30.1's `detect.go`:
//!
//! - a rule's `entropy = X` becomes the filter `entropy(finding.secret) <= X`;
//! - each rule or global allowlist becomes one disjunct of a filter: regexes
//!   match the secret, match or line by `regexTarget` and are false on an empty
//!   target, stopwords match the lowercased secret, and paths are false when
//!   there is no path; `condition = "AND"` or `"&&"` joins the criteria with
//!   `&&`, an absent, `"OR"` or `"||"` one with `||`, and any other fails;
//! - `secretGroup` becomes `valueGroup`, and `minVersion` becomes `"2.0.0"`.
//!
//! The output is byte-for-byte the reference translation whose SHA-256
//! `GITLEAKS_RULES_V2_SHA256` pins, so its header keeps the reference's text.
//! Anything the translation does not know, a commit allowlist included, fails.

use toml::{Table, Value};

use super::{ReviewError, require};

const ERROR: &str = "secret_scan_failed_or_unavailable";
const TOP: [&str; 5] = ["title", "minVersion", "allowlist", "allowlists", "rules"];
const RULE: [&str; 8] = [
    "id",
    "description",
    "regex",
    "entropy",
    "keywords",
    "allowlists",
    "path",
    "secretGroup",
];
const ALLOW: [&str; 7] = [
    "description",
    "regexes",
    "regexTarget",
    "stopwords",
    "condition",
    "paths",
    "commits",
];

fn err() -> ReviewError {
    ReviewError::new(ERROR)
}

fn known(table: &Table, keys: &[&str]) -> Result<(), ReviewError> {
    require(table.keys().all(|k| keys.contains(&k.as_str())), ERROR)
}

fn text(value: Option<&Value>) -> Result<&str, ReviewError> {
    value.and_then(Value::as_str).ok_or_else(err)
}

fn texts(value: Option<&Value>) -> Result<Vec<&str>, ReviewError> {
    match value {
        None => Ok(Vec::new()),
        Some(v) => v
            .as_array()
            .ok_or_else(err)?
            .iter()
            .map(|item| text(Some(item)))
            .collect(),
    }
}

fn tables(value: Option<&Value>) -> Result<Vec<&Table>, ReviewError> {
    match value {
        None => Ok(Vec::new()),
        Some(v) => v
            .as_array()
            .ok_or_else(err)?
            .iter()
            .map(|item| item.as_table().ok_or_else(err))
            .collect(),
    }
}

fn expr_list<S: AsRef<str>>(values: &[S]) -> Result<String, ReviewError> {
    require(values.iter().all(|v| !v.as_ref().contains('`')), ERROR)?;
    let quoted: Vec<String> = values.iter().map(|v| format!("`{}`", v.as_ref())).collect();
    Ok(format!("[{}]", quoted.join(", ")))
}

fn toml_str(value: &str) -> String {
    if !value.contains("'''") && !value.ends_with('\'') && !value.contains('\n') {
        return format!("'''{value}'''");
    }
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    format!("\"{escaped}\"")
}

/// Python's `repr` of a TOML number: a whole float keeps its `.0`.
fn number(value: &Value) -> Result<String, ReviewError> {
    match value {
        Value::Integer(i) => Ok(i.to_string()),
        Value::Float(f) if f.fract() == 0.0 => Ok(format!("{f:.1}")),
        Value::Float(f) => Ok(f.to_string()),
        _ => Err(err()),
    }
}

fn allowlist_expr(allow: &Table) -> Result<String, ReviewError> {
    known(allow, &ALLOW)?;
    require(texts(allow.get("commits"))?.is_empty(), ERROR)?;
    let mut parts = Vec::new();
    let regexes = texts(allow.get("regexes"))?;
    if !regexes.is_empty() {
        let target = match allow
            .get("regexTarget")
            .map(|v| text(Some(v)))
            .transpose()?
        {
            None | Some("secret") => "finding.secret",
            Some("match") => "finding.match",
            Some("line") => "finding.line",
            Some(_) => return Err(err()),
        };
        parts.push(format!(
            "({target} != \"\" && matchesAny({target}, {}))",
            expr_list(&regexes)?
        ));
    }
    let stopwords: Vec<String> = texts(allow.get("stopwords"))?
        .into_iter()
        .map(str::to_lowercase)
        .collect();
    if !stopwords.is_empty() {
        parts.push(format!(
            "containsAny(lower(finding.secret), {})",
            expr_list(&stopwords)?
        ));
    }
    let paths = texts(allow.get("paths"))?;
    if !paths.is_empty() {
        parts.push(format!(
            "((attributes[\"path\"] ?? \"\") != \"\" && matchesAny(attributes[\"path\"] ?? \"\", {}))",
            expr_list(&paths)?
        ));
    }
    require(!parts.is_empty(), ERROR)?;
    // Gitleaks 8.30.1 `config.go` upper-cases the condition and rejects any
    // value but these.
    let condition = allow.get("condition").map(|v| text(Some(v))).transpose()?;
    let joiner = match condition.unwrap_or_default().to_uppercase().as_str() {
        "AND" | "&&" => " && ",
        "" | "OR" | "||" => " || ",
        _ => return Err(err()),
    };
    Ok(format!("({})", parts.join(joiner)))
}

fn filter(skips: &[String]) -> String {
    format!("filter = '''\n{}\n'''", skips.join("\n|| "))
}

fn rule_lines(rule: &Table, lines: &mut Vec<String>) -> Result<(), ReviewError> {
    known(rule, &RULE)?;
    lines.push(String::new());
    lines.push("[[rules]]".into());
    lines.push(format!("id = {}", toml_str(text(rule.get("id"))?)));
    for key in ["description", "regex", "path"] {
        if let Some(value) = rule.get(key) {
            lines.push(format!("{key} = {}", toml_str(text(Some(value))?)));
        }
    }
    if let Some(group) = rule.get("secretGroup") {
        lines.push(format!(
            "valueGroup = {}",
            group.as_integer().ok_or_else(err)?
        ));
    }
    let keywords = texts(rule.get("keywords"))?;
    if !keywords.is_empty() {
        let quoted: Vec<String> = keywords.into_iter().map(toml_str).collect();
        lines.push(format!("keywords = [{}]", quoted.join(", ")));
    }
    let mut skips = Vec::new();
    match rule.get("entropy") {
        Some(Value::Integer(0)) => {}
        Some(Value::Float(f)) if *f == 0.0 => {}
        Some(entropy) => skips.push(format!("entropy(finding.secret) <= {}", number(entropy)?)),
        None => {}
    }
    for allow in tables(rule.get("allowlists"))? {
        skips.push(allowlist_expr(allow)?);
    }
    if !skips.is_empty() {
        lines.push(filter(&skips));
    }
    Ok(())
}

/// Translate the bytes of a Gitleaks 8.30.1 config into Betterleaks v2 TOML.
pub fn translate(source: &[u8]) -> Result<String, ReviewError> {
    let source = std::str::from_utf8(source).map_err(|_| err())?;
    let config: Table = toml::from_str(source).map_err(|_| err())?;
    known(&config, &TOP)?;
    let mut lines = vec![
        "# Gitleaks 8.30.1 config/gitleaks.toml (commit 83d9cd684c87d95d656c1458ef04895a7f1cbd8e,"
            .to_owned(),
        "# SHA-256 e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf)".to_owned(),
        "# translated to Betterleaks v2 syntax by migrate-gitleaks.py.".to_owned(),
        format!(
            "title = {}",
            toml_str(&format!(
                "{} (Betterleaks v2 syntax)",
                text(config.get("title"))?
            ))
        ),
        "minVersion = \"2.0.0\"".to_owned(),
    ];
    let mut globals = Vec::new();
    if let Some(allow) = config.get("allowlist") {
        globals.push(allow.as_table().ok_or_else(err)?);
    }
    globals.extend(tables(config.get("allowlists"))?);
    if !globals.is_empty() {
        let skips = globals
            .into_iter()
            .map(allowlist_expr)
            .collect::<Result<Vec<_>, _>>()?;
        lines.push(filter(&skips));
    }
    let rules = config.get("rules").ok_or_else(err)?;
    for rule in tables(Some(rules))? {
        rule_lines(rule, &mut lines)?;
    }
    Ok(lines.join("\n") + "\n")
}
