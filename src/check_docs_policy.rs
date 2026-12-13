// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Check repository documentation policy compliance.

use crate::Result;
pub use crate::check_docs_policy_audit::audit;
use crate::check_docs_policy_io::{
    canonical_path, existing_path, io_err, load_json_strict, reject_unknown_keys,
    resolve_within_repo,
};
pub use crate::check_docs_policy_md::{glob_match, normalize_heading, parse_markdown};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "release-policy.documentation-check.v1";
const DEFAULT_EXEMPT_DIRS: &[&str] = &["stubs"];
const DEFAULT_REQUIRED_SECTIONS: &[&str] = &["Purpose", "Overview", "Related docs", "Notes"];
const CONFIG_KEYS: &[&str] = &[
    "version",
    "profile",
    "docs_root",
    "root_index",
    "folder_index",
    "required_paths",
    "index_exempt_directories",
    "section_exemptions",
    "required_sections",
    "baseline",
    "coverage",
    "change_rules",
];
const MAPPING_RULE_KEYS: &[&str] = &["paths", "docs"];
const BASELINE_KEYS: &[&str] = &["version", "findings"];
const FINDING_KEYS: &[&str] = &["code", "path", "message"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappingRule {
    pub paths: Vec<String>,
    pub docs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub version: i64,
    pub profile: String,
    pub docs_root: String,
    pub root_index: String,
    pub folder_index: String,
    pub required_paths: Vec<String>,
    pub index_exempt_directories: Vec<String>,
    pub section_exemptions: Vec<String>,
    pub required_sections: Vec<String>,
    pub baseline: Option<String>,
    pub coverage: Vec<MappingRule>,
    pub change_rules: Vec<MappingRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub code: String,
    pub path: String,
    pub message: String,
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub repo: PathBuf,
    pub config: String,
    pub changed_from: Option<String>,
    pub working_tree: bool,
    pub write_baseline: Option<String>,
    pub as_json: bool,
}

fn validate_folder_index(value: &str) -> Result<()> {
    if value.contains(['/', '\\', ':']) || value == "." || value == ".." {
        return Err(format!("folder_index must be a single file name: {value}"));
    }
    Ok(())
}

fn parse_strings(raw: Option<&Value>, field_name: &str, default: &[&str]) -> Result<Vec<String>> {
    let Some(val) = raw.filter(|v| !v.is_null()) else {
        return Ok(default.iter().map(|s| (*s).to_owned()).collect());
    };
    let Some(arr) = val.as_array() else {
        return Err(format!("{field_name} must contain non-empty strings"));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str().filter(|s| !s.is_empty()) else {
            return Err(format!("{field_name} must contain non-empty strings"));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_mapping_rules(raw: Option<&Value>, field_name: &str) -> Result<Vec<MappingRule>> {
    let Some(val) = raw.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(arr) = val.as_array() else {
        return Err(format!("{field_name} must be an array"));
    };
    let mut rules = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let n = idx + 1;
        let Some(obj) = item.as_object() else {
            return Err(format!("{field_name}[{n}] must be an object"));
        };
        reject_unknown_keys(obj, MAPPING_RULE_KEYS, &format!("{field_name}[{n}]"))?;
        let paths = parse_strings(obj.get("paths"), &format!("{field_name}[{n}].paths"), &[])?;
        let docs = parse_strings(obj.get("docs"), &format!("{field_name}[{n}].docs"), &[])?;
        if paths.is_empty() || docs.is_empty() {
            return Err(format!("{field_name}[{n}] requires paths and docs"));
        }
        rules.push(MappingRule { paths, docs });
    }
    Ok(rules)
}

fn is_exact_version_one(val: Option<&Value>) -> bool {
    matches!(val, Some(Value::Number(n)) if n.as_i64() == Some(1) && !n.to_string().contains('.'))
}

fn parse_required_fields(
    obj: &serde_json::Map<String, Value>,
) -> Result<(String, String, String, String)> {
    let req_str = |key: &str| -> Result<String> {
        match obj
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            Some(s) => Ok(s.to_owned()),
            None => Err(format!("{key} must be a non-empty string")),
        }
    };
    Ok((
        req_str("profile")?,
        req_str("docs_root")?,
        req_str("root_index")?,
        req_str("folder_index")?,
    ))
}

fn parse_baseline_field(
    repo_root: &Path,
    obj: &serde_json::Map<String, Value>,
) -> Result<Option<String>> {
    match obj.get("baseline") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => {
            resolve_within_repo(repo_root, s, "baseline")?;
            Ok(Some(s.clone()))
        }
        _ => Err("baseline must be a non-empty string when set".into()),
    }
}

fn validate_config_paths(
    repo_root: &Path,
    docs_root: &str,
    root_index: &str,
    folder_index: &str,
    required_paths: &[String],
) -> Result<()> {
    resolve_within_repo(repo_root, docs_root, "docs_root")?;
    resolve_within_repo(repo_root, root_index, "root_index")?;
    validate_folder_index(folder_index)?;
    for req in required_paths {
        resolve_within_repo(repo_root, req, "required_paths")?;
    }
    Ok(())
}

struct OptionalConfig {
    required_paths: Vec<String>,
    index_exempt_directories: Vec<String>,
    section_exemptions: Vec<String>,
    required_sections: Vec<String>,
    baseline: Option<String>,
    coverage: Vec<MappingRule>,
    change_rules: Vec<MappingRule>,
}

fn parse_optional_config(
    repo_root: &Path,
    obj: &serde_json::Map<String, Value>,
) -> Result<OptionalConfig> {
    let coverage = parse_mapping_rules(obj.get("coverage"), "coverage")?;
    for owner in coverage.iter().flat_map(|rule| &rule.docs) {
        if !owner.contains(['*', '?']) {
            resolve_within_repo(repo_root, owner, "coverage")?;
        }
    }
    Ok(OptionalConfig {
        required_paths: parse_strings(obj.get("required_paths"), "required_paths", &[])?,
        index_exempt_directories: parse_strings(
            obj.get("index_exempt_directories"),
            "index_exempt_directories",
            DEFAULT_EXEMPT_DIRS,
        )?,
        section_exemptions: parse_strings(
            obj.get("section_exemptions"),
            "section_exemptions",
            &[],
        )?,
        required_sections: parse_strings(
            obj.get("required_sections"),
            "required_sections",
            DEFAULT_REQUIRED_SECTIONS,
        )?,
        baseline: parse_baseline_field(repo_root, obj)?,
        coverage,
        change_rules: parse_mapping_rules(obj.get("change_rules"), "change_rules")?,
    })
}

pub fn load_config(repo_root: &Path, config_path: &str) -> Result<Config> {
    let resolved = resolve_within_repo(repo_root, config_path, "config")?;
    let raw = load_json_strict(
        &resolved,
        &format!("missing configuration: {config_path}"),
        &format!("invalid JSON in {config_path}"),
    )?;
    let Some(obj) = raw.as_object() else {
        return Err("configuration root must be an object".into());
    };
    reject_unknown_keys(obj, CONFIG_KEYS, "configuration")?;
    if !is_exact_version_one(obj.get("version")) {
        return Err(format!(
            "unsupported configuration version: {:?}",
            obj.get("version")
        ));
    }
    let (profile, docs_root, root_index, folder_index) = parse_required_fields(obj)?;
    let opt = parse_optional_config(repo_root, obj)?;
    validate_config_paths(
        repo_root,
        &docs_root,
        &root_index,
        &folder_index,
        &opt.required_paths,
    )?;
    Ok(Config {
        version: 1,
        profile,
        docs_root,
        root_index,
        folder_index,
        required_paths: opt.required_paths,
        index_exempt_directories: opt.index_exempt_directories,
        section_exemptions: opt.section_exemptions,
        required_sections: opt.required_sections,
        baseline: opt.baseline,
        coverage: opt.coverage,
        change_rules: opt.change_rules,
    })
}

pub fn load_baseline(repo_root: &Path, relative_path: &str) -> Result<BTreeSet<Finding>> {
    let resolved = resolve_within_repo(repo_root, relative_path, "baseline")?;
    let raw = load_json_strict(
        &resolved,
        &format!("missing documentation baseline: {relative_path}"),
        &format!("invalid JSON in documentation baseline {relative_path}"),
    )?;
    let unsupported = || format!("unsupported documentation baseline: {relative_path}");
    let obj = raw.as_object().ok_or_else(unsupported)?;
    reject_unknown_keys(obj, BASELINE_KEYS, "documentation baseline")?;
    if !is_exact_version_one(obj.get("version")) {
        return Err(unsupported());
    }
    let Some(items) = obj.get("findings").and_then(Value::as_array) else {
        return Err(format!(
            "documentation baseline findings must be an array: {relative_path}"
        ));
    };
    let mut result = BTreeSet::new();
    for (idx, item) in items.iter().enumerate() {
        let n = idx + 1;
        let Some(fobj) = item.as_object() else {
            return Err(format!(
                "documentation baseline finding {n} must be an object"
            ));
        };
        reject_unknown_keys(
            fobj,
            FINDING_KEYS,
            &format!("documentation baseline finding {n}"),
        )?;
        let code = fobj.get("code").and_then(Value::as_str).unwrap_or("");
        let path = fobj.get("path").and_then(Value::as_str).unwrap_or("");
        let message = fobj.get("message").and_then(Value::as_str).unwrap_or("");
        if code.is_empty() || path.is_empty() || message.is_empty() {
            return Err(format!("documentation baseline finding {n} is incomplete"));
        }
        if code == "missing-documentation-impact" {
            continue;
        }
        result.insert(Finding {
            code: code.to_owned(),
            path: path.to_owned(),
            message: message.to_owned(),
        });
    }
    Ok(result)
}

fn sorted_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let ordered: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), sorted_json(v)))
                .collect();
            Value::Object(ordered.into_iter().collect())
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sorted_json).collect()),
        other => other.clone(),
    }
}

fn write_baseline(repo_root: &Path, path: &Path, findings: &[Finding]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or("baseline path has no parent directory")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let parent = canonical_path(parent)?;
    if !parent.starts_with(repo_root) {
        return Err("baseline directory must stay within repository".into());
    }
    let mut sorted = findings.to_vec();
    sorted.sort();
    let payload_val = sorted_json(&json!({
        "version": 1,
        "findings": sorted.iter().map(|f| json!({
            "code": f.code, "message": f.message, "path": f.path,
        })).collect::<Vec<_>>(),
    }));
    let mut payload = serde_json::to_string_pretty(&payload_val).map_err(|e| e.to_string())?;
    payload.push('\n');
    let mut tmp = tempfile::Builder::new()
        .prefix(".docs-baseline-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(io_err)?;
    tmp.write_all(payload.as_bytes()).map_err(io_err)?;
    tmp.persist(path).map_err(|e| e.error.to_string())?;
    Ok(())
}

fn format_json_report(
    repo_root: &Path,
    profile: &str,
    findings: &[Finding],
    suppressed: usize,
    stale_baseline: usize,
) -> String {
    let val = sorted_json(&json!({
        "schema": SCHEMA,
        "repository": repo_root.to_string_lossy(),
        "profile": profile,
        "passed": findings.is_empty(),
        "baselined_findings": suppressed,
        "stale_baseline_entries": stale_baseline,
        "findings": findings.iter().map(|f| json!({
            "code": f.code, "message": f.message, "path": f.path,
        })).collect::<Vec<_>>(),
    }));
    format!("{}\n", serde_json::to_string_pretty(&val).unwrap())
}

fn format_report(
    as_json: bool,
    repo_root: &Path,
    profile: &str,
    findings: &[Finding],
    suppressed: usize,
    stale_baseline: usize,
) -> String {
    if as_json {
        return format_json_report(repo_root, profile, findings, suppressed, stale_baseline);
    }
    if !findings.is_empty() {
        let mut s = String::new();
        for f in findings {
            s.push_str(&format!("{}: {}: {}\n", f.code, f.path, f.message));
        }
        let suffix = if suppressed > 0 {
            format!(", {suppressed} baselined")
        } else {
            String::new()
        };
        s.push_str(&format!(
            "documentation check: {} new finding(s){suffix}\n",
            findings.len()
        ));
        return s;
    }
    let mut details = Vec::new();
    if suppressed > 0 {
        details.push(format!("{suppressed} baselined legacy finding(s)"));
    }
    if stale_baseline > 0 {
        let noun = if stale_baseline == 1 {
            "entry"
        } else {
            "entries"
        };
        details.push(format!("{stale_baseline} stale baseline {noun}"));
    }
    let suffix = if details.is_empty() {
        String::new()
    } else {
        format!("; {}", details.join(", "))
    };
    format!("documentation check: passed ({profile}{suffix})\n")
}

fn execute_command(opts: &Options) -> Result<(i32, String)> {
    if opts.repo.as_os_str().is_empty() || !opts.repo.is_dir() {
        return Err("--repo must name an existing directory".into());
    }
    let repo_root = existing_path(&opts.repo)?;
    let config = load_config(&repo_root, &opts.config)?;
    let mut all_findings = audit(
        &repo_root,
        &config,
        opts.changed_from.as_deref(),
        opts.working_tree,
    )?;
    if let Some(wb) = &opts.write_baseline {
        let baseline_path = resolve_within_repo(&repo_root, wb, "write-baseline")?;
        all_findings.retain(|f| f.code != "missing-documentation-impact");
        write_baseline(&repo_root, &baseline_path, &all_findings)?;
        return Ok((
            0,
            format!(
                "documentation baseline: wrote {} finding(s) to {wb}\n",
                all_findings.len()
            ),
        ));
    }
    let baseline_keys = match &config.baseline {
        Some(rel) => load_baseline(&repo_root, rel)?,
        None => BTreeSet::new(),
    };
    let all_set: BTreeSet<Finding> = all_findings.iter().cloned().collect();
    let findings: Vec<Finding> = all_findings
        .into_iter()
        .filter(|f| !baseline_keys.contains(f))
        .collect();
    let suppressed = all_set.len() - findings.len();
    let stale = baseline_keys.difference(&all_set).count();
    let out = format_report(
        opts.as_json,
        &repo_root,
        &config.profile,
        &findings,
        suppressed,
        stale,
    );
    Ok((i32::from(!findings.is_empty()), out))
}

pub fn run_command(opts: &Options) -> (i32, String, String) {
    if opts.changed_from.is_some() && opts.working_tree {
        return (
            2,
            String::new(),
            "documentation check failed: --changed-from and --working-tree cannot be used together\n".into(),
        );
    }
    match execute_command(opts) {
        Ok((code, out)) => (code, out, String::new()),
        Err(err) => (
            2,
            String::new(),
            format!("documentation check failed: {err}\n"),
        ),
    }
}
