// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Check repository documentation policy compliance.

use crate::Result;
pub use crate::check_docs_policy_audit::audit;
pub use crate::check_docs_policy_md::{glob_match, normalize_heading, parse_markdown};
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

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

struct StrictJson(Value);

impl<'de> de::Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJson;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON without duplicate keys")
            }
            fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::Bool(v)))
            }
            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::from(v)))
            }
            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::from(v)))
            }
            fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::from(v)))
            }
            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::String(v.to_owned())))
            }
            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut vec = Vec::new();
                while let Some(StrictJson(elem)) = seq.next_element()? {
                    vec.push(elem);
                }
                Ok(StrictJson(Value::Array(vec)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut obj = Map::new();
                while let Some((key, StrictJson(val))) = map.next_entry::<String, StrictJson>()? {
                    if obj.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate JSON key: {key}")));
                    }
                    obj.insert(key, val);
                }
                Ok(StrictJson(Value::Object(obj)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}

#[cfg(windows)]
fn strip_verbatim(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path
}

#[cfg(not(windows))]
fn strip_verbatim(path: PathBuf) -> PathBuf {
    path
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn canonical_path(path: &Path) -> Result<PathBuf> {
    let mut existing = path.to_path_buf();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !existing.pop() {
            break;
        }
    }
    let mut base = if existing.exists() {
        strip_verbatim(fs::canonicalize(&existing).map_err(|e| e.to_string())?)
    } else {
        existing
    };
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    Ok(normalize_lexical(&base))
}

pub(crate) fn to_posix_rel(path: &Path, repo_root: &Path) -> Result<String> {
    let rel = path
        .strip_prefix(repo_root)
        .map_err(|_| format!("path escapes repository: {}", path.display()))?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Ok(parts.join("/"))
}

fn resolve_within_repo(repo_root: &Path, rel_path: &str, label: &str) -> Result<PathBuf> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(format!("{label} must be a non-empty relative path"));
    }
    let p = Path::new(rel_path);
    if rel_path.starts_with('/') || rel_path.starts_with('\\') || p.is_absolute() {
        return Err(format!("{label} must stay within repository: {rel_path}"));
    }
    let candidate = canonical_path(&repo_root.join(p))?;
    if !candidate.starts_with(repo_root) {
        return Err(format!("{label} must stay within repository: {rel_path}"));
    }
    Ok(candidate)
}

fn validate_folder_index(value: &str) -> Result<()> {
    if value.contains('/') || value.contains('\\') || value == "." || value == ".." {
        return Err(format!("folder_index must be a single file name: {value}"));
    }
    Ok(())
}

fn load_json_strict(path: &Path, missing_msg: &str, invalid_msg: &str) -> Result<Value> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(missing_msg.to_owned()),
        Err(e) => return Err(e.to_string()),
    };
    let parsed: StrictJson =
        serde_json::from_str(&text).map_err(|e| format!("{invalid_msg}: {e}"))?;
    Ok(parsed.0)
}

fn reject_unknown_keys(map: &Map<String, Value>, allowed: &[&str], label: &str) -> Result<()> {
    let mut unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        return Err(format!(
            "unknown field(s) in {label}: {}",
            unknown.join(", ")
        ));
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
    let (profile, docs_root, root_index, folder_index) = (
        req_str("profile")?,
        req_str("docs_root")?,
        req_str("root_index")?,
        req_str("folder_index")?,
    );
    resolve_within_repo(repo_root, &docs_root, "docs_root")?;
    resolve_within_repo(repo_root, &root_index, "root_index")?;
    validate_folder_index(&folder_index)?;
    let baseline = match obj.get("baseline") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() => {
            resolve_within_repo(repo_root, s, "baseline")?;
            Some(s.clone())
        }
        _ => return Err("baseline must be a non-empty string when set".into()),
    };
    let required_paths = parse_strings(obj.get("required_paths"), "required_paths", &[])?;
    for req in &required_paths {
        resolve_within_repo(repo_root, req, "required_paths")?;
    }
    Ok(Config {
        version: 1,
        profile,
        docs_root,
        root_index,
        folder_index,
        required_paths,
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
        baseline,
        coverage: parse_mapping_rules(obj.get("coverage"), "coverage")?,
        change_rules: parse_mapping_rules(obj.get("change_rules"), "change_rules")?,
    })
}

pub fn load_baseline(repo_root: &Path, relative_path: &str) -> Result<BTreeSet<Finding>> {
    let resolved = resolve_within_repo(repo_root, relative_path, "baseline")?;
    let raw = load_json_strict(
        &resolved,
        &format!("missing documentation baseline: {relative_path}"),
        &format!("invalid JSON in documentation baseline {relative_path}"),
    )?;
    let Some(obj) = raw.as_object() else {
        return Err(format!(
            "unsupported documentation baseline: {relative_path}"
        ));
    };
    reject_unknown_keys(obj, BASELINE_KEYS, "documentation baseline")?;
    if !is_exact_version_one(obj.get("version")) {
        return Err(format!(
            "unsupported documentation baseline: {relative_path}"
        ));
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

pub fn write_baseline(path: &Path, findings: &[Finding]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or("baseline path has no parent directory")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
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
        .map_err(|e| e.to_string())?;
    tmp.write_all(payload.as_bytes())
        .map_err(|e| e.to_string())?;
    tmp.persist(path).map_err(|e| e.error.to_string())?;
    Ok(())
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
        return format!("{}\n", serde_json::to_string_pretty(&val).unwrap());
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

pub fn run_command(opts: &Options) -> (i32, String, String) {
    if opts.changed_from.is_some() && opts.working_tree {
        return (
            2,
            String::new(),
            "documentation check failed: --changed-from and --working-tree cannot be used together\n".into(),
        );
    }
    let exec = (|| -> Result<(i32, String)> {
        let repo_root = canonical_path(&opts.repo)?;
        let config = load_config(&repo_root, &opts.config)?;
        let all_findings = audit(
            &repo_root,
            &config,
            opts.changed_from.as_deref(),
            opts.working_tree,
        )?;
        if let Some(wb) = &opts.write_baseline {
            let baseline_path = resolve_within_repo(&repo_root, wb, "write-baseline")?;
            write_baseline(&baseline_path, &all_findings)?;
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
    })();
    match exec {
        Ok((code, out)) => (code, out, String::new()),
        Err(err) => (
            2,
            String::new(),
            format!("documentation check failed: {err}\n"),
        ),
    }
}
