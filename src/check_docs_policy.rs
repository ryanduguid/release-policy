// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Check repository documentation policy compliance.

use crate::{Result, common::run, git_revision::resolve_commit};
use regex::Regex;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

pub const SCHEMA: &str = "release-policy.documentation-check.v1";
const DEFAULT_EXEMPT_DIRS: &[&str] = &["stubs"];
const DEFAULT_REQUIRED_SECTIONS: &[&str] = &["Purpose", "Overview", "Related docs", "Notes"];
const IGNORED_WALK_DIRS: &[&str] = &[
    ".git",
    ".worktrees",
    ".workingtrees",
    "node_modules",
    "__pycache__",
    "target",
    ".venv",
    "venv",
    "dist",
    "build",
];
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

static FENCE_OPEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^ {0,3}(`{3,}|~{3,})").unwrap());
static HEADING_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^#{1,6}[ \t]+(.+)$").unwrap());
static LINK_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"!?\[[^\]]*\]\(([^)]+)\)").unwrap());
static SCHEME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*:").unwrap());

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
                f.write_str("any valid JSON value without duplicate object keys")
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

            fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::String(v)))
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

fn strip_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path
}

fn canonical_path(path: &Path) -> Result<PathBuf> {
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

fn to_posix_rel(path: &Path, repo_root: &Path) -> Result<String> {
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
    let Some(val) = raw else {
        return Ok(default.iter().map(|s| (*s).to_owned()).collect());
    };
    if val.is_null() {
        return Ok(default.iter().map(|s| (*s).to_owned()).collect());
    }
    let Some(arr) = val.as_array() else {
        return Err(format!("{field_name} must contain non-empty strings"));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(format!("{field_name} must contain non-empty strings"));
        };
        if s.is_empty() {
            return Err(format!("{field_name} must contain non-empty strings"));
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_mapping_rules(raw: Option<&Value>, field_name: &str) -> Result<Vec<MappingRule>> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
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
    match val {
        Some(Value::Number(n)) => n.as_i64() == Some(1) && !n.to_string().contains('.'),
        _ => false,
    }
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
        match obj.get(key).and_then(Value::as_str) {
            Some(s) if !s.is_empty() => Ok(s.to_owned()),
            _ => Err(format!("{key} must be a non-empty string")),
        }
    };
    let profile = req_str("profile")?;
    let docs_root = req_str("docs_root")?;
    let root_index = req_str("root_index")?;
    let folder_index = req_str("folder_index")?;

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

fn segment_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn glob_match(path: &str, pattern: &str) -> bool {
    let path_segs: Vec<&str> = path.split('/').collect();
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let mut memo: HashMap<(usize, usize), bool> = HashMap::new();

    fn inner(
        pi: usize,
        qi: usize,
        path_segs: &[&str],
        pat_segs: &[&str],
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(&cached) = memo.get(&(pi, qi)) {
            return cached;
        }
        let ans = if qi == pat_segs.len() {
            pi == path_segs.len()
        } else if pat_segs[qi] == "**" {
            inner(pi, qi + 1, path_segs, pat_segs, memo)
                || (pi < path_segs.len() && inner(pi + 1, qi, path_segs, pat_segs, memo))
        } else {
            pi < path_segs.len()
                && segment_match(path_segs[pi], pat_segs[qi])
                && inner(pi + 1, qi + 1, path_segs, pat_segs, memo)
        };
        memo.insert((pi, qi), ans);
        ans
    }

    inner(0, 0, &path_segs, &pat_segs, &mut memo)
}

fn matches_any(path: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| glob_match(path, p))
}

fn strip_inline_code(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let n = bytes.len();
    while i < n {
        if bytes[i] != b'`' {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let mut ticks = 1;
        while i + ticks < n && bytes[i + ticks] == b'`' {
            ticks += 1;
        }
        let needle = "`".repeat(ticks);
        let mut search_from = i + ticks;
        let mut found = None;
        while let Some(rel) = line[search_from..].find(&needle) {
            let pos = search_from + rel;
            let after_tick = pos + ticks < n && bytes[pos + ticks] == b'`';
            let before_tick = pos > i + ticks && bytes[pos - 1] == b'`';
            if !after_tick && !before_tick {
                found = Some(pos);
                break;
            }
            search_from = pos + 1;
        }
        if let Some(close) = found {
            i = close + ticks;
        } else {
            out.push_str(&needle);
            i += ticks;
        }
    }
    out
}

pub fn normalize_heading(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|c| !matches!(c, '`' | '*' | '_' | '~'))
        .collect();
    cleaned
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn parse_markdown(text: &str) -> (BTreeSet<String>, Vec<String>) {
    let mut found_headings = BTreeSet::new();
    let mut found_targets = Vec::new();
    let mut fence: Option<(char, usize)> = None;

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some((fchar, flen)) = fence {
            let stripped = line.trim_start_matches(' ');
            let leading = line.len() - stripped.len();
            if leading <= 3 {
                let run = stripped.chars().take_while(|&c| c == fchar).count();
                if run >= flen && stripped[run * fchar.len_utf8()..].trim().is_empty() {
                    fence = None;
                }
            }
            continue;
        }
        if let Some(m) = FENCE_OPEN_RE.captures(line) {
            let marker = &m[1];
            fence = Some((marker.chars().next().unwrap(), marker.len()));
            continue;
        }

        if let Some(caps) = HEADING_RE.captures(line) {
            let raw_heading = caps[1]
                .trim_end_matches([' ', '\t'])
                .trim_end_matches('#')
                .trim_end_matches([' ', '\t']);
            found_headings.insert(normalize_heading(raw_heading));
        }
        let prose = strip_inline_code(line);
        for caps in LINK_RE.captures_iter(&prose) {
            let mut target = caps[1].trim();
            if target.starts_with('<') && target.ends_with('>') && target.len() >= 2 {
                target = &target[1..target.len() - 1];
            } else if target.contains(" \"") || target.contains(" '") {
                target = target.split_whitespace().next().unwrap_or("");
            }
            found_targets.push(target.to_owned());
        }
    }

    (found_headings, found_targets)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn local_target(source: &Path, target: &str, repo_root: &Path) -> Result<(Option<PathBuf>, bool)> {
    if target.is_empty()
        || target.starts_with('#')
        || target.starts_with("//")
        || SCHEME_RE.is_match(target)
    {
        return Ok((None, false));
    }
    let before_hash = target.split('#').next().unwrap_or("");
    let before_query = before_hash.split('?').next().unwrap_or("");
    let cleaned = percent_decode(before_query);
    if cleaned.is_empty() {
        return Ok((None, false));
    }
    if cleaned.starts_with('/') || cleaned.starts_with('\\') || Path::new(&cleaned).is_absolute() {
        return Ok((None, true));
    }
    let parent = source.parent().unwrap_or(repo_root);
    let candidate = canonical_path(&parent.join(&cleaned))?;
    if !candidate.starts_with(repo_root) {
        return Ok((Some(candidate), true));
    }
    Ok((Some(candidate), false))
}

fn all_repo_paths(repo_root: &Path) -> Result<Vec<String>> {
    fn walk(dir: &Path, repo_root: &Path, out: &mut Vec<String>) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| e.to_string())?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let path = entry.path();
            let ftype = entry.file_type().map_err(|e| e.to_string())?;
            if ftype.is_dir() {
                if IGNORED_WALK_DIRS.contains(&name_str.as_ref()) {
                    continue;
                }
                out.push(to_posix_rel(&path, repo_root)?);
                walk(&path, repo_root, out)?;
            } else {
                out.push(to_posix_rel(&path, repo_root)?);
            }
        }
        Ok(())
    }

    let mut out = Vec::new();
    walk(repo_root, repo_root, &mut out)?;
    out.sort();
    Ok(out)
}

fn walk_docs_markdown(docs_root: &Path) -> Result<Vec<PathBuf>> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| e.to_string())?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let path = entry.path();
            let ftype = entry.file_type().map_err(|e| e.to_string())?;
            if ftype.is_dir() {
                if !name_str.starts_with('.') && !IGNORED_WALK_DIRS.contains(&name_str.as_ref()) {
                    walk(&path, out)?;
                }
            } else if name_str.to_ascii_lowercase().ends_with(".md") {
                out.push(path);
            }
        }
        Ok(())
    }

    let mut out = Vec::new();
    walk(docs_root, &mut out)?;
    out.sort();
    Ok(out)
}

fn get_parsed<'a>(
    path: &Path,
    cache: &'a mut HashMap<PathBuf, (BTreeSet<String>, Vec<String>)>,
) -> Result<&'a (BTreeSet<String>, Vec<String>)> {
    let resolved = canonical_path(path)?;
    if !cache.contains_key(&resolved) {
        let text = fs::read_to_string(&resolved).map_err(|e| e.to_string())?;
        cache.insert(resolved.clone(), parse_markdown(&text));
    }
    Ok(cache.get(&resolved).unwrap())
}

fn expected_index(repo_root: &Path, directory: &Path, config: &Config) -> Result<PathBuf> {
    let docs_root = canonical_path(&repo_root.join(&config.docs_root))?;
    if canonical_path(directory)? == docs_root {
        canonical_path(&repo_root.join(&config.root_index))
    } else {
        Ok(directory.join(&config.folder_index))
    }
}

fn audit_one_index(
    repo_root: &Path,
    directory: &Path,
    config: &Config,
    cache: &mut HashMap<PathBuf, (BTreeSet<String>, Vec<String>)>,
) -> Result<Vec<Finding>> {
    let index = expected_index(repo_root, directory, config)?;
    let index_rel = to_posix_rel(&index, repo_root)?;
    if !index.is_file() {
        return Ok(vec![Finding {
            code: "missing-index".into(),
            path: index_rel,
            message: "documentation folder lacks its configured index".into(),
        }]);
    }

    let targets = get_parsed(&index, cache)?.1.clone();
    let mut linked = BTreeSet::new();
    for target in &targets {
        let (candidate, escaped) = local_target(&index, target, repo_root)?;
        if let Some(c) = candidate
            && !escaped
        {
            linked.insert(to_posix_rel(&c, repo_root)?);
        }
    }

    let mut entries: Vec<_> = fs::read_dir(directory)
        .map_err(|e| e.to_string())?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    entries.sort_by_key(|e| e.file_name());

    let index_canon = canonical_path(&index)?;
    let mut findings = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        let child = entry.path();
        let child_rel = to_posix_rel(&child, repo_root)?;
        if child.is_file()
            && child
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
            && canonical_path(&child)? != index_canon
        {
            if !linked.contains(&child_rel) {
                findings.push(Finding {
                    code: "unindexed-document".into(),
                    path: child_rel,
                    message: format!("not linked from {index_rel}"),
                });
            }
        } else if child.is_dir()
            && !config
                .index_exempt_directories
                .iter()
                .any(|d| d == name_str.as_ref())
        {
            let child_index = expected_index(repo_root, &child, config)?;
            let child_index_rel = to_posix_rel(&child_index, repo_root)?;
            if !linked.contains(&child_index_rel) {
                findings.push(Finding {
                    code: "unindexed-folder".into(),
                    path: child_rel,
                    message: format!("folder index not linked from {index_rel}"),
                });
            }
        }
    }
    Ok(findings)
}

fn audit_indexes(
    repo_root: &Path,
    config: &Config,
    cache: &mut HashMap<PathBuf, (BTreeSet<String>, Vec<String>)>,
) -> Result<Vec<Finding>> {
    let docs_root = canonical_path(&repo_root.join(&config.docs_root))?;
    if !docs_root.is_dir() {
        return Ok(vec![Finding {
            code: "missing-docs-root".into(),
            path: config.docs_root.clone(),
            message: "configured docs root does not exist".into(),
        }]);
    }

    fn collect_dirs(dir: &Path, exempt: &[String], out: &mut Vec<PathBuf>) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| e.to_string())?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let path = entry.path();
            if path.is_dir()
                && !name_str.starts_with('.')
                && !exempt.iter().any(|d| d == name_str.as_ref())
            {
                out.push(path.clone());
                collect_dirs(&path, exempt, out)?;
            }
        }
        Ok(())
    }

    let mut dirs = Vec::new();
    collect_dirs(&docs_root, &config.index_exempt_directories, &mut dirs)?;
    dirs.sort();

    let mut findings = Vec::new();
    for dir in dirs {
        findings.extend(audit_one_index(repo_root, &dir, config, cache)?);
    }
    findings.extend(audit_one_index(repo_root, &docs_root, config, cache)?);
    Ok(findings)
}

fn audit_links_and_sections(
    repo_root: &Path,
    config: &Config,
    cache: &mut HashMap<PathBuf, (BTreeSet<String>, Vec<String>)>,
) -> Result<Vec<Finding>> {
    let docs_root = canonical_path(&repo_root.join(&config.docs_root))?;
    if !docs_root.is_dir() {
        return Ok(Vec::new());
    }

    let required: Vec<(String, &str)> = config
        .required_sections
        .iter()
        .map(|s| (normalize_heading(s), s.as_str()))
        .collect();
    let mut findings = Vec::new();

    for source in walk_docs_markdown(&docs_root)? {
        let relative = to_posix_rel(&source, repo_root)?;
        let (present_headings, targets) = {
            let parsed = get_parsed(&source, cache)?;
            (parsed.0.clone(), parsed.1.clone())
        };
        for target in &targets {
            let (candidate, escaped) = local_target(&source, target, repo_root)?;
            if escaped {
                findings.push(Finding {
                    code: "broken-link".into(),
                    path: relative.clone(),
                    message: format!("target escapes repository: {target}"),
                });
            } else if let Some(c) = candidate
                && !c.exists()
            {
                findings.push(Finding {
                    code: "broken-link".into(),
                    path: relative.clone(),
                    message: format!("target does not exist: {target}"),
                });
            }
        }

        let is_folder_index = source
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == config.folder_index);
        if relative == config.root_index
            || is_folder_index
            || matches_any(&relative, &config.section_exemptions)
        {
            continue;
        }
        for (normalized, display) in &required {
            if !present_headings.contains(normalized) {
                findings.push(Finding {
                    code: "missing-section".into(),
                    path: relative.clone(),
                    message: format!("missing section: {display}"),
                });
            }
        }
    }
    Ok(findings)
}

fn audit_coverage(config: &Config, paths: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (idx, rule) in config.coverage.iter().enumerate() {
        if !paths.iter().any(|p| matches_any(p, &rule.paths)) {
            continue;
        }
        if !paths.iter().any(|p| matches_any(p, &rule.docs)) {
            findings.push(Finding {
                code: "missing-coverage-owner".into(),
                path: format!("coverage[{}]", idx + 1),
                message: format!(
                    "no documentation matches configured owners: {}",
                    rule.docs.join(", ")
                ),
            });
        }
    }
    findings
}

fn run_git_nul(repo_root: &Path, args: &[&str]) -> Result<Vec<String>> {
    let out = run(repo_root, "git", args)?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if err.is_empty() {
            format!("git {} failed", args.join(" "))
        } else {
            err
        });
    }
    let mut paths = Vec::new();
    for chunk in out.stdout.split(|&b| b == 0) {
        if !chunk.is_empty() {
            paths.push(String::from_utf8(chunk.to_vec()).map_err(|e| e.to_string())?);
        }
    }
    Ok(paths)
}

fn changed_paths(repo_root: &Path, base: &str) -> Result<Vec<String>> {
    if base.is_empty() || base.starts_with('-') {
        return Err(format!("revision is not a commit in this checkout: {base}"));
    }
    let sha = resolve_commit(repo_root, base)?;
    let range = format!("{sha}...HEAD");
    let mut set: BTreeSet<String> = run_git_nul(repo_root, &["diff", "--name-only", "-z", &range])?
        .into_iter()
        .collect();
    Ok(set.drain_first_all())
}

trait DrainAll {
    fn drain_first_all(&mut self) -> Vec<String>;
}

impl DrainAll for BTreeSet<String> {
    fn drain_first_all(&mut self) -> Vec<String> {
        std::mem::take(self).into_iter().collect()
    }
}

fn working_tree_paths(repo_root: &Path) -> Result<Vec<String>> {
    let mut set: BTreeSet<String> = run_git_nul(repo_root, &["diff", "--name-only", "-z", "HEAD"])?
        .into_iter()
        .collect();
    set.extend(run_git_nul(
        repo_root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )?);
    Ok(set.into_iter().collect())
}

fn audit_change_impact(changed: &[String], rules: &[MappingRule]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (idx, rule) in rules.iter().enumerate() {
        let code_changes: Vec<&str> = changed
            .iter()
            .filter(|p| matches_any(p, &rule.paths))
            .map(String::as_str)
            .collect();
        if code_changes.is_empty() || changed.iter().any(|p| matches_any(p, &rule.docs)) {
            continue;
        }
        let sample: Vec<&str> = code_changes.into_iter().take(5).collect();
        findings.push(Finding {
            code: "missing-documentation-impact".into(),
            path: format!("change_rules[{}]", idx + 1),
            message: format!(
                "changes to {} require one of: {}",
                sample.join(", "),
                rule.docs.join(", ")
            ),
        });
    }
    findings
}

pub fn audit(
    repo_root: &Path,
    config: &Config,
    changed_from: Option<&str>,
    working_tree: bool,
) -> Result<Vec<Finding>> {
    let mut cache = HashMap::new();
    let mut findings = BTreeSet::new();
    for req in &config.required_paths {
        if !repo_root.join(req).exists() {
            findings.insert(Finding {
                code: "missing-required-path".into(),
                path: req.clone(),
                message: "required documentation surface is missing".into(),
            });
        }
    }
    findings.extend(audit_indexes(repo_root, config, &mut cache)?);
    findings.extend(audit_links_and_sections(repo_root, config, &mut cache)?);
    if !config.coverage.is_empty() {
        findings.extend(audit_coverage(config, &all_repo_paths(repo_root)?));
    }
    if let Some(base) = changed_from {
        findings.extend(audit_change_impact(
            &changed_paths(repo_root, base)?,
            &config.change_rules,
        ));
    } else if working_tree {
        findings.extend(audit_change_impact(
            &working_tree_paths(repo_root)?,
            &config.change_rules,
        ));
    }
    Ok(findings.into_iter().collect())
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
            "code": f.code,
            "message": f.message,
            "path": f.path,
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

pub fn run_command(opts: &Options) -> (i32, String, String) {
    if opts.changed_from.is_some() && opts.working_tree {
        return (
            2,
            String::new(),
            "documentation check failed: --changed-from and --working-tree cannot be used together\n"
                .into(),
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
        let stale_baseline = baseline_keys.difference(&all_set).count();

        let out = if opts.as_json {
            let val = sorted_json(&json!({
                "schema": SCHEMA,
                "repository": repo_root.to_string_lossy(),
                "profile": config.profile,
                "passed": findings.is_empty(),
                "baselined_findings": suppressed,
                "stale_baseline_entries": stale_baseline,
                "findings": findings.iter().map(|f| json!({
                    "code": f.code,
                    "message": f.message,
                    "path": f.path,
                })).collect::<Vec<_>>(),
            }));
            format!("{}\n", serde_json::to_string_pretty(&val).unwrap())
        } else if !findings.is_empty() {
            let mut s = String::new();
            for f in &findings {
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
            s
        } else {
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
            format!("documentation check: passed ({}{suffix})\n", config.profile)
        };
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
