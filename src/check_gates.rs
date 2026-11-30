// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `release-policy check-gates`: check an aggregate gate job, as
//! `.github/ci/check_gates.py` did.
//!
//! Run from the repository root by the gate job of WORKFLOW, with `RESULTS`
//! set to `toJSON(needs)` and, on pull requests, the merge commit checked out
//! with its parents (`fetch-depth: 2`). It fails when:
//!
//! - a needed job did not succeed (skipped with `--no-results`, where the gate
//!   applies its own result rules);
//! - a job in WORKFLOW other than GATE and the exempt jobs is missing from needs;
//! - on a pull request, a job in the base copy or unique context predecessor
//!   (or, without one, unique same-id predecessor) of WORKFLOW is gone, and
//!   WORKFLOW has no comment `# removed-jobs: JOB` at the start of a line
//!   naming it;
//! - a line at job-key indentation in the jobs block is not a job key it can read.
//!
//! Every failure, including a configuration error, exits 1 with one line.

use crate::py;
use crate::pyjson::{self, Json};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::sync::LazyLock;

/// The names a job can report, or `None` when they cannot be read.
pub type Names = Option<BTreeSet<String>>;
/// Job ids mapped to the names they can report.
pub type Jobs = BTreeMap<String, Names>;

const WORKFLOWS: &str = ".github/workflows/";
const DECLARATION: &str = "# removed-jobs:";
const USAGE: &str = "ValueError: expected WORKFLOW GATE [--exempt JOB ...] [--no-results]";
const EXPRESSION_STRING: &str = r"'((?:[^']|'')*)'";

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

static VARIABLE: LazyLock<Regex> =
    LazyLock::new(|| regex(r"^\$\{\{\s*matrix\.([A-Za-z_][A-Za-z_0-9]*)\s*\}\}$"));
static CONDITIONAL: LazyLock<Regex> = LazyLock::new(|| {
    regex(&format!(
        r"^\$\{{\{{\s*matrix\.[A-Za-z_][A-Za-z_0-9]*\s*==\s*{EXPRESSION_STRING}\s*&&\s*{EXPRESSION_STRING}\s*\|\|\s*{EXPRESSION_STRING}\s*\}}\}}$"
    ))
});
static SINGLE_QUOTED: LazyLock<Regex> =
    LazyLock::new(|| regex(&format!(r"^{EXPRESSION_STRING}\s*(?:#.*)?$")));
static NUMBER: LazyLock<Regex> = LazyLock::new(|| regex(r"^[-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?$"));
static PLAIN_REFUSED: LazyLock<Regex> = LazyLock::new(|| regex(r":\s|[\r\n]"));

/// Git as the check reads it; tests substitute their own trees.
pub trait Git {
    /// `git ARGS` as text with universal newlines, or the one-line failure.
    fn text(&self, args: &[&str]) -> Result<String, String>;
    /// The NUL-separated paths under `.github/workflows/` at `HEAD^1`,
    /// keeping CR and LF in names, with the trailing empty entry.
    fn base_paths(&self) -> Result<Vec<String>, String>;
}

/// The `git` on `PATH`, run in the working directory.
pub struct SystemGit;

impl Git for SystemGit {
    fn text(&self, args: &[&str]) -> Result<String, String> {
        let text = py::decode_utf8(&run_git(args)?).map_err(unicode_error)?;
        Ok(py::universal_newlines(&text))
    }

    fn base_paths(&self) -> Result<Vec<String>, String> {
        let raw = run_git(&[
            "ls-tree",
            "-r",
            "--name-only",
            "-z",
            "HEAD^1",
            "--",
            WORKFLOWS,
        ])?;
        let text = py::decode_utf8(&raw).map_err(unicode_error)?;
        Ok(text.split('\0').map(String::from).collect())
    }
}

fn run_git(args: &[&str]) -> Result<Vec<u8>, String> {
    let out = std::process::Command::new("git")
        .args(args)
        .output()
        .map_err(os_error("git", py::OsStyle::Native))?;
    if out.status.success() {
        return Ok(out.stdout);
    }
    let command = std::iter::once("git")
        .chain(args.iter().copied())
        .map(py::repr_str)
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "CalledProcessError: Command '[{command}]' returned non-zero exit status {}.",
        out.status.code().unwrap_or(1)
    ))
}

fn unicode_error(error: py::DecodeError) -> String {
    format!("UnicodeDecodeError: {error}")
}

fn os_error(filename: &str, style: py::OsStyle) -> impl Fn(std::io::Error) -> String + '_ {
    move |error| {
        format!(
            "{}: {}",
            os_error_name(error.kind()),
            py::oserror_str(&error, filename, style)
        )
    }
}

fn os_error_name(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::NotFound => "FileNotFoundError",
        ErrorKind::PermissionDenied => "PermissionError",
        ErrorKind::NotADirectory => "NotADirectoryError",
        _ => "OSError",
    }
}

/// `s[n:]`, counting code points.
fn after(s: &str, n: usize) -> &str {
    s.char_indices().nth(n).map_or("", |(i, _)| &s[i..])
}

/// `s[n:n+1]` as a character.
fn at(s: &str, n: usize) -> Option<char> {
    s.chars().nth(n)
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

fn comment(line: &str) -> bool {
    line.trim_start_matches(py::is_space).starts_with('#')
}

/// A line that is neither blank nor a comment.
fn content(line: &str) -> bool {
    !py::strip(line).is_empty() && !comment(line)
}

/// The text after a key's first colon, stripped.
fn tail(line: &str) -> &str {
    py::strip(line.split_once(':').map_or("", |(_, rest)| rest))
}

fn id_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

/// The job id a line (without its indentation) declares, or `None` if it is
/// not a plain key.
pub fn job_key(text: &str) -> Option<String> {
    let quote = text.chars().next().filter(|c| matches!(c, '\'' | '"'));
    let rest = &text[quote.map_or(0, char::len_utf8)..];
    let length = rest
        .find(|c: char| !(id_start(c) || c.is_ascii_digit() || c == '-'))
        .unwrap_or(rest.len());
    let (name, rest) = rest.split_at(length);
    if !name.starts_with(id_start) {
        return None;
    }
    let rest = match quote {
        Some(quote) => rest.strip_prefix(quote)?,
        None => rest,
    };
    let rest = rest.trim_start_matches([' ', '\t']).strip_prefix(':')?;
    matches!(rest.chars().next(), None | Some(' ' | '\t')).then(|| name.to_string())
}

/// Drop a trailing comment (a `#` after whitespace), then strip.
fn without_comment(text: &str) -> &str {
    let mut previous = None;
    for (index, c) in text.char_indices() {
        if c == '#' && previous.is_some_and(py::is_space) {
            return py::strip(&text[..index]);
        }
        previous = Some(c);
    }
    py::strip(text)
}

/// Read a single-line literal name; unsupported YAML stays unknown.
pub fn literal_name(text: &str) -> Option<String> {
    // YAML separates with space and tab only, so other whitespace stays unknown.
    if text
        .chars()
        .any(|c| py::is_space(c) && c != ' ' && c != '\t')
    {
        return None;
    }
    let text = py::strip(text);
    if text.starts_with('"') {
        let chars: Vec<char> = text.chars().collect();
        let (value, end) = pyjson::scanstring(&chars, 1).ok()?;
        let rest: String = chars[end..].iter().collect();
        let rest = py::strip(&rest);
        let single = !value.is_empty() && !value.contains(['\r', '\n']);
        return (single && (rest.is_empty() || rest.starts_with('#'))).then_some(value);
    }
    if text.starts_with('\'') {
        let captures = SINGLE_QUOTED.captures(text)?;
        return (!captures[1].is_empty()).then(|| captures[1].replace("''", "'"));
    }
    let text = without_comment(text);
    let refused = text.is_empty()
        || text.starts_with(|c| "!&*[]{}>|%@`#.+-0123456789".contains(c))
        || PLAIN_REFUSED.is_match(text)
        || ["null", "true", "false", "yes", "no", "on", "off", "~"]
            .contains(&text.to_lowercase().as_str())
        || NUMBER.is_match(text);
    (!refused).then(|| text.to_string())
}

/// One plain block property's lines, or `None` for unsupported structures.
fn block<'a>(lines: &[&'a str], key: &str, indent_width: usize) -> Option<Vec<&'a str>> {
    let prefix = " ".repeat(indent_width);
    let positions: Vec<usize> = (0..lines.len())
        .filter(|&i| {
            lines[i].starts_with(&prefix)
                && job_key(&lines[i][indent_width..]).as_deref() == Some(key)
        })
        .collect();
    let [start] = positions[..] else {
        return None;
    };
    let header = tail(lines[start]);
    if !header.is_empty() && !header.starts_with('#') {
        return None;
    }
    let end = (start + 1..lines.len())
        .find(|&i| content(lines[i]) && indent(lines[i]) <= indent_width)
        .unwrap_or(lines.len());
    Some(lines[start + 1..end].to_vec())
}

/// Static include rows with scalar values and no other matrix dimensions.
pub fn matrix_values(lines: &[&str], key: &str) -> Names {
    let strategy = block(lines, "strategy", 4)?;
    let matrix = block(&strategy, "matrix", 6)?;
    let include = block(&matrix, "include", 8)?;
    for line in &matrix {
        if content(line)
            && at(line, 8) != Some(' ')
            && job_key(after(line, 8)).as_deref() != Some("include")
        {
            return None;
        }
    }
    let mut rows: Vec<BTreeMap<String, String>> = Vec::new();
    for line in include.into_iter().filter(|line| content(line)) {
        if line.starts_with("          - ") {
            rows.push(BTreeMap::new());
        } else if !line.starts_with("            ") || matches!(at(line, 12), None | Some(' ')) {
            return None;
        }
        let row = rows.last_mut()?;
        let field = job_key(&line[12..])?;
        let value = literal_name(line.split_once(':')?.1)?;
        if row.contains_key(&field) || value.contains("${{") {
            return None;
        }
        row.insert(field, value);
    }
    let values = rows
        .iter()
        .map(|row| row.get(key).cloned())
        .collect::<Option<BTreeSet<_>>>()?;
    (!rows.is_empty()).then_some(values)
}

fn unquote(text: &str) -> String {
    text.replace("''", "'")
}

/// Resolve the finite expression forms in use; keep all others conservative.
fn reported_names(name: Option<String>, lines: &[&str], job: &str) -> Names {
    let name = name?;
    let mut names = BTreeSet::from([name.clone()]);
    if let Some(variable) = VARIABLE.captures(&name)
        && let Some(values) = matrix_values(lines, &variable[1])
    {
        names = values;
    }
    if let Some(conditional) = CONDITIONAL.captures(&name)
        && !conditional[2].is_empty()
        && !conditional[3].is_empty()
    {
        names = BTreeSet::from([unquote(&conditional[2]), unquote(&conditional[3])]);
    }
    let properties: BTreeSet<Option<String>> = lines
        .iter()
        .filter(|line| line.starts_with("    ") && !matches!(at(line, 4), None | Some(' ')))
        .map(|line| job_key(&line[4..]))
        .collect();
    let has = |key: &str| properties.contains(&Some(key.to_string()));
    if !has("name") && has("strategy") {
        // GitHub reports "job (values)", or the bare id when the strategy has no matrix.
        names = BTreeSet::from([job.to_string(), format!("{job} (${{{{ matrix }}}})")]);
    }
    if has("uses") {
        names = names
            .into_iter()
            .map(|name| format!("{name} / ${{{{ called-job }}}}"))
            .collect();
    }
    Some(names)
}

/// Job ids mapped to their possible reported names, plus the unreadable
/// job-level lines; `None` without a jobs block.
pub fn parse_jobs(text: &str) -> Option<(Jobs, Vec<String>)> {
    let (_, jobs_block) = text.split_once("\njobs:\n")?;
    let mut names: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut bodies: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut unreadable = Vec::new();
    let mut job: Option<String> = None;
    let (mut unknown, mut in_name, mut has_property) = (false, false, false);
    let mut properties = BTreeSet::new();
    for line in py::splitlines(jobs_block) {
        if py::strip(line).is_empty() || line.trim_start_matches([' ', '\t']).starts_with('#') {
            continue;
        }
        if !matches!(line.chars().next(), Some(' ' | '#')) {
            break; // the next top-level key ends the jobs block
        }
        if line.starts_with("  ") && !matches!(at(line, 2), None | Some(' ' | '#')) {
            job = job_key(&line[2..]);
            match &job {
                None => unreadable.push(line.to_string()),
                Some(id) => {
                    if names.contains_key(id) {
                        unreadable.push(line.to_string());
                    }
                    let value = tail(line);
                    unknown = !value.is_empty() && !value.starts_with('#');
                    names.insert(id.clone(), (!unknown).then(|| id.clone()));
                    bodies.insert(id.clone(), Vec::new());
                }
            }
            (in_name, has_property) = (false, false);
            properties.clear();
        } else if let Some(id) = &job
            && content(line)
        {
            bodies.get_mut(id).unwrap().push(line);
            let width = indent(line);
            if width < 4 || (!has_property && width != 4) {
                unknown = true;
            }
            if line.starts_with("    ") && !matches!(at(line, 4), None | Some(' ')) {
                has_property = true;
                let key = job_key(&line[4..]);
                in_name = key.as_deref() == Some("name");
                match key {
                    Some(key) if !properties.contains(&key) => {
                        if in_name {
                            names.insert(id.clone(), literal_name(line.split_once(':').unwrap().1));
                        }
                        properties.insert(key);
                    }
                    _ => unknown = true,
                }
            } else if in_name {
                unknown = true; // a continued name is outside the single-line reader
            }
            if unknown {
                names.insert(id.clone(), None);
            }
        }
    }
    let jobs = names
        .into_iter()
        .map(|(id, name)| {
            let names = reported_names(name, &bodies[&id], &id);
            (id, names)
        })
        .collect();
    Some((jobs, unreadable))
}

/// The job ids of a workflow, failing on any job-level line it cannot read.
pub fn job_ids(text: &str) -> Result<BTreeSet<String>, String> {
    let (jobs, unreadable) =
        parse_jobs(text).ok_or("Cannot find the jobs block; the gate check needs updating")?;
    if let Some(line) = unreadable.first() {
        return Err(format!(
            "Cannot read the job key {}; the gate check needs updating",
            py::repr_str(line)
        ));
    }
    Ok(jobs.into_keys().collect())
}

/// Keep unknown or expression-derived names unless their literal ends rule
/// out a match.
pub fn possible_context(names: &Names, context: &str) -> bool {
    let Some(names) = names else {
        return true;
    };
    names.iter().any(|name| match name.split_once("${{") {
        None => name == context,
        Some((prefix, expression)) => expression.rsplit_once("}}").is_none_or(|(_, suffix)| {
            context.len() >= prefix.len() + suffix.len()
                && context.starts_with(prefix)
                && context.ends_with(suffix)
        }),
    })
}

/// Event names from a scalar, flat list or plain block, as the namespaces
/// `callable` and `standalone`; aliases stay unknown.
pub fn workflow_modes(text: &str) -> Names {
    let lines = py::splitlines(text);
    let headers: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| job_key(line).as_deref() == Some("on"))
        .collect();
    let [header] = headers[..] else {
        return None;
    };
    let value = tail(header);
    let mut events = BTreeSet::new();
    if value.is_empty() || value.starts_with('#') {
        // The unique plain header above is exactly the header block() reads.
        for line in block(&lines, "on", 0)
            .unwrap()
            .into_iter()
            .filter(|line| content(line))
        {
            if line.starts_with("  ") && at(line, 2) != Some(' ') {
                let event = job_key(&line[2..])?;
                if !events.insert(event) {
                    return None;
                }
            } else if events.is_empty() {
                return None;
            }
        }
    } else {
        let value = without_comment(value);
        let list = value.strip_prefix('[').and_then(|v| v.strip_suffix(']'));
        for item in list.map_or(vec![value], |items| items.split(',').collect()) {
            let name = literal_name(item)?;
            if job_key(&format!("{name}:")).as_deref() != Some(name.as_str()) {
                return None;
            }
            events.insert(name);
        }
    }
    let modes: BTreeSet<String> = events
        .iter()
        .map(|event| {
            if event == "workflow_call" {
                "callable"
            } else {
                "standalone"
            }
            .to_string()
        })
        .collect();
    (!modes.is_empty()).then_some(modes)
}

fn present(git: &dyn Git, revision: &str, path: &str) -> Result<bool, String> {
    let listing = git.text(&["ls-tree", "--name-only", revision, "--", path])?;
    Ok(!py::strip(&listing).is_empty())
}

/// Whether HEAD still runs GATE from PATH, which then keeps its own obligations.
fn gate_kept(git: &dyn Git, path: &str, gate: &str) -> Result<bool, String> {
    if !present(git, "HEAD", path)? {
        return Ok(false);
    }
    let parsed = parse_jobs(&git.text(&["show", &format!("HEAD:{path}")])?);
    Ok(parsed.is_some_and(|(jobs, unreadable)| unreadable.is_empty() && jobs.contains_key(gate)))
}

/// Count the jobs in a base workflow that can report CONTEXT; unresolvable
/// ones fail.
fn context_sources(
    path: &str,
    jobs: &Jobs,
    base_modes: &Names,
    context: &str,
) -> Result<usize, String> {
    let mut count = 0;
    for names in jobs
        .values()
        .filter(|names| possible_context(names, context))
    {
        if base_modes.is_none() {
            return Err(format!(
                "Cannot determine the invocation namespace in {path}; update the reader"
            ));
        }
        if names
            .as_ref()
            .is_none_or(|names| names.iter().any(|name| name.contains("${{")))
        {
            return Err(format!(
                "Cannot resolve a possible gate context in {path}; update the reader"
            ));
        }
        count += 1;
    }
    Ok(count)
}

/// The base jobs a pull request must keep or declare removed: those of the
/// destination's base copy and of the uniquely established context source.
pub fn base_jobs(
    git: &dyn Git,
    workflow: &str,
    gate: &str,
    head: &str,
) -> Result<BTreeSet<String>, String> {
    let mut required = BTreeSet::new();
    let mut destination = BTreeSet::new();
    if present(git, "HEAD^1", workflow)? {
        destination = job_ids(&git.text(&["show", &format!("HEAD^1:{workflow}")])?)?;
        required.extend(destination.iter().cloned());
    }
    let names = parse_jobs(head)
        .and_then(|(mut jobs, _)| jobs.remove(gate))
        .flatten();
    let context = match names
        .as_ref()
        .map(|names| names.iter().collect::<Vec<_>>())
        .as_deref()
    {
        Some([name]) if !name.contains("${{") => name.to_string(),
        _ => {
            return Err("Cannot determine the gate context; use a single-line literal name".into());
        }
    };
    let modes = workflow_modes(head)
        .filter(|modes| modes.len() == 1)
        .ok_or("Cannot determine the workflow invocation namespace; update the reader")?;
    // shortcut: only static include rows and literal-result conditionals resolve;
    // keep other expressions possible and use a maintained parser for broader YAML.
    let mut candidates: Vec<BTreeSet<String>> = Vec::new();
    let mut same_id: Vec<BTreeSet<String>> = Vec::new();
    for path in git.base_paths()? {
        // GitHub reads workflows only from the top level of .github/workflows.
        if path.matches('/').count() != 2 || !(path.ends_with(".yml") || path.ends_with(".yaml")) {
            continue;
        }
        let text = git.text(&["show", &format!("HEAD^1:{path}")])?;
        let base_modes = workflow_modes(&text);
        if base_modes
            .as_ref()
            .is_some_and(|base| modes.is_disjoint(base))
        {
            continue;
        }
        let (jobs, _) = parse_jobs(&text)
            .filter(|(jobs, unreadable)| !jobs.is_empty() && unreadable.is_empty())
            .ok_or_else(|| {
                format!("Cannot read base workflow {path}; the gate check needs updating")
            })?;
        let ids: BTreeSet<String> = jobs.keys().cloned().collect();
        if jobs.contains_key(gate) && path != workflow && !gate_kept(git, &path, gate)? {
            same_id.push(ids.clone());
        }
        for _ in 0..context_sources(&path, &jobs, &base_modes, &context)? {
            candidates.push(ids.clone());
        }
    }
    if candidates.len() > 1 {
        return Err(format!(
            "More than one base job can precede {gate}; the gate check needs updating"
        ));
    }
    if let Some(ids) = candidates.pop() {
        required.extend(ids);
    } else if !destination.contains(gate) {
        // A gate that kept its id but changed file and context still owes the base jobs.
        if same_id.len() > 1 {
            return Err(format!(
                "More than one base workflow can precede {gate}; the gate check needs updating"
            ));
        }
        required.extend(same_id.into_iter().flatten());
    }
    Ok(required)
}

/// The text of WORKFLOW, which must name a file directly in `.github/workflows`.
fn read_workflow(argument: &str) -> Result<String, String> {
    // The path comes from the directory listing, never from the argument itself.
    let name = argument.strip_prefix(WORKFLOWS).unwrap_or("");
    let mut found = false;
    for entry in std::fs::read_dir(WORKFLOWS).map_err(os_error(WORKFLOWS, py::OsStyle::Native))? {
        let entry = entry.map_err(os_error(WORKFLOWS, py::OsStyle::Native))?;
        found |= entry.file_name() == name && entry.path().is_file();
    }
    if !found {
        return Err(format!("{argument} is not a file in .github/workflows"));
    }
    let path = format!("{WORKFLOWS}{name}");
    let raw = std::fs::read(&path).map_err(os_error(&path, py::OsStyle::Errno))?;
    Ok(py::universal_newlines(
        &py::decode_utf8(&raw).map_err(unicode_error)?,
    ))
}

/// Python's type name for a JSON value.
fn type_name(value: &Json) -> &'static str {
    match value {
        Json::Null => "NoneType",
        Json::Bool(_) => "bool",
        Json::Int(_) => "int",
        Json::Float(_) => "float",
        Json::Str(_) => "str",
        Json::Array(_) => "list",
        Json::Object(_) => "dict",
    }
}

/// `sorted(name for name, value in results.items() if value["result"] != "success")`.
fn failed_jobs(results: &Json) -> Result<Vec<&str>, String> {
    let Json::Object(pairs) = results else {
        return Err(format!(
            "AttributeError: '{}' object has no attribute 'items'",
            type_name(results)
        ));
    };
    let mut failed = Vec::new();
    for (name, value) in pairs {
        let result = match value {
            Json::Object(_) => value.get("result").ok_or("KeyError: 'result'")?,
            Json::Str(_) => {
                return Err("TypeError: string indices must be integers, not 'str'".into());
            }
            Json::Array(_) => {
                return Err("TypeError: list indices must be integers or slices, not str".into());
            }
            other => {
                return Err(format!(
                    "TypeError: '{}' object is not subscriptable",
                    type_name(other)
                ));
            }
        };
        if result.as_str() != Some("success") {
            failed.push(name.as_str());
        }
    }
    failed.sort_unstable();
    Ok(failed)
}

/// The string members of `set(results)`; other hashable members match no job.
fn needed(results: &Json) -> Result<BTreeSet<String>, String> {
    match results {
        Json::Object(pairs) => Ok(pairs.iter().map(|(name, _)| name.clone()).collect()),
        Json::Array(items) => items
            .iter()
            .filter_map(|item| match item {
                Json::Str(name) => Some(Ok(name.clone())),
                Json::Array(_) | Json::Object(_) => Some(Err(format!(
                    "TypeError: cannot use '{0}' as a set element (unhashable type: '{0}')",
                    type_name(item)
                ))),
                _ => None,
            })
            .collect(),
        Json::Str(text) => Ok(text.chars().map(String::from).collect()),
        other => Err(format!(
            "TypeError: '{}' object is not iterable",
            type_name(other)
        )),
    }
}

fn joined<'a>(names: impl IntoIterator<Item = &'a String>) -> String {
    names
        .into_iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The command. `results` and `event` are `RESULTS` and `GITHUB_EVENT_NAME`;
/// lines for standard output are appended to `out`, and a failure is the one
/// line for standard error.
pub fn run(
    argv: &[String],
    results: Option<&str>,
    event: Option<&str>,
    git: &dyn Git,
    out: &mut String,
) -> Result<(), String> {
    let mut args: Vec<&str> = argv
        .iter()
        .map(String::as_str)
        .filter(|a| *a != "--no-results")
        .collect();
    let mut exempt = BTreeSet::new();
    if let Some(index) = args.iter().position(|a| *a == "--exempt") {
        exempt.extend(args.split_off(index).into_iter().skip(1));
    }
    let [workflow, gate] = args[..] else {
        return Err(USAGE.into());
    };
    let results = results.ok_or("KeyError: 'RESULTS'")?;
    let results = pyjson::loads(results).map_err(|e| format!("JSONDecodeError: {e}"))?;
    if !argv.iter().any(|a| a == "--no-results") {
        let failed = failed_jobs(&results)?;
        if !failed.is_empty() {
            return Err(format!("Jobs did not succeed: {}", failed.join(", ")));
        }
    }

    let text = read_workflow(workflow)?;
    let jobs = job_ids(&text)?;
    if !jobs.contains(gate) {
        return Err(format!(
            "Cannot find {gate} in {workflow}; the gate check needs updating"
        ));
    }
    let needed = needed(&results)?;
    let missing: Vec<&String> = jobs
        .iter()
        .filter(|job| *job != gate && !exempt.contains(job.as_str()) && !needed.contains(*job))
        .collect();
    if !missing.is_empty() {
        return Err(format!("Add these jobs to needs: {}", joined(missing)));
    }

    // Only "\n" ends a YAML line; splitlines() would also split a value at NEL or U+2028.
    let declared: BTreeSet<String> = text
        .split('\n')
        .filter_map(|line| line.strip_prefix(DECLARATION))
        .flat_map(|names| names.split(','))
        .map(|name| py::strip(name).to_string())
        .collect();
    // A declaration naming a job that still exists would waive a later removal.
    let live: Vec<&String> = declared.intersection(&jobs).collect();
    if !live.is_empty() {
        return Err(format!(
            "These removed-jobs declarations name jobs that still exist: {}",
            joined(live)
        ));
    }

    // On a pull request HEAD is the merge commit, whose first parent is the base
    // the merge was made against. A missing parent fails the check rather than
    // skipping it; a workflow and gate both new in this pull request have no base.
    if event == Some("pull_request") {
        let base = base_jobs(git, workflow, gate, &text)?;
        let removed: BTreeSet<String> = base.difference(&jobs).cloned().collect();
        let waived: Vec<&String> = removed.intersection(&declared).collect();
        if !waived.is_empty() {
            out.push_str(&format!(
                "Declared removals from {workflow}: {}\n",
                joined(waived)
            ));
        }
        let undeclared = joined(removed.difference(&declared));
        if !undeclared.is_empty() {
            return Err(format!(
                "These jobs were removed from {workflow}: {undeclared}. If that is intended, add the comment '# removed-jobs: {undeclared}' to that file."
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_errors_take_python_exception_names() {
        for (kind, name) in [
            (ErrorKind::NotFound, "FileNotFoundError"),
            (ErrorKind::PermissionDenied, "PermissionError"),
            (ErrorKind::NotADirectory, "NotADirectoryError"),
            (ErrorKind::Other, "OSError"),
        ] {
            assert_eq!(os_error_name(kind), name);
        }
    }

    #[test]
    fn json_values_take_python_type_names() {
        for (text, name) in [
            ("null", "NoneType"),
            ("true", "bool"),
            ("1", "int"),
            ("1.5", "float"),
            ("\"a\"", "str"),
            ("[]", "list"),
            ("{}", "dict"),
        ] {
            assert_eq!(type_name(&pyjson::loads(text).unwrap()), name);
        }
    }
}
