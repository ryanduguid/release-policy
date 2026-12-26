// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! The workflow reader: job keys, the names jobs report and event namespaces,
//! read line by line as the script read them. Anything outside the supported
//! YAML subset stays unknown rather than guessed.

use crate::py;
use crate::pyjson;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

/// The names a job can report, or `None` when they cannot be read.
pub type Names = Option<BTreeSet<String>>;
/// Job ids mapped to the names they can report.
pub type Jobs = BTreeMap<String, Names>;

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

/// A line that is neither blank nor a comment.
fn content(line: &str) -> bool {
    !py::strip(line).is_empty() && !line.trim_start_matches(py::is_space).starts_with('#')
}

/// The text after a key's first colon, stripped.
fn tail(line: &str) -> &str {
    py::strip(line.split_once(':').map_or("", |(_, rest)| rest))
}

/// A value that is empty or only a comment.
fn bare(value: &str) -> bool {
    value.is_empty() || value.starts_with('#')
}

/// A line at INDENT that starts a key there.
fn key_line(line: &str, width: usize) -> bool {
    line.get(..width)
        .is_some_and(|prefix| prefix.bytes().all(|b| b == b' '))
        && !matches!(at(line, width), None | Some(' '))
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

/// A line that starts one of the keys GitHub allows beside `jobs`.
fn workflow_key(line: &str) -> bool {
    job_key(line).is_some_and(|key| {
        [
            "name",
            "run-name",
            "on",
            "permissions",
            "env",
            "defaults",
            "concurrency",
        ]
        .contains(&key.as_str())
    })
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

/// A double-quoted name, read as `json.JSONDecoder().raw_decode` reads it.
fn double_quoted(text: &str) -> Option<String> {
    let (value, rest) = pyjson::raw_decode_string(text)?;
    let single = !value.is_empty() && !value.contains(['\r', '\n']);
    (single && bare(py::strip(rest))).then_some(value)
}

/// A plain scalar that YAML reads as a string, not a number, boolean, null,
/// alias, tag, flow collection or block scalar.
fn plain(text: &str) -> Option<String> {
    let text = without_comment(text);
    let refused = text.is_empty()
        || text.starts_with(|c| "!&*[]{}>|%@`#.+-0123456789".contains(c))
        || PLAIN_REFUSED.is_match(text)
        || ["null", "true", "false", "yes", "no", "on", "off", "~"]
            .contains(&text.to_lowercase().as_str())
        || NUMBER.is_match(text);
    (!refused).then(|| text.to_string())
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
        return double_quoted(text);
    }
    if text.starts_with('\'') {
        let captures = SINGLE_QUOTED.captures(text)?;
        return (!captures[1].is_empty()).then(|| captures[1].replace("''", "'"));
    }
    plain(text)
}

/// One plain block property's lines, or `None` for unsupported structures.
fn block<'a>(lines: &[&'a str], key: &str, width: usize) -> Option<Vec<&'a str>> {
    let prefix = " ".repeat(width);
    let positions: Vec<usize> = (0..lines.len())
        .filter(|&i| {
            lines[i].starts_with(&prefix) && job_key(&lines[i][width..]).as_deref() == Some(key)
        })
        .collect();
    let [start] = positions[..] else {
        return None;
    };
    if !bare(tail(lines[start])) {
        return None;
    }
    let end = (start + 1..lines.len())
        .find(|&i| content(lines[i]) && indent(lines[i]) <= width)
        .unwrap_or(lines.len());
    Some(lines[start + 1..end].to_vec())
}

/// The static include rows: scalar values, one row per `- ` item.
fn include_rows(include: Vec<&str>) -> Option<Vec<BTreeMap<String, String>>> {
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
    Some(rows)
}

/// Static include rows with scalar values and no other matrix dimensions.
pub fn matrix_values(lines: &[&str], key: &str) -> Names {
    let strategy = block(lines, "strategy", 4)?;
    let matrix = block(&strategy, "matrix", 6)?;
    let include = block(&matrix, "include", 8)?;
    let other = |line: &&str| {
        content(line)
            && at(line, 8) != Some(' ')
            && job_key(after(line, 8)).as_deref() != Some("include")
    };
    if matrix.iter().any(other) {
        return None;
    }
    let rows = include_rows(include)?;
    let values = rows
        .iter()
        .map(|row| row.get(key).cloned())
        .collect::<Names>()?;
    (!rows.is_empty()).then_some(values)
}

fn unquote(text: &str) -> String {
    text.replace("''", "'")
}

/// Resolve the finite expression forms in use; keep all others conservative.
fn reported_names(
    name: Option<String>,
    lines: &[&str],
    job: &str,
    context: Option<&str>,
) -> (Names, bool) {
    let Some(name) = name else {
        return (None, false);
    };
    let variable = VARIABLE.captures(&name);
    let mut names = variable
        .as_ref()
        .and_then(|key| matrix_values(lines, &key[1]))
        .unwrap_or_else(|| BTreeSet::from([name.clone()]));
    if let Some(conditional) = CONDITIONAL.captures(&name)
        && !conditional[2].is_empty()
        && !conditional[3].is_empty()
    {
        names = BTreeSet::from([unquote(&conditional[2]), unquote(&conditional[3])]);
    }
    let properties: BTreeSet<String> = lines
        .iter()
        .filter(|line| key_line(line, 4))
        .filter_map(|line| job_key(&line[4..]))
        .collect();
    if !properties.contains("name") && properties.contains("strategy") {
        // GitHub reports "job (values)", or the bare id when the strategy has no matrix.
        names = BTreeSet::from([job.to_string(), format!("{job} (${{{{ matrix }}}})")]);
    }
    let mut skipped_caller = false;
    if properties.contains("uses") {
        // GitHub reports the caller itself when it skips a reusable workflow.
        let called: Vec<_> = names
            .iter()
            .map(|caller| format!("{caller} / ${{{{ called-job }}}}"))
            .filter(|child| {
                context.is_none_or(|target| target.contains(" / ") && possible_name(child, target))
            })
            .collect();
        if variable.is_some() || names.iter().any(|n| possible_name(n, "")) {
            names.insert(job.to_string()); // An expression name may be empty before expansion.
        }
        if let Some(lookup) = variable {
            names.insert(format!("matrix.{}", &lookup[1]));
        }
        skipped_caller = context.is_some_and(|target| names.contains(target));
        names.retain(|caller| context.is_none_or(|target| possible_name(caller, target)));
        names.extend(called);
    }
    (Some(names), skipped_caller)
}

/// The state of one pass over a jobs block.
#[derive(Default)]
struct JobReader<'a> {
    names: BTreeMap<String, Option<String>>,
    bodies: BTreeMap<String, Vec<&'a str>>,
    unreadable: Vec<String>,
    job: Option<String>,
    unknown: bool,
    in_name: bool,
    has_property: bool,
    properties: BTreeSet<String>,
}

impl<'a> JobReader<'a> {
    /// A line at job-key indentation: record its id, or that it is unreadable.
    fn start_job(&mut self, line: &str) {
        self.job = job_key(&line[2..]);
        match &self.job {
            None => self.unreadable.push(line.to_string()),
            Some(id) => {
                if self.names.contains_key(id) {
                    self.unreadable.push(line.to_string());
                }
                self.unknown = !bare(tail(line));
                self.names
                    .insert(id.clone(), (!self.unknown).then(|| id.clone()));
                self.bodies.insert(id.clone(), Vec::new());
            }
        }
        (self.in_name, self.has_property) = (false, false);
        self.properties.clear();
    }

    /// A content line inside job ID.
    fn body_line(&mut self, id: &str, line: &'a str) {
        self.bodies.get_mut(id).unwrap().push(line);
        let width = indent(line);
        if width < 4 || (!self.has_property && width != 4) {
            self.unknown = true;
        }
        if key_line(line, 4) {
            self.has_property = true;
            let key = job_key(&line[4..]);
            self.in_name = key.as_deref() == Some("name");
            match key {
                Some(key) if !self.properties.contains(&key) => {
                    if self.in_name {
                        let name = literal_name(line.split_once(':').unwrap().1);
                        self.names.insert(id.to_string(), name);
                    }
                    self.properties.insert(key);
                }
                _ => self.unknown = true,
            }
        } else if self.in_name {
            self.unknown = true; // a continued name is outside the single-line reader
        }
        if self.unknown {
            self.names.insert(id.to_string(), None);
        }
    }
}

/// Parsed workflow jobs, unreadable job-level lines and ids of reusable callers
/// whose skipped-caller name matched the target context.
pub(super) struct ReadJobs {
    pub jobs: Jobs,
    pub unreadable: Vec<String>,
    pub skipped_callers: BTreeSet<String>,
}

/// Job ids mapped to their possible reported names, plus the unreadable
/// job-level lines; `None` without a jobs block.
pub fn parse_jobs(text: &str) -> Option<(Jobs, Vec<String>)> {
    read_jobs(text, None).map(|read| (read.jobs, read.unreadable))
}

pub(super) fn read_jobs(text: &str, context: Option<&str>) -> Option<ReadJobs> {
    let (_, jobs_block) = text.split_once("\njobs:\n")?;
    let mut reader = JobReader::default();
    for line in py::splitlines(jobs_block) {
        if py::strip(line).is_empty() || line.trim_start_matches([' ', '\t']).starts_with('#') {
            continue;
        }
        if !matches!(line.chars().next(), Some(' ' | '#')) {
            // The next workflow key ends the jobs block. A quoted value can also
            // continue here, which would hide the jobs after it.
            if reader.job.is_some() && !workflow_key(line) {
                reader.unreadable.push(line.to_string());
            }
            break;
        }
        if line.starts_with("  ") && !matches!(at(line, 2), None | Some(' ' | '#')) {
            reader.start_job(line);
        } else if let Some(id) = reader.job.clone()
            && content(line)
        {
            reader.body_line(&id, line);
        }
    }
    let mut skipped_callers = BTreeSet::new();
    let jobs = reader
        .names
        .into_iter()
        .map(|(id, name)| {
            let (names, skipped) = reported_names(name, &reader.bodies[&id], &id, context);
            if skipped {
                skipped_callers.insert(id.clone());
            }
            (id, names)
        })
        .collect();
    Some(ReadJobs {
        jobs,
        unreadable: reader.unreadable,
        skipped_callers,
    })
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
fn possible_name(name: &str, context: &str) -> bool {
    match name.split_once("${{") {
        None => name == context,
        Some((prefix, expression)) => expression.rsplit_once("}}").is_none_or(|(_, suffix)| {
            context.len() >= prefix.len() + suffix.len()
                && context.starts_with(prefix)
                && context.ends_with(suffix)
        }),
    }
}

/// Keep unknown or expression-derived names unless their literal ends rule
/// out a match.
pub fn possible_context(names: &Names, context: &str) -> bool {
    names
        .as_ref()
        .is_none_or(|names| names.iter().any(|name| possible_name(name, context)))
}

/// The events of a plain `on:` block.
fn block_events(body: Vec<&str>) -> Option<BTreeSet<String>> {
    let mut events = BTreeSet::new();
    for line in body.into_iter().filter(|line| content(line)) {
        if line.starts_with("  ") && at(line, 2) != Some(' ') {
            if !events.insert(job_key(&line[2..])?) {
                return None;
            }
        } else if events.is_empty() {
            return None;
        }
    }
    Some(events)
}

/// The events of a scalar or flat list `on:` value.
fn flow_events(value: &str) -> Option<BTreeSet<String>> {
    let value = without_comment(value);
    let list = value.strip_prefix('[').and_then(|v| v.strip_suffix(']'));
    let mut events = BTreeSet::new();
    for item in list.map_or(vec![value], |items| items.split(',').collect()) {
        let name = literal_name(item)?;
        if job_key(&format!("{name}:")).as_deref() != Some(name.as_str()) {
            return None;
        }
        events.insert(name);
    }
    Some(events)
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
    let events = if bare(value) {
        // The unique plain header above is exactly the header block() reads.
        block_events(block(&lines, "on", 0).unwrap())?
    } else {
        flow_events(value)?
    };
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
