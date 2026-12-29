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

mod reader;

pub use reader::{
    Jobs, Names, job_ids, job_key, literal_name, matrix_values, parse_jobs, possible_context,
    workflow_modes,
};

use crate::py;
use crate::pyjson::{self, Json};
use std::collections::BTreeSet;
use std::io::ErrorKind;

const WORKFLOWS: &str = ".github/workflows/";
const DECLARATION: &str = "# removed-jobs:";
const USAGE: &str = "ValueError: expected WORKFLOW GATE [--exempt JOB ...] [--no-results]";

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
    let command = crate::common::repr_list(std::iter::once("git").chain(args.iter().copied()));
    Err(format!(
        "CalledProcessError: Command '{command}' returned non-zero exit status {}.",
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

/// For each job in a base workflow that can report CONTEXT, record whether it
/// matched as a skipped reusable caller; unresolvable ones fail.
fn context_sources(
    path: &str,
    jobs: &Jobs,
    skipped_callers: &BTreeSet<String>,
    base_modes: &Names,
    context: &str,
) -> Result<Vec<bool>, String> {
    let mut matched = Vec::new();
    for (id, names) in jobs
        .iter()
        .filter(|(_, names)| possible_context(names, context))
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
        matched.push(skipped_callers.contains(id));
    }
    Ok(matched)
}

/// The gate's single literal context and the head workflow's one namespace.
fn gate_context(gate: &str, head: &str) -> Result<(String, BTreeSet<String>), String> {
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
    Ok((context, modes))
}

/// One base job that can report the gate context, with its workflow's job ids
/// and whether the match came from a skipped reusable caller.
struct Candidate {
    ids: BTreeSet<String>,
    skipped_caller: bool,
}

/// The base workflows that can precede GATE: each context-matching candidate
/// and the ids of each same-id workflow whose gate left HEAD.
type Predecessors = (Vec<Candidate>, Vec<BTreeSet<String>>);

fn is_workflow_path(path: &str) -> bool {
    path.matches('/').count() == 2 && matches!(path.rsplit_once('.'), Some((_, "yml" | "yaml")))
}

fn predecessors(
    git: &dyn Git,
    workflow: &str,
    gate: &str,
    head: &str,
) -> Result<Predecessors, String> {
    let (context, modes) = gate_context(gate, head)?;
    // shortcut: only static include rows and literal-result conditionals resolve;
    // keep other expressions possible and use a maintained parser for broader YAML.
    let (mut candidates, mut same_id) = (Vec::new(), Vec::new());
    for path in git
        .base_paths()?
        .into_iter()
        .filter(|p| is_workflow_path(p))
    {
        let text = git.text(&["show", &format!("HEAD^1:{path}")])?;
        let base_modes = workflow_modes(&text);
        if base_modes
            .as_ref()
            .is_some_and(|base| modes.is_disjoint(base))
        {
            continue;
        }
        let read = reader::read_jobs(&text, Some(&context))
            .filter(|read| !read.jobs.is_empty() && read.unreadable.is_empty())
            .ok_or_else(|| {
                format!("Cannot read base workflow {path}; the gate check needs updating")
            })?;
        let moved =
            read.jobs.contains_key(gate) && path != workflow && !gate_kept(git, &path, gate)?;
        let matched = context_sources(
            &path,
            &read.jobs,
            &read.skipped_callers,
            &base_modes,
            &context,
        )?;
        if !moved && matched.is_empty() {
            continue;
        }
        let ids: BTreeSet<String> = read.jobs.into_keys().collect();
        if moved {
            same_id.push(ids.clone());
        }
        for skipped_caller in matched {
            candidates.push(Candidate {
                ids: ids.clone(),
                skipped_caller,
            });
        }
    }
    Ok((candidates, same_id))
}

/// The base jobs a pull request must keep or declare removed: those of the
/// destination's base copy and of the uniquely established context source.
pub fn base_jobs(
    git: &dyn Git,
    workflow: &str,
    gate: &str,
    head: &str,
) -> Result<BTreeSet<String>, String> {
    let mut destination = BTreeSet::new();
    if present(git, "HEAD^1", workflow)? {
        destination = job_ids(&git.text(&["show", &format!("HEAD^1:{workflow}")])?)?;
    }
    let mut required = destination.clone();
    let (mut candidates, same_id) = predecessors(git, workflow, gate, head)?;
    if candidates.len() > 1 {
        return Err(format!(
            "More than one base job can precede {gate}; the gate check needs updating"
        ));
    }
    let keep_same_id = candidates
        .last()
        .is_none_or(|candidate| candidate.skipped_caller);
    if let Some(candidate) = candidates.pop() {
        required.extend(candidate.ids);
    }
    if keep_same_id && !destination.contains(gate) {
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

/// `value["result"]` for one entry of `RESULTS`.
fn result_of(value: &Json) -> Result<&Json, String> {
    match value {
        Json::Object(_) => Ok(value.get("result").ok_or("KeyError: 'result'")?),
        Json::Str(_) => Err("TypeError: string indices must be integers, not 'str'".into()),
        Json::Array(_) => Err("TypeError: list indices must be integers or slices, not str".into()),
        other => Err(format!(
            "TypeError: '{}' object is not subscriptable",
            type_name(other)
        )),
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
        if result_of(value)?.as_str() != Some("success") {
            failed.push(name.as_str());
        }
    }
    failed.sort_unstable();
    Ok(failed)
}

/// The string members of `set(results)`; other hashable members match no job.
fn needed(results: &Json) -> Result<BTreeSet<String>, String> {
    let unhashable = |item: &Json| {
        let kind = type_name(item);
        format!("TypeError: cannot use '{kind}' as a set element (unhashable type: '{kind}')")
    };
    match results {
        Json::Object(pairs) => Ok(pairs.iter().map(|(name, _)| name.clone()).collect()),
        Json::Array(items) => items
            .iter()
            .filter_map(|item| match item {
                Json::Str(name) => Some(Ok(name.clone())),
                Json::Array(_) | Json::Object(_) => Some(Err(unhashable(item))),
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

/// WORKFLOW, GATE and the exempt jobs, read as the script read its arguments.
fn arguments(argv: &[String]) -> Result<(&str, &str, BTreeSet<&str>), String> {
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
    Ok((workflow, gate, exempt))
}

/// The jobs named by `# removed-jobs:` lines; only "\n" ends a YAML line, as
/// splitlines() would also split a value at NEL or U+2028.
fn declarations(text: &str) -> BTreeSet<String> {
    text.split('\n')
        .filter_map(|line| line.strip_prefix(DECLARATION))
        .flat_map(|names| names.split(','))
        .map(|name| py::strip(name).to_string())
        .collect()
}

/// Fail on base jobs that are gone without a declaration; report declared ones.
fn check_removals(
    removed: BTreeSet<String>,
    declared: &BTreeSet<String>,
    workflow: &str,
    out: &mut String,
) -> Result<(), String> {
    let waived: Vec<&String> = removed.intersection(declared).collect();
    if !waived.is_empty() {
        out.push_str(&format!(
            "Declared removals from {workflow}: {}\n",
            joined(waived)
        ));
    }
    let undeclared = joined(removed.difference(declared));
    if undeclared.is_empty() {
        return Ok(());
    }
    Err(format!(
        "These jobs were removed from {workflow}: {undeclared}. If that is intended, add the comment '# removed-jobs: {undeclared}' to that file."
    ))
}

fn check_needs(
    jobs: &BTreeSet<String>,
    gate: &str,
    exempt: &BTreeSet<&str>,
    results: &Json,
) -> Result<(), String> {
    let needed = needed(results)?;
    let missing =
        joined(jobs.iter().filter(|job| {
            *job != gate && !exempt.contains(job.as_str()) && !needed.contains(*job)
        }));
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("Add these jobs to needs: {missing}"))
    }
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
    let (workflow, gate, exempt) = arguments(argv)?;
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
    check_needs(&jobs, gate, &exempt, &results)?;
    let declared = declarations(&text);
    // A declaration naming a job that still exists would waive a later removal.
    let live = joined(declared.intersection(&jobs));
    if !live.is_empty() {
        return Err(format!(
            "These removed-jobs declarations name jobs that still exist: {live}"
        ));
    }
    // On a pull request HEAD is the merge commit, whose first parent is the base
    // the merge was made against. A missing parent fails the check rather than
    // skipping it; a workflow and gate both new in this pull request have no base.
    if event != Some("pull_request") {
        return Ok(());
    }
    let base = base_jobs(git, workflow, gate, &text)?;
    check_removals(
        base.difference(&jobs).cloned().collect(),
        &declared,
        workflow,
        out,
    )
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
