// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Validate release-family canary pins and live successful-run evidence.

use crate::common::{REPOSITORY, SHA, full, repr_list, sha256};
use crate::py;
use crate::pyjson::{self, Dump, Json, field, text};
use jiff::civil::{Date, DateTime};
use jiff::tz::Offset;
use jiff::{SignedDuration, Timestamp};
use std::path::Path;
use std::sync::LazyLock;

const FAMILIES: [&str; 5] = ["archive", "binary", "python", "skills", "verify"];
// A release family publishes on a tag, so a success newer than the recorded
// evidence means that evidence has been overtaken and a person should look.
// The verification consumer runs on every push to its default branch, where a
// newer success is the ordinary state: requiring identity there made the
// manifest stale within a day of every consumer push and proved nothing the
// current-pin check does not prove directly.
const RELEASE_FAMILIES: [&str; 4] = ["archive", "binary", "python", "skills"];
// Successful runs are read page by page until the relevant namespaced run
// appears, because a repository with busy sibling namespaces can hide the
// recorded run behind newer successes from other namespaces. Ten pages of a
// hundred successes is far beyond anything the estate produces; a search that
// exhausts them is reported as its own condition rather than as a missing run.
pub const MAX_RUN_PAGES: u32 = 10;
// GitHub's compare API reports the pin relative to release-policy main. Only
// these 2 statuses mean the pin is an ancestor of main. GitHub refuses a
// reusable-workflow call at a commit no branch or tag reaches, before any job
// starts, so a pin that matches the consumer's workflow byte for byte can still
// be dead after a history rewrite of this repository.
const REACHABLE_STATUSES: [&str; 2] = ["identical", "behind"];
// A pin that main no longer reaches still runs while a tag reaches it, so after
// a history rewrite it is admitted only when a release tag of this repository,
// locked by an active ruleset against update and deletion, reaches it and a
// commit on main still carries the pin's exact tree: the code it runs is code
// main kept. Main's history is read a hundred commits a page, at most this many
// pages; a search that finds no such commit admits nothing.
pub const MAX_HISTORY_PAGES: u32 = 10;
const POLICY_REPOSITORY: &str = "ryanduguid/release-policy";
// From 1 October 2026 GitHub deletes workflow runs older than the repository's
// retention period, at most 90 days for a public repository. A recorded run
// that returns 404 only after that, plus a day's margin for long runs, has
// expired; an earlier 404 is a missing run and stays an error.
const RETENTION_DAYS: i64 = 90;
const EXPIRY_MARGIN_DAYS: i64 = 1;
// The release-policy workflow whose certificate signs each release family's
// provenance, read from verified attestations of the 4 October 2026 releases
// and, for the binary family, of release-policy v0.3.0 on 29 October 2026.
fn signer_workflow(family: &str) -> &'static str {
    match family {
        "binary" => ".github/workflows/release-binary.yml",
        "python" => ".github/workflows/release-python.yml",
        _ => ".github/workflows/publish-archives.yml",
    }
}
// The asset whose provenance is verified: each other release family's one tar
// archive. A binary release ships a tar archive for each Unix target as well,
// so its SHA256SUMS, which the provenance also covers and which lists every
// archive, stands for the release.
fn provenance_asset(family: &str) -> Option<&'static str> {
    (family == "binary").then_some("SHA256SUMS")
}
pub const SLSA_PROVENANCE: &str = "https://slsa.dev/provenance/v1";

static WORKFLOW: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"\A\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml\z").unwrap());
static RELEASE_TAG: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"\Av(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\z").unwrap()
});
static TAG_PREFIX: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"\A[a-z0-9]+(?:-[a-z0-9]+)*\z").unwrap());
static STARTED_AT: LazyLock<regex::Regex> = LazyLock::new(|| {
    let d = &*py::D;
    regex::Regex::new(&format!(
        r"\A{d}{{4}}-{d}{{2}}-{d}{{2}}T{d}{{2}}:{d}{{2}}:{d}{{2}}Z\z"
    ))
    .unwrap()
});
static STATUS_LINE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"\AHTTP/[0-9.]+ ([0-9]{3})").unwrap());

/// A failed GitHub read, with the HTTP status when GitHub returned one.
#[derive(Clone, Debug, PartialEq)]
pub struct GitHubError {
    pub message: String,
    pub status: Option<u16>,
}

impl GitHubError {
    pub fn new(message: impl Into<String>) -> Self {
        GitHubError {
            message: message.into(),
            status: None,
        }
    }
}

/// Why a step stopped: a handled failure, or an exception Python let escape.
#[derive(Clone, Debug, PartialEq)]
pub enum Failure {
    Runtime(String),
    Unexpected(String),
}

/// A failed live read: a GitHub error the audit reports, or an exception
/// Python let escape.
#[derive(Clone, Debug, PartialEq)]
pub enum LiveError {
    GitHub(GitHubError),
    Unexpected(String),
}

impl From<GitHubError> for LiveError {
    fn from(error: GitHubError) -> Self {
        LiveError::GitHub(error)
    }
}

impl From<LiveError> for Failure {
    fn from(error: LiveError) -> Self {
        match error {
            LiveError::GitHub(error) => Failure::Runtime(error.message),
            LiveError::Unexpected(message) => Failure::Unexpected(message),
        }
    }
}

/// Split a read into the reported outcome and an escaping exception.
fn handled<T>(result: Result<T, LiveError>) -> Result<Result<T, GitHubError>, String> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(LiveError::GitHub(error)) => Ok(Err(error)),
        Err(LiveError::Unexpected(message)) => Err(message),
    }
}

#[derive(Clone, Debug)]
pub struct Evidence {
    /// A JSON integer or boolean: Python's `isinstance(value, int)` admits both.
    pub run_id: Json,
    pub head_sha: String,
    pub reference: String,
    pub policy_sha: String,
    pub started_at: String,
}

#[derive(Clone, Debug)]
pub struct Canary {
    pub family: String,
    pub repository: String,
    pub workflow_path: String,
    pub policy_workflow: String,
    pub current_policy_sha: String,
    pub evidence: Evidence,
    pub tag_prefix: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CheckResult {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    // Verified conditions a reviewer should know about; never fail the audit.
    pub notices: Vec<String>,
    // The family of each error that says only that a newer release overtook the
    // record, so a longer `errors` holds another finding.
    pub overtaken: Vec<String>,
}

/// The integer value of a JSON int or bool.
fn int_value(value: &Json) -> Option<num_bigint::BigInt> {
    match value {
        Json::Int(i) => Some(i.clone()),
        Json::Bool(b) => Some(u8::from(*b).into()),
        _ => None,
    }
}

fn repr(value: Option<&Json>) -> String {
    value.map_or("None".into(), Json::repr)
}

fn eq(value: Option<&Json>, expected: &Json) -> bool {
    value.is_some_and(|v| v.py_eq(expected))
}

fn mapping<'a>(
    value: &'a Json,
    label: &str,
    keys: &[&str],
    optional: &[&str],
) -> Result<&'a Json, String> {
    let exact = match value {
        Json::Object(pairs) => {
            let required = pairs
                .iter()
                .filter(|(k, _)| !optional.contains(&k.as_str()))
                .collect::<Vec<_>>();
            required.len() == keys.len() && required.iter().all(|(k, _)| keys.contains(&k.as_str()))
        }
        _ => false,
    };
    if !exact {
        let mut keys = keys.to_vec();
        keys.sort_unstable();
        let mut optional = optional.to_vec();
        optional.sort_unstable();
        return Err(format!(
            "{label} must contain exactly {} and only optional keys {}",
            repr_list(keys),
            repr_list(optional)
        ));
    }
    Ok(value)
}

fn sha<'a>(value: &'a Json, label: &str) -> Result<&'a str, String> {
    let result = text(value, label)?;
    if !full(SHA, result) {
        return Err(format!("{label} must be a full lower-case SHA"));
    }
    Ok(result)
}

fn matches_release_tag(reference: Option<&Json>, tag_prefix: &str) -> bool {
    let Some(mut reference) = reference.and_then(Json::as_str) else {
        return false;
    };
    if !tag_prefix.is_empty() {
        match reference.strip_prefix(&format!("{tag_prefix}/")) {
            Some(rest) => reference = rest,
            None => return false,
        }
    }
    RELEASE_TAG.is_match(reference)
}

pub fn parse_manifest(document: &Json) -> Result<Vec<Canary>, String> {
    let root = mapping(document, "manifest", &["families", "schema"], &[])?;
    if !field(root, "schema").py_eq(&Json::Int(1.into())) {
        return Err("manifest schema must be 1".into());
    }
    let Json::Array(entries) = field(root, "families") else {
        return Err("manifest families must be a list".into());
    };
    let mut canaries = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for (index, raw_entry) in entries.iter().enumerate() {
        let entry = mapping(
            raw_entry,
            &format!("family[{index}]"),
            &[
                "current_policy_sha",
                "evidence",
                "family",
                "policy_workflow",
                "repository",
                "workflow_path",
            ],
            &["tag_prefix"],
        )?;
        let family = text(field(entry, "family"), &format!("family[{index}].family"))?;
        if !FAMILIES.contains(&family) {
            return Err(format!("unsupported canary family: {family}"));
        }
        if seen.contains(&family) {
            return Err(format!("duplicate canary family: {family}"));
        }
        seen.push(family);

        let empty = Json::Str(String::new());
        let tag_prefix = match entry.get("tag_prefix").unwrap_or(&empty) {
            Json::Str(prefix)
                if prefix.is_empty()
                    || (matches!(family, "archive" | "python") && TAG_PREFIX.is_match(prefix)) =>
            {
                prefix.clone()
            }
            _ => {
                return Err(format!(
                    "{family}.tag_prefix must be empty or a lower-case hyphenated archive/Python namespace"
                ));
            }
        };

        let repository = text(field(entry, "repository"), &format!("{family}.repository"))?;
        if !full(REPOSITORY, repository) {
            return Err(format!("{family}.repository must be owner/name"));
        }
        let workflow_path = text(
            field(entry, "workflow_path"),
            &format!("{family}.workflow_path"),
        )?;
        let policy_workflow = text(
            field(entry, "policy_workflow"),
            &format!("{family}.policy_workflow"),
        )?;
        if !WORKFLOW.is_match(workflow_path) {
            return Err(format!("{family}.workflow_path is not a workflow path"));
        }
        if !WORKFLOW.is_match(policy_workflow) {
            return Err(format!("{family}.policy_workflow is not a workflow path"));
        }

        let evidence = mapping(
            field(entry, "evidence"),
            &format!("{family}.evidence"),
            &["head_sha", "policy_sha", "ref", "run_id", "started_at"],
            &[],
        )?;
        let run_id = field(evidence, "run_id");
        if int_value(run_id).is_none_or(|id| id < 1.into()) {
            return Err(format!("{family}.evidence.run_id must be positive"));
        }
        let reference = text(field(evidence, "ref"), &format!("{family}.evidence.ref"))?;
        if family == "verify" {
            if reference != "main" {
                return Err("verify evidence must use main".into());
            }
        } else if !matches_release_tag(Some(field(evidence, "ref")), &tag_prefix) {
            return Err(format!(
                "{family} release evidence must use a canonical version tag"
            ));
        }
        let started_at = text(
            field(evidence, "started_at"),
            &format!("{family}.evidence.started_at"),
        )?;
        if !STARTED_AT.is_match(started_at) {
            return Err(format!(
                "{family}.evidence.started_at must be a UTC timestamp"
            ));
        }
        let current_policy_sha = sha(
            field(entry, "current_policy_sha"),
            &format!("{family}.current_policy_sha"),
        )?;
        let head_sha = sha(
            field(evidence, "head_sha"),
            &format!("{family}.evidence.head_sha"),
        )?;
        let policy_sha = sha(
            field(evidence, "policy_sha"),
            &format!("{family}.evidence.policy_sha"),
        )?;
        canaries.push(Canary {
            family: family.into(),
            repository: repository.into(),
            workflow_path: workflow_path.into(),
            policy_workflow: policy_workflow.into(),
            current_policy_sha: current_policy_sha.into(),
            evidence: Evidence {
                run_id: run_id.clone(),
                head_sha: head_sha.into(),
                reference: reference.into(),
                policy_sha: policy_sha.into(),
                started_at: started_at.into(),
            },
            tag_prefix,
        });
    }
    Ok(canaries)
}

fn canonical_bytes(document: &Json) -> Vec<u8> {
    let options = Dump {
        indent: Some(2),
        sort_keys: true,
        ensure_ascii: true,
    };
    format!("{}\n", pyjson::dumps(document, options)).into_bytes()
}

pub fn load_manifest(path: &Path) -> Result<Vec<Canary>, String> {
    let raw = crate::common::read_bytes(path)?;
    if raw.starts_with(b"\xef\xbb\xbf") {
        return Err("canary manifest must not contain a UTF-8 BOM".into());
    }
    let invalid = || "canary manifest must be valid UTF-8 JSON".to_owned();
    let text = std::str::from_utf8(&raw).map_err(|_| invalid())?;
    let document = pyjson::loads(text).map_err(|_| invalid())?;
    if raw != canonical_bytes(&document) {
        return Err("canary manifest must use canonical sorted JSON".into());
    }
    let canaries = parse_manifest(&document)?;
    let mut observed = canaries
        .iter()
        .map(|c| c.family.as_str())
        .collect::<Vec<_>>();
    observed.sort_unstable();
    if observed != FAMILIES {
        return Err(format!(
            "canary manifest must cover {}, found {}",
            repr_list(FAMILIES),
            repr_list(observed)
        ));
    }
    Ok(canaries)
}

/// The pin of the one live call to the family's workflow.
///
/// A second mention, in a comment, a script or a call at another ref, refuses
/// the file: the audit cannot vouch for one pin whilst GitHub may run another.
fn extract_pin(workflow: &str, canary: &Canary) -> Result<String, String> {
    let pattern = regex::Regex::new(&format!(
        r#"(?m)(?P<live>^[ \t]*uses:[ \t]+["']?)?(?i:{})/{}@(?P<pin>[^\s"']*)"#,
        POLICY_REPOSITORY,
        regex::escape(&canary.policy_workflow)
    ))
    .unwrap();
    let mentions = pattern.captures_iter(workflow).collect::<Vec<_>>();
    match &mentions[..] {
        [call] if call.name("live").is_some() && full(SHA, &call["pin"]) => {
            Ok(call["pin"].to_owned())
        }
        _ => Err(format!(
            "{}: expected one literal {} pin, on a live uses: line and with no other mention; mentions found: {}",
            canary.family,
            canary.policy_workflow,
            mentions.len()
        )),
    }
}

pub fn referenced_policy_sha(run: &Json, canary: &Canary) -> Option<String> {
    let Some(Json::Array(referenced)) = run.get("referenced_workflows") else {
        return None;
    };
    let expected = format!("ryanduguid/release-policy/{}@", canary.policy_workflow);
    let matches = referenced
        .iter()
        .filter_map(|raw| {
            let path = raw.get("path").and_then(Json::as_str)?;
            let sha = raw.get("sha").and_then(Json::as_str)?;
            (path.starts_with(&expected) && full(SHA, sha)).then(|| sha.to_owned())
        })
        .collect::<Vec<_>>();
    (matches.len() == 1).then(|| matches[0].clone())
}

fn repr_pin(pin: Option<&str>) -> String {
    pin.map_or("None".into(), py::repr_str)
}

/// `str(value or "")`.
fn str_or_empty(value: Option<&Json>) -> String {
    match value {
        Some(v) if v.truthy() => v.py_str(),
        _ => String::new(),
    }
}

pub fn latest_relevant_run(payload: &Json, canary: &Canary) -> Option<Json> {
    let Some(Json::Array(runs)) = payload.get("workflow_runs") else {
        return None;
    };
    // The listing has returned an older success ahead of newer ones on the same
    // page (30 September and 7 October 2026), so order by start time, newest
    // first, instead of trusting the response order.
    let mut runs = runs
        .iter()
        .filter(|r| matches!(r, Json::Object(_)))
        .map(|r| (str_or_empty(r.get("run_started_at")), r))
        .collect::<Vec<_>>();
    runs.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, run) in runs {
        if !eq(run.get("conclusion"), &Json::str_obj("success")) {
            continue;
        }
        let branch = run.get("head_branch");
        let relevant = if canary.family == "verify" {
            eq(branch, &Json::str_obj("main"))
        } else {
            matches_release_tag(branch, &canary.tag_prefix)
        };
        if relevant {
            return Some(run.clone());
        }
    }
    None
}

/// `datetime.strptime(started_at, "%Y-%m-%dT%H:%M:%SZ")` as UTC wall-clock
/// time, or the `ValueError` text where Python's parser or `datetime` refuses
/// the value.
fn started_at(canary: &Canary) -> Result<DateTime, Failure> {
    parse_started_at(&canary.evidence.started_at)
}

/// The start time, in UTC, of a manifest that passed the UTC-timestamp check.
/// It stays a civil date and time: years 1 to 9999 all fit, whereas
/// `Timestamp` ends at 9999-12-30T22:00:00.999999999Z.
pub fn parse_started_at(value: &str) -> Result<DateTime, Failure> {
    let refused = || {
        Failure::Unexpected(format!(
            "ValueError: time data {} does not match format '%Y-%m-%dT%H:%M:%SZ'",
            py::repr_str(value)
        ))
    };
    let chars = value.chars().collect::<Vec<_>>();
    let digit = |c: char| py::decimal_value(c);
    let number = |range: std::ops::Range<usize>| -> Option<u32> {
        chars[range]
            .iter()
            .try_fold(0, |n, c| Some(n * 10 + digit(*c)?))
    };
    // The format's regex: ASCII-led months, minutes and seconds; any decimal
    // digit where it writes \d.
    let ascii = |i: usize, set: &str| set.contains(chars[i]);
    let month_ok = (ascii(5, "1") && ascii(6, "012")) || (ascii(5, "0") && ascii(6, "123456789"));
    let day_ok = (ascii(8, "3") && ascii(9, "01"))
        || (ascii(8, "12") && digit(chars[9]).is_some())
        || (ascii(8, "0") && ascii(9, "123456789"));
    let hour_ok =
        (ascii(11, "2") && ascii(12, "0123")) || (ascii(11, "01") && digit(chars[12]).is_some());
    let minute_ok = ascii(14, "012345") && digit(chars[15]).is_some();
    let second_ok =
        (ascii(17, "6") && ascii(18, "01")) || (ascii(17, "012345") && digit(chars[18]).is_some());
    if !(month_ok && day_ok && hour_ok && minute_ok && second_ok) {
        return Err(refused());
    }
    let (year, month, day) = (
        number(0..4).unwrap(),
        number(5..7).unwrap(),
        number(8..10).unwrap(),
    );
    let (hour, minute, second) = (
        number(11..13).unwrap(),
        number(14..16).unwrap(),
        number(17..19).unwrap(),
    );
    python_datetime(year, month, day, hour, minute, second)
}

/// `datetime(year, month, day, hour, minute, second)`, or its `ValueError`
/// text, for fields `parse_started_at` read from a matching value.
fn python_datetime(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Result<DateTime, Failure> {
    if year == 0 {
        return Err(Failure::Unexpected(
            "ValueError: year must be in 1..9999, not 0".into(),
        ));
    }
    // The format check bounds every field: year 1..9999 (0 is refused above),
    // month 1..12, day 1..31, hour 0..23, minute 0..59, second 0..61.
    let (year, month, day) = (year as i16, month as i8, day as i8);
    let date = Date::new(year, month, day).map_err(|_| {
        let last = Date::new(year, month, 1).unwrap().days_in_month();
        Failure::Unexpected(format!(
            "ValueError: day {day} must be in range 1..{last} for month {month} in year {year}"
        ))
    })?;
    if second > 59 {
        return Err(Failure::Unexpected(format!(
            "ValueError: second must be in 0..59, not {second}"
        )));
    }
    Ok(date.at(hour as i8, minute as i8, second as i8, 0))
}

const OVERTAKEN: &str = "NEWER_RELEASE_REVIEW_REQUIRED";

fn review_instruction(canary: &Canary, newer: &str) -> String {
    format!(
        "{OVERTAKEN}: recorded run {} ({}) is overtaken by {newer}. Review the newer release's run, source SHA and policy pin, record it in canaries.json in canonical form, then rerun the live audit.",
        canary.evidence.run_id.py_str(),
        canary.evidence.reference
    )
}

/// The GitHub reads and the provenance check, injected for tests.
pub trait Live {
    fn fetch_json(&mut self, endpoint: &str) -> Result<Json, LiveError>;
    fn fetch_text(&mut self, endpoint: &str) -> Result<String, LiveError>;
    /// Ok unless the recorded release's signed provenance fails to verify.
    fn verify_provenance(&mut self, canary: &Canary) -> Result<(), Failure>;
}

/// Check the published releases once the recorded run has expired.
///
/// Runs disappear after retention, so an empty run listing cannot show that no
/// newer release happened. Published releases stay, and every release family
/// publishes one, so the newest release in the family's tag namespace by
/// publication time has to be the recorded one.
fn release_freshness_errors(
    canary: &Canary,
    live: &mut dyn Live,
    prefix: &str,
) -> Result<Vec<String>, String> {
    let mut releases = Vec::new();
    let mut complete = false;
    for page in 1..=MAX_RUN_PAGES {
        let payload = match handled(live.fetch_json(&format!(
            "repos/{}/releases?per_page=100&page={page}",
            canary.repository
        )))? {
            Ok(payload) => payload,
            Err(error) => {
                return Ok(vec![format!(
                    "{prefix}: could not read releases: {}",
                    error.message
                )]);
            }
        };
        let Json::Array(items) = payload else {
            return Ok(vec![format!("{prefix}: release listing is not a list")]);
        };
        let count = items.len();
        releases.extend(items.into_iter().filter(|i| matches!(i, Json::Object(_))));
        if count < 100 {
            complete = true;
            break;
        }
    }
    if !complete {
        return Ok(vec![format!(
            "{prefix}: more than {MAX_RUN_PAGES} pages of releases were read without reaching the end"
        )]);
    }
    fn published(r: &Json) -> &str {
        r.get("published_at").and_then(Json::as_str).unwrap()
    }
    let Some(newest) = releases
        .iter()
        .filter(|r| {
            r.get("draft") == Some(&Json::Bool(false))
                && matches_release_tag(r.get("tag_name"), &canary.tag_prefix)
                && matches!(r.get("published_at"), Some(Json::Str(_)))
        })
        // reduce keeps the first candidate on equal keys.
        .reduce(|best, rel| {
            if published(rel) > published(best) {
                rel
            } else {
                best
            }
        })
    else {
        return Ok(vec![format!(
            "{prefix}: no published release in the family's tag namespace"
        )]);
    };
    let newest_tag = newest.get("tag_name");
    if !eq(newest_tag, &Json::str_obj(&canary.evidence.reference)) {
        let newer = format!("release {}", repr(newest_tag));
        return Ok(vec![format!(
            "{prefix}: {}",
            review_instruction(canary, &newer)
        )]);
    }
    Ok(Vec::new())
}

/// Whether an active tag ruleset stops tags under `pattern` moving or being deleted.
///
/// Only the exact pattern or ~ALL counts, and any exclusion or visible bypass actor
/// disqualifies the ruleset: a form this cannot read fails the audit rather than
/// passing it.
fn ruleset_protects(ruleset: &Json, pattern: &str) -> bool {
    let no_bypass = match ruleset.get("bypass_actors") {
        None | Some(Json::Null) => true,
        Some(Json::Array(actors)) => actors.is_empty(),
        Some(_) => false,
    };
    if !eq(ruleset.get("target"), &Json::str_obj("tag"))
        || !eq(ruleset.get("enforcement"), &Json::str_obj("active"))
        || !no_bypass
    {
        return false;
    }
    let ref_name = ruleset
        .get("conditions")
        .and_then(|conditions| conditions.get("ref_name"));
    let (Some(Json::Array(rules)), Some(ref_name)) = (ruleset.get("rules"), ref_name) else {
        return false;
    };
    let blocks = |kind: &str| {
        rules
            .iter()
            .any(|rule| eq(rule.get("type"), &Json::str_obj(kind)))
    };
    let unexcluded =
        matches!(ref_name.get("exclude"), Some(Json::Array(items)) if items.is_empty());
    let included = matches!(ref_name.get("include"), Some(Json::Array(items)) if items
        .iter()
        .any(|item| item.as_str() == Some(pattern) || item.as_str() == Some("~ALL")));
    blocks("update") && blocks("deletion") && unexcluded && included
}

/// The errors and notices for a repository's version tag protection.
///
/// SLSA v1.2 source track level 2 and above requires tags that cannot be moved or
/// deleted. The listing omits a ruleset's rules and conditions, so each active one
/// is read in full. GitHub returns bypass_actors only to a caller with write access
/// to the ruleset, which the audit's token lacks on a consumer. Requiring the list
/// would fail every consumer, so a list it cannot see is a notice, not a pass claim.
fn tag_protection(
    repository: &str,
    tag_prefix: &str,
    live: &mut dyn Live,
    prefix: &str,
) -> Result<(Vec<String>, Vec<String>), String> {
    let pattern = if tag_prefix.is_empty() {
        "refs/tags/v*".to_owned()
    } else {
        format!("refs/tags/{tag_prefix}/v*")
    };
    let endpoint = format!("repos/{repository}/rulesets");
    let unreadable = |error: GitHubError| {
        vec![format!(
            "{prefix}: could not read tag rulesets: {}",
            error.message
        )]
    };
    let listing = match handled(live.fetch_json(&format!("{endpoint}?targets=tag&per_page=100")))? {
        Ok(listing) => listing,
        Err(error) => return Ok((unreadable(error), Vec::new())),
    };
    let Json::Array(items) = listing else {
        return Ok((
            vec![format!("{prefix}: tag ruleset listing is not a list")],
            Vec::new(),
        ));
    };
    for item in &items {
        if !eq(item.get("enforcement"), &Json::str_obj("active")) {
            continue;
        }
        // str(id) as the Python f-string writes it.
        let detail = format!("{endpoint}/{}", repr(item.get("id")));
        match handled(live.fetch_json(&detail))? {
            Ok(ruleset) if ruleset_protects(&ruleset, &pattern) => {
                let unseen = matches!(ruleset.get("bypass_actors"), None | Some(Json::Null));
                let notices = if unseen {
                    vec![format!(
                        "{prefix}: this token cannot see the bypass list of tag ruleset {}, so its bypass actors were not checked",
                        repr(item.get("id"))
                    )]
                } else {
                    Vec::new()
                };
                return Ok((Vec::new(), notices));
            }
            Ok(_) => {}
            Err(error) => return Ok((unreadable(error), Vec::new())),
        }
    }
    Ok((
        vec![format!(
            "{prefix}: no recognised active tag ruleset without bypass actors blocks update and deletion of {pattern}"
        )],
        Vec::new(),
    ))
}

fn tree_sha(commit: Option<&Json>) -> Option<&str> {
    commit
        .and_then(|commit| commit.get("tree"))
        .and_then(|tree| tree.get("sha"))
        .and_then(Json::as_str)
}

/// A value, or why no locked release tag admits the pin; the outer error is an
/// exception Python let escape.
type Admission<T> = Result<Result<T, String>, String>;

/// Read a release-policy endpoint; a failed read refuses the admission.
fn policy_read(live: &mut dyn Live, path: &str) -> Admission<Json> {
    Ok(
        handled(live.fetch_json(&format!("repos/{POLICY_REPOSITORY}/{path}")))?.map_err(|error| {
            format!(
                "could not read release-policy tags or history: {}",
                error.message
            )
        }),
    )
}

/// The first release tag whose commit is the pin or descends from it.
fn admitting_tag(pin: &str, live: &mut dyn Live) -> Admission<String> {
    let tags = match policy_read(live, "tags?per_page=100")? {
        Ok(Json::Array(tags)) => tags,
        Ok(_) => return Ok(Err("release-policy tag listing is not a list".into())),
        Err(reason) => return Ok(Err(reason)),
    };
    for tag in &tags {
        let name = tag.get("name").and_then(Json::as_str);
        let tag_sha = tag
            .get("commit")
            .and_then(|commit| commit.get("sha"))
            .and_then(Json::as_str)
            .filter(|sha| matches_release_tag(tag.get("name"), "") && full(SHA, sha));
        let (Some(name), Some(tag_sha)) = (name, tag_sha) else {
            continue;
        };
        let comparison = match policy_read(live, &format!("compare/{tag_sha}...{pin}"))? {
            Ok(comparison) => comparison,
            Err(reason) => return Ok(Err(reason)),
        };
        let status = comparison.get("status").and_then(Json::as_str);
        if status.is_some_and(|status| REACHABLE_STATUSES.contains(&status)) {
            return Ok(Ok(name.to_owned()));
        }
    }
    Ok(Err("no release tag reaches it".into()))
}

/// The first commit in main's searched history that carries `tree`.
fn main_carrier(tree: &str, live: &mut dyn Live) -> Admission<String> {
    for page in 1..=MAX_HISTORY_PAGES {
        let path = format!("commits?sha=main&per_page=100&page={page}");
        let history = match policy_read(live, &path)? {
            Ok(Json::Array(history)) => history,
            Ok(_) => return Ok(Err("a page of main's history is not a list".into())),
            Err(reason) => return Ok(Err(reason)),
        };
        for entry in &history {
            let carrier = entry.get("sha").and_then(Json::as_str);
            let carried = tree_sha(entry.get("commit"));
            let (Some(carrier), Some(carried)) = (
                carrier.filter(|sha| full(SHA, sha)),
                carried.filter(|sha| full(SHA, sha)),
            ) else {
                return Ok(Err("main's history holds a malformed commit record".into()));
            };
            if carried == tree {
                return Ok(Ok(carrier.to_owned()));
            }
        }
        if history.len() < 100 {
            break;
        }
    }
    Ok(Err(format!(
        "no commit in the main history searched carries its tree {tree}"
    )))
}

/// The admitting tag and the main commit that carries the pin's tree.
fn tag_and_carrier(pin: &str, live: &mut dyn Live) -> Admission<(String, String)> {
    let admitting = match admitting_tag(pin, live)? {
        Ok(admitting) => admitting,
        Err(reason) => return Ok(Err(reason)),
    };
    let commit = match policy_read(live, &format!("git/commits/{pin}"))? {
        Ok(commit) => commit,
        Err(reason) => return Ok(Err(reason)),
    };
    let Some(tree) = tree_sha(Some(&commit)).filter(|tree| full(SHA, tree)) else {
        return Ok(Err("its commit record names no tree".into()));
    };
    Ok(main_carrier(tree, live)?.map(|carrier| (admitting, carrier)))
}

/// Why no locked release tag admits a pin off main, or None and the notices.
///
/// The tag ruleset is read as for a consumer, so a bypass list this token cannot
/// see is a notice. Any failed or malformed read admits nothing.
fn locked_tag_admission(
    pin: &str,
    live: &mut dyn Live,
    prefix: &str,
) -> Result<(Option<String>, Vec<String>), String> {
    let (tag_errors, mut notices) = tag_protection(POLICY_REPOSITORY, "", live, "release-policy")?;
    if let Some(error) = tag_errors.into_iter().next() {
        return Ok((Some(error), Vec::new()));
    }
    match tag_and_carrier(pin, live)? {
        Err(reason) => Ok((Some(reason), Vec::new())),
        Ok((admitting, carrier)) => {
            notices.push(format!(
                "{prefix}: current pin {pin} is off release-policy main; locked release tag {admitting} reaches it and main commit {carrier} carries its tree, so repin to {carrier}"
            ));
            Ok((None, notices))
        }
    }
}

/// Require a later, readable verification success once the recorded one expired.
///
/// The expired record stays a reviewed pointer; current verification is shown by
/// a different success that can still be read in full.
fn expired_verify_errors(
    canary: &Canary,
    latest: &Json,
    live: &mut dyn Live,
    prefix: &str,
) -> Result<Vec<String>, String> {
    let run_id = latest.get("id");
    let usable = run_id.and_then(int_value).is_some_and(|id| id >= 1.into())
        && !eq(run_id, &canary.evidence.run_id)
        && str_or_empty(latest.get("run_started_at")) > canary.evidence.started_at;
    if !usable {
        return Ok(vec![format!(
            "{prefix}: evidence run {} has expired and no later success replaces it; run the verification workflow on main and review it",
            canary.evidence.run_id.py_str()
        )]);
    }
    let run_id = run_id.unwrap();
    let shown = run_id.repr();
    let detail = match handled(live.fetch_json(&format!(
        "repos/{}/actions/runs/{}",
        canary.repository,
        run_id.py_str()
    )))? {
        Ok(detail) => detail,
        Err(error) => {
            return Ok(vec![format!(
                "{prefix}: could not read current success {shown}: {}",
                error.message
            )]);
        }
    };
    if !matches!(detail, Json::Object(_)) {
        return Ok(vec![format!(
            "{prefix}: current success {shown} response is not an object"
        )]);
    }
    // The listing only nominates the run; every property it is accepted for has
    // to come from the run's own record.
    let mut errors = Vec::new();
    for (name, value) in [
        ("id", run_id.clone()),
        ("conclusion", Json::str_obj("success")),
        ("head_branch", Json::str_obj("main")),
        ("path", Json::str_obj(&canary.workflow_path)),
    ] {
        if !eq(detail.get(name), &value) {
            errors.push(format!(
                "{prefix}: current success {shown} {name} {} != {}",
                repr(detail.get(name)),
                value.repr()
            ));
        }
    }
    let started = detail.get("run_started_at");
    let later = match started {
        Some(Json::Str(s)) => {
            STARTED_AT.is_match(s) && s.as_str() > canary.evidence.started_at.as_str()
        }
        _ => false,
    };
    if !later {
        errors.push(format!(
            "{prefix}: current success {shown} run_started_at {} is not later than the expired {}",
            repr(started),
            canary.evidence.started_at
        ));
    }
    let pin = referenced_policy_sha(&detail, canary);
    if pin.as_deref() != Some(canary.current_policy_sha.as_str()) {
        errors.push(format!(
            "{prefix}: current success {shown} used policy pin {} != current {}",
            repr_pin(pin.as_deref()),
            canary.current_policy_sha
        ));
    }
    Ok(errors)
}

/// The newest relevant success in the workflow's run listing, or why none was read.
///
/// Pages through the successes until the relevant run appears or the pages run
/// out. Reading one page let a namespaced release run hide behind newer
/// successes from other namespaces.
fn latest_success(canary: &Canary, live: &mut dyn Live) -> Result<Result<Json, String>, String> {
    let workflow_name = canary.workflow_path.rsplit('/').next().unwrap();
    for page in 1..=MAX_RUN_PAGES {
        let endpoint = format!(
            "repos/{}/actions/workflows/{workflow_name}/runs?status=success&per_page=100&page={page}",
            canary.repository
        );
        let payload = match handled(live.fetch_json(&endpoint))? {
            Ok(payload) => payload,
            Err(error) => {
                return Ok(Err(format!(
                    "could not read latest successes: {}",
                    error.message
                )));
            }
        };
        if let Some(latest) = latest_relevant_run(&payload, canary) {
            return Ok(Ok(latest));
        }
        if !matches!(payload.get("workflow_runs"), Some(Json::Array(runs)) if runs.len() >= 100) {
            return Ok(Err(
                "no relevant successful workflow run was returned".into()
            ));
        }
    }
    Ok(Err(format!(
        "more than {MAX_RUN_PAGES} pages of successful runs were searched without finding the relevant one"
    )))
}

/// Audit each canary against GitHub.
///
/// `release_evidence` selects release evidence mode, which `main` always uses:
/// provenance and the published-release freshness check run for every release
/// family on every audit, so the path an expired run depends on is exercised
/// every week. Without it an expired release run is an error.
pub fn check_live(
    canaries: &[Canary],
    live: &mut dyn Live,
    release_evidence: bool,
    now: Timestamp,
) -> Result<CheckResult, String> {
    let mut result = CheckResult::default();
    let errors = &mut result.errors;
    for canary in canaries {
        let release_family = RELEASE_FAMILIES.contains(&canary.family.as_str());
        let prefix = format!("{} ({})", canary.family, canary.repository);
        let workflow_endpoint = format!(
            "repos/{}/contents/{}?ref=main",
            canary.repository, canary.workflow_path
        );
        let actual_pin = match handled(live.fetch_text(&workflow_endpoint))?
            .map_err(|e| e.message)
            .and_then(|text| extract_pin(&text, canary))
        {
            Ok(pin) => Some(pin),
            Err(error) => {
                errors.push(format!("{prefix}: {error}"));
                None
            }
        };
        if let Some(pin) = actual_pin.filter(|p| *p != canary.current_policy_sha) {
            errors.push(format!(
                "{prefix}: current pin {pin} != recorded {}",
                canary.current_policy_sha
            ));
        }

        let compare_endpoint = format!(
            "repos/ryanduguid/release-policy/compare/main...{}",
            canary.current_policy_sha
        );
        match handled(live.fetch_json(&compare_endpoint))? {
            Err(error) => errors.push(format!(
                "{prefix}: current pin {} is not reachable from release-policy main: {}",
                canary.current_policy_sha, error.message
            )),
            Ok(comparison) => {
                let status = comparison.get("status");
                if let Some(Json::Array(_) | Json::Object(_)) = status {
                    let kind = if matches!(status, Some(Json::Array(_))) {
                        "list"
                    } else {
                        "dict"
                    };
                    return Err(format!("TypeError: unhashable type: '{kind}'"));
                }
                if !REACHABLE_STATUSES
                    .iter()
                    .any(|s| eq(status, &Json::str_obj(s)))
                {
                    let unreachable = format!(
                        "{prefix}: current pin {} is not reachable from release-policy main (compare status {})",
                        canary.current_policy_sha,
                        repr(status)
                    );
                    // Only a pin GitHub reports off main may be admitted by a tag;
                    // an unreadable or unknown answer stays an error.
                    if !["ahead", "diverged"]
                        .iter()
                        .any(|s| eq(status, &Json::str_obj(s)))
                    {
                        errors.push(unreachable);
                    } else {
                        match locked_tag_admission(&canary.current_policy_sha, live, &prefix)? {
                            (None, admitted) => result.notices.extend(admitted),
                            (Some(refusal), _) => errors.push(format!(
                                "{unreachable}, and no locked release tag admits it: {refusal}"
                            )),
                        }
                    }
                }
            }
        }

        let run_endpoint = format!(
            "repos/{}/actions/runs/{}",
            canary.repository,
            canary.evidence.run_id.py_str()
        );
        let mut run_expired = false;
        match handled(live.fetch_json(&run_endpoint))? {
            Err(error) => {
                if error.status != Some(404) {
                    errors.push(format!(
                        "{prefix}: could not read evidence run: {}",
                        error.message
                    ));
                } else {
                    let started = started_at(canary).map_err(|f| match f {
                        Failure::Runtime(m) | Failure::Unexpected(m) => m,
                    })?;
                    let age = Offset::UTC.to_datetime(now).duration_since(started);
                    let kept =
                        SignedDuration::from_hours((RETENTION_DAYS + EXPIRY_MARGIN_DAYS) * 24);
                    if age > kept {
                        run_expired = true;
                    } else {
                        errors.push(format!(
                            "{prefix}: evidence run {} is missing before its retention period ended (started {})",
                            canary.evidence.run_id.py_str(),
                            canary.evidence.started_at
                        ));
                    }
                }
            }
            Ok(raw_run @ Json::Object(_)) => {
                for (name, value) in [
                    ("conclusion", Json::str_obj("success")),
                    ("head_branch", Json::str_obj(&canary.evidence.reference)),
                    ("head_sha", Json::str_obj(&canary.evidence.head_sha)),
                    ("path", Json::str_obj(&canary.workflow_path)),
                    ("run_started_at", Json::str_obj(&canary.evidence.started_at)),
                ] {
                    if !eq(raw_run.get(name), &value) {
                        errors.push(format!(
                            "{prefix}: evidence run {name} {} != {}",
                            repr(raw_run.get(name)),
                            value.repr()
                        ));
                    }
                }
                let observed = referenced_policy_sha(&raw_run, canary);
                if observed.as_deref() != Some(canary.evidence.policy_sha.as_str()) {
                    errors.push(format!(
                        "{prefix}: evidence policy pin {} != {}",
                        repr_pin(observed.as_deref()),
                        canary.evidence.policy_sha
                    ));
                }
            }
            // Only a 404 can mark a run expired. Any other body, JSON null
            // included, is not a run record and fails.
            Ok(_) => errors.push(format!("{prefix}: evidence run response is not an object")),
        }

        if release_family && release_evidence {
            match live.verify_provenance(canary) {
                Err(Failure::Runtime(error)) => errors.push(format!(
                    "{prefix}: release provenance not verified: {error}"
                )),
                Err(Failure::Unexpected(error)) => return Err(error),
                Ok(()) if run_expired => result.notices.push(format!(
                    "{prefix}: evidence run {} has expired; release {} and its signed provenance were verified instead. The run's start time and conclusion can no longer be checked.",
                    canary.evidence.run_id.py_str(),
                    canary.evidence.reference
                )),
                Ok(()) => {}
            }
        }

        // A release can be published without a successful run to show for it,
        // so release evidence mode reads the published releases on every audit.
        if release_family && (run_expired || release_evidence) {
            let freshness = release_freshness_errors(canary, live, &prefix)?;
            let overtaken = format!("{prefix}: {OVERTAKEN}: ");
            if freshness.iter().any(|e| e.starts_with(&overtaken)) {
                result.overtaken.push(canary.family.clone());
            }
            errors.extend(freshness);
        }
        if release_family && release_evidence {
            let (tag_errors, tag_notices) =
                tag_protection(&canary.repository, &canary.tag_prefix, live, &prefix)?;
            errors.extend(tag_errors);
            result.notices.extend(tag_notices);
        }
        if run_expired && release_family {
            if !release_evidence {
                errors.push(format!(
                    "{prefix}: evidence run {} has expired and no provenance verifier was supplied",
                    canary.evidence.run_id.py_str()
                ));
            }
        } else {
            match latest_success(canary, live)? {
                Err(reason) => errors.push(format!("{prefix}: {reason}")),
                Ok(latest) if release_family => {
                    if !eq(latest.get("id"), &canary.evidence.run_id) {
                        result.overtaken.push(canary.family.clone());
                        let newer = format!(
                            "run {} ({})",
                            repr(latest.get("id")),
                            repr(latest.get("head_branch"))
                        );
                        errors.push(format!(
                            "{prefix}: latest successful run {} != recorded {}; {}",
                            repr(latest.get("id")),
                            canary.evidence.run_id.py_str(),
                            review_instruction(canary, &newer)
                        ));
                    }
                }
                Ok(latest) => {
                    // The recorded run stays the reviewed example, checked above like any
                    // other. Freshness comes from the live listing instead: the newest
                    // success has to be running the pin the consumer declares today.
                    let observed = referenced_policy_sha(&latest, canary);
                    if observed.as_deref() != Some(canary.current_policy_sha.as_str()) {
                        errors.push(format!(
                            "{prefix}: latest successful run {} used policy pin {} != current {}",
                            repr(latest.get("id")),
                            repr_pin(observed.as_deref()),
                            canary.current_policy_sha
                        ));
                    } else if run_expired {
                        let expiry = expired_verify_errors(canary, &latest, live, &prefix)?;
                        if expiry.is_empty() {
                            result.notices.push(format!(
                                "{prefix}: evidence run {} has expired; current success {} on the current pin was verified instead.",
                                canary.evidence.run_id.py_str(),
                                repr(latest.get("id"))
                            ));
                        }
                        errors.extend(expiry);
                    }
                }
            }
        }

        if release_family && canary.evidence.policy_sha != canary.current_policy_sha {
            result.warnings.push(format!(
                "{prefix}: current pin lacks release evidence; latest success used {}",
                canary.evidence.policy_sha
            ));
        }
    }
    Ok(result)
}

/// A manifest that records each newer release, and the live audit it passed.
#[derive(Debug)]
pub struct Refresh {
    pub manifest: Vec<u8>,
    pub changes: Vec<String>,
    pub audit: CheckResult,
}

/// Record the newer release of each overtaken family, or say why not.
///
/// `found` is the audit of `recorded`. Any error in it other than an overtaken
/// record refuses the refresh. Only evidence changes, never a current pin. The
/// refreshed manifest has to pass the whole live audit with no errors and no
/// new warnings (or warnings on any refreshed family), whilst pre-existing
/// warnings on unchanged families stay intact in the returned audit.
pub fn refresh(
    recorded: &[Canary],
    found: &CheckResult,
    live: &mut dyn Live,
    now: Timestamp,
) -> Result<Result<Refresh, Vec<String>>, String> {
    if found.overtaken.is_empty() || found.errors.len() != found.overtaken.len() {
        return Ok(Err(Vec::new()));
    }
    let refused = |reason: &String| format!("refreshed record refused: {reason}");
    let mut canaries = recorded.to_vec();
    let mut changes = Vec::new();
    for canary in &mut canaries {
        if !found.overtaken.contains(&canary.family) {
            continue;
        }
        let prefix = format!("{} ({})", canary.family, canary.repository);
        let evidence = match newer_evidence(canary, live)? {
            Ok(evidence) => evidence,
            Err(reason) => return Ok(Err(vec![refused(&format!("{prefix}: {reason}"))])),
        };
        changes.push(format!(
            "{prefix}: {} to {}, run https://github.com/{}/actions/runs/{}, source commit {}, policy pin {}",
            canary.evidence.reference,
            evidence.reference,
            canary.repository,
            evidence.run_id.py_str(),
            evidence.head_sha,
            evidence.policy_sha
        ));
        canary.evidence = evidence;
    }
    let manifest = document(&canaries);
    // The listing supplied these values, so they meet the manifest's own rules first.
    if let Err(reason) = parse_manifest(&manifest) {
        return Ok(Err(vec![refused(&reason)]));
    }
    let audit = check_live(&canaries, live, true, now)?;
    let blocking_warnings = audit.warnings.iter().filter(|w| {
        let on_refreshed = found
            .overtaken
            .iter()
            .any(|fam| w.starts_with(&format!("{fam} (")));
        on_refreshed || !found.warnings.contains(*w)
    });
    let failures = audit
        .errors
        .iter()
        .chain(blocking_warnings)
        .collect::<Vec<_>>();
    if !failures.is_empty() {
        return Ok(Err(failures.into_iter().map(refused).collect()));
    }
    Ok(Ok(Refresh {
        manifest: canonical_bytes(&manifest),
        changes,
        audit,
    }))
}

/// What the listing says of the latest success, unchecked, if it is later than
/// the recorded run.
fn newer_evidence(
    canary: &Canary,
    live: &mut dyn Live,
) -> Result<Result<Evidence, String>, String> {
    let latest = match latest_success(canary, live)? {
        Ok(latest) => latest,
        Err(reason) => return Ok(Err(reason)),
    };
    let started_at = str_or_empty(latest.get("run_started_at"));
    if started_at <= canary.evidence.started_at {
        return Ok(Err(format!(
            "latest successful run {} did not start after the recorded run",
            repr(latest.get("id"))
        )));
    }
    Ok(Ok(Evidence {
        run_id: latest.get("id").cloned().unwrap_or(Json::Null),
        head_sha: str_or_empty(latest.get("head_sha")),
        reference: str_or_empty(latest.get("head_branch")),
        policy_sha: referenced_policy_sha(&latest, canary).unwrap_or_default(),
        started_at,
    }))
}

/// The manifest document that `parse_manifest` reads as these canaries.
fn document(canaries: &[Canary]) -> Json {
    let object = |pairs: Vec<(&str, Json)>| {
        Json::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    };
    let families = canaries.iter().map(|canary| {
        let evidence = object(vec![
            ("head_sha", Json::str_obj(&canary.evidence.head_sha)),
            ("policy_sha", Json::str_obj(&canary.evidence.policy_sha)),
            ("ref", Json::str_obj(&canary.evidence.reference)),
            ("run_id", canary.evidence.run_id.clone()),
            ("started_at", Json::str_obj(&canary.evidence.started_at)),
        ]);
        let mut entry = vec![
            (
                "current_policy_sha",
                Json::str_obj(&canary.current_policy_sha),
            ),
            ("evidence", evidence),
            ("family", Json::str_obj(&canary.family)),
            ("policy_workflow", Json::str_obj(&canary.policy_workflow)),
            ("repository", Json::str_obj(&canary.repository)),
            ("workflow_path", Json::str_obj(&canary.workflow_path)),
        ];
        if !canary.tag_prefix.is_empty() {
            entry.push(("tag_prefix", Json::str_obj(&canary.tag_prefix)));
        }
        object(entry)
    });
    object(vec![
        ("families", Json::Array(families.collect())),
        ("schema", Json::Int(1.into())),
    ])
}

/// `gh` output as Python's text mode reads it.
fn text_output(raw: &[u8]) -> Result<String, LiveError> {
    py::decode_utf8(raw)
        .map(|t| py::universal_newlines(&t))
        .map_err(|e| LiveError::Unexpected(format!("UnicodeDecodeError: {e}")))
}

/// The `gh` command line.
pub struct GhCli;

impl GhCli {
    fn run(arguments: &[&str]) -> Result<(bool, String, String), LiveError> {
        let out = std::process::Command::new("gh")
            .args(arguments)
            .output()
            .map_err(|e| LiveError::Unexpected(py::oserror_str(&e, "gh", py::OsStyle::Native)))?;
        Ok((
            out.status.success(),
            text_output(&out.stdout)?,
            text_output(&out.stderr)?,
        ))
    }

    pub fn json(endpoint: &str) -> Result<Json, LiveError> {
        // --include puts the status line first, so a 404 is read from GitHub's
        // response rather than guessed from error text.
        let (ok, stdout, stderr) = Self::run(&["api", "--include", endpoint])?;
        let (head, body) = stdout.split_once("\n\n").unwrap_or((&stdout, ""));
        let status = STATUS_LINE
            .captures(head)
            .map(|c| c[1].parse::<u16>().unwrap());
        if !ok {
            let message = py::strip(&stderr);
            return Err(LiveError::GitHub(GitHubError {
                message: if message.is_empty() {
                    format!("gh api failed for {endpoint}")
                } else {
                    message.to_owned()
                },
                status,
            }));
        }
        pyjson::loads(body).map_err(|_| {
            LiveError::GitHub(GitHubError {
                message: format!("GitHub returned invalid JSON for {endpoint}"),
                status,
            })
        })
    }

    pub fn command(arguments: &[&str]) -> Result<String, Failure> {
        let (ok, stdout, stderr) = Self::run(arguments)?;
        if !ok {
            let message = py::strip(&stderr);
            return Err(Failure::Runtime(if message.is_empty() {
                format!("gh {} failed", arguments[0])
            } else {
                message.to_owned()
            }));
        }
        Ok(stdout)
    }

    pub fn tag_commit(repository: &str, tag: &str) -> Result<Option<String>, LiveError> {
        let mut target = Self::json(&format!("repos/{repository}/git/ref/tags/{tag}"))?;
        for _ in 0..5 {
            let Some(object @ Json::Object(_)) = target.get("object") else {
                return Ok(None);
            };
            if eq(object.get("type"), &Json::str_obj("commit")) {
                return Ok(object.get("sha").and_then(Json::as_str).map(str::to_owned));
            }
            if !eq(object.get("type"), &Json::str_obj("tag")) {
                return Ok(None);
            }
            let next = object.get("sha").map_or("None".into(), Json::py_str);
            target = Self::json(&format!("repos/{repository}/git/tags/{next}"))?;
        }
        Ok(None)
    }
}

/// True when a verified certificate's run invocation is exactly this run.
pub fn names_run(results: &Json, repository: &str, run_id: &Json) -> bool {
    let expected = regex::Regex::new(&format!(
        r"\A{}[1-9][0-9]*\z",
        regex::escape(&format!(
            "https://github.com/{repository}/actions/runs/{}/attempts/",
            run_id.py_str()
        ))
    ))
    .unwrap();
    let Json::Array(results) = results else {
        return false;
    };
    results.iter().any(|result| {
        let uri = [
            "verificationResult",
            "signature",
            "certificate",
            "runInvocationURI",
        ]
        .iter()
        .try_fold(result, |value, key| value.get(key));
        uri.and_then(Json::as_str)
            .is_some_and(|u| expected.is_match(u))
    })
}

impl Live for GhCli {
    fn fetch_json(&mut self, endpoint: &str) -> Result<Json, LiveError> {
        Self::json(endpoint)
    }

    fn fetch_text(&mut self, endpoint: &str) -> Result<String, LiveError> {
        let (ok, stdout, stderr) = Self::run(&[
            "api",
            "-H",
            "Accept: application/vnd.github.raw+json",
            endpoint,
        ])?;
        if !ok {
            let message = py::strip(&stderr);
            return Err(GitHubError::new(if message.is_empty() {
                format!("gh api failed for {endpoint}")
            } else {
                message.to_owned()
            })
            .into());
        }
        Ok(stdout)
    }

    /// Verify the recorded release's signed SLSA provenance.
    ///
    /// The certificate binds the signer workflow and its commit (the policy pin),
    /// the source tag and commit, and the run; gh checks the first four against the
    /// flags below, and the run is matched exactly here. The release and its tag
    /// are read live, so a later move or deletion fails.
    fn verify_provenance(&mut self, canary: &Canary) -> Result<(), Failure> {
        let (repository, reference) = (&canary.repository, &canary.evidence.reference);
        let release = Self::json(&format!("repos/{repository}/releases/tags/{reference}"))?;
        if !matches!(release, Json::Object(_))
            || release.get("draft") != Some(&Json::Bool(false))
            || release.get("immutable") != Some(&Json::Bool(true))
        {
            return Err(Failure::Runtime(format!(
                "release {reference} is not a published immutable release"
            )));
        }
        let tag_sha = Self::tag_commit(repository, reference)?;
        if tag_sha.as_deref() != Some(canary.evidence.head_sha.as_str()) {
            return Err(Failure::Runtime(format!(
                "tag {reference} points to {}, not {}",
                repr_pin(tag_sha.as_deref()),
                canary.evidence.head_sha
            )));
        }
        let listed: Vec<&Json> = match release.get("assets") {
            Some(value) if !value.truthy() => Vec::new(),
            None => Vec::new(),
            Some(Json::Array(items)) => items.iter().collect(),
            // Iterating a dict or a str yields strings, never an asset mapping.
            Some(Json::Object(_) | Json::Str(_)) => Vec::new(),
            Some(other) => {
                let kind = match other {
                    Json::Bool(_) => "bool",
                    Json::Float(_) => "float",
                    _ => "int",
                };
                return Err(Failure::Unexpected(format!(
                    "TypeError: '{kind}' object is not iterable"
                )));
            }
        };
        let wanted = provenance_asset(&canary.family);
        let assets = listed
            .into_iter()
            .filter(|a| {
                let name = a.get("name").map_or(String::new(), Json::py_str);
                matches!(a, Json::Object(_))
                    && wanted.map_or(name.ends_with(".tar.gz"), |wanted| name == wanted)
            })
            .collect::<Vec<_>>();
        if assets.len() != 1 {
            return Err(Failure::Runtime(format!(
                "release {reference} has {} {} assets, expected 1",
                assets.len(),
                wanted.unwrap_or(".tar.gz")
            )));
        }
        let name = assets[0].get("name").unwrap().py_str();
        let directory = tempfile::tempdir().map_err(|e| Failure::Unexpected(e.to_string()))?;
        let outcome = (|| {
            let dir = directory.path().to_string_lossy().into_owned();
            Self::command(&[
                "release",
                "download",
                reference,
                "--repo",
                repository,
                "--pattern",
                &name,
                "--dir",
                &dir,
            ])?;
            let path = directory.path().join(&name);
            let raw = std::fs::read(&path).map_err(|e| {
                Failure::Unexpected(py::oserror_str(
                    &e,
                    &path.to_string_lossy(),
                    py::OsStyle::Errno,
                ))
            })?;
            let digest = format!("sha256:{}", sha256(&raw));
            if !eq(assets[0].get("digest"), &Json::str_obj(&digest)) {
                return Err(Failure::Runtime(format!(
                    "{name} digest {digest} != release {}",
                    repr(assets[0].get("digest"))
                )));
            }
            let signer = format!(
                "ryanduguid/release-policy/{}",
                signer_workflow(&canary.family)
            );
            let source_ref = format!("refs/tags/{reference}");
            Self::command(&[
                "attestation",
                "verify",
                &path.to_string_lossy(),
                "--repo",
                repository,
                "--signer-workflow",
                &signer,
                "--signer-digest",
                &canary.evidence.policy_sha,
                "--source-ref",
                &source_ref,
                "--source-digest",
                &canary.evidence.head_sha,
                "--deny-self-hosted-runners",
                "--predicate-type",
                SLSA_PROVENANCE,
                "--format",
                "json",
            ])
        })();
        drop(directory);
        let output = outcome?;
        let results = pyjson::loads(&output)
            .map_err(|e| Failure::Unexpected(format!("json.decoder.JSONDecodeError: {e}")))?;
        if !names_run(&results, repository, &canary.evidence.run_id) {
            return Err(Failure::Runtime(format!(
                "no verified attestation of {name} names run {}",
                canary.evidence.run_id.py_str()
            )));
        }
        Ok(())
    }
}

/// What the live audit prints and its exit status: notices, warnings and
/// errors, then the pass line when nothing failed.
pub fn render(
    result: &CheckResult,
    families: usize,
    require_current_evidence: bool,
) -> (String, i32) {
    let mut out = String::new();
    for notice in &result.notices {
        out.push_str(&format!("INFO {notice}\n"));
    }
    for warning in &result.warnings {
        out.push_str(&format!("WARN {warning}\n"));
    }
    for error in &result.errors {
        out.push_str(&format!("FAIL {error}\n"));
    }
    if !result.errors.is_empty() || (require_current_evidence && !result.warnings.is_empty()) {
        return (out, 1);
    }
    out.push_str(&format!("canary audit passed: {families} families\n"));
    (out, 0)
}
