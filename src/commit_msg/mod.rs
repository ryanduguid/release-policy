// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `release-policy commit-msg`: the commit-msg hook's attribution check.
//!
//! A port of the Python check in `.githooks/commit-msg`, which copies the
//! message and identity rules of `.github/actions/no-ai-attribution/action.yml`.
//! The patterns keep Python's spelling and `pattern::py_re` translates them, so a
//! change to the action copies across line for line. Matching follows CPython
//! 3.15's `re` and `unicodedata`: `\w`, `\s` and `\b` use its tables, and under
//! `re.I` an ASCII `i` also matches U+0131, as Python's does.

mod pattern;
mod prose;

use crate::py;
use fancy_regex::Regex;
use pattern::{comparable, compile_full, compile_match, lstrip, match_end};
use prose::prose_credit;
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

// --- ported verbatim from the shared action -------------------------------

const VENDOR: &str = concat!(
    r"(?:claude|anthropic|codex|openai|cursor|hermes|nousresearch|",
    r"copilot|chatgpt|gemini|devin|codeium|windsurf|antigravity|aider|qodo|openhands|cascade|",
    r"\bqoder\b|\bopencode\b|\bgrok\b|factory-droid|factory\.ai|ampcode\.com|",
    r"google-labs-jules|junie@jetbrains\.com|kiro-agent|kiro\.dev)"
);

const DOMAIN: &str = concat!(
    r"(?:claude\.ai|claude\.com|anthropic\.com|openai\.com|",
    r"chatgpt\.com|cursor\.com|cursor\.sh|codeium\.com|",
    r"windsurf\.com|cognition\.ai|devin\.ai|nousresearch\.com|qodo\.ai|openhands\.dev|all-hands\.dev|",
    r"qoder\.com|qoder\.ai|opencode\.ai|factory\.ai|ampcode\.com|x\.ai|grok\.com|",
    r"jules\.google(?:\.com)?|junie\.jetbrains\.com|kiro\.dev)"
);

static AI_NAME: LazyLock<String> = LazyLock::new(|| {
    format!(
        concat!(
            r"(?:anthropic|codex|openai|cursor|nousresearch|copilot|chatgpt|",
            r"codeium|windsurf|antigravity|aider|qodo|openhands)|",
            r"{v}(?:[-_ ](?:agent|code|bot)(?:\[bot\])?|\[bot\])|",
            r"{v}(?:[-_ ][a-z0-9]+)+\[bot\]|",
            r"claude (?:opus|sonnet|haiku|fable)(?: [0-9.]+)?|",
            r"hermes review|review (?:bot|agent|fixes)|",
            r"(?:openai[-_ ]codex|github[-_ ]copilot|qodo[-_ ]code[-_ ]review|gemini[-_ ]code[-_ ]assist)(?:\[bot\])?"
        ),
        v = VENDOR
    )
});

const CREDIT_VERB: &str = concat!(
    r"(?:generated|addressed|authored|written|created|produced|",
    r"reviewed|fixed|resolved|implemented|assisted|handled)"
);

const BLOCKED_EMAILS: [&str; 3] = [
    "noreply@anthropic.com",
    "openhands@all-hands.dev",
    "cascade@windsurf.com",
];

static RX: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    let (v, cv) = (VENDOR, CREDIT_VERB);
    [
        ("co-author trailer", format!(r"^\s*co-?authored-by:\s*.*{v}")),
        (
            "agent by-line trailer",
            format!(r"^\s*(?:{cv}|made)[-_ ](?:by|with):\s*.*{v}"),
        ),
        (
            "session trailer",
            format!(r"^\s*{v}[-_ ]?(?:(?:session|thread)[-_ ]id|session|run|thread|trace|id):"),
        ),
        ("robot emoji credit", format!(r"^\s*_?\s*\U0001F916.*{v}")),
        (
            "generated-with footer",
            format!(r"^\s*_?{cv}\s+(?:with|by)\s+\[?[^\]\n]*{v}"),
        ),
        (
            "bare vendor url",
            format!(
                r"^\s*(?:[\w-]+[-_](?:session|thread)[-_]id:\s*)?[_<(]*https?://(?:[\w.-]+\.)?{DOMAIN}(?![\w-]|\.[\w-])"
            ),
        ),
    ]
    .into_iter()
    .map(|(name, pattern)| (name, compile_match(&pattern, true)))
    .collect()
});

static FENCE: LazyLock<Regex> = LazyLock::new(|| {
    compile_match(
        r"^(?P<indent> {0,3})(?P<fence>`{3,}|~{3,})(?P<info>.*)$",
        false,
    )
});

/// A trailer key, so an indented line after one reads as its continuation.
static TRAILER_START: LazyLock<Regex> =
    LazyLock::new(|| compile_match(r"^\s*[A-Za-z][A-Za-z0-9-]*:", false));

/// The characters Git chooses between for `core.commentChar = auto`.
const AUTO_MARKERS: &str = "#;@!$%^&|:";

/// Every marker Git might treat as starting a comment line: each configured
/// value (`auto` as every character Git may pick), `#` when none is, and the
/// folded form of any marker that folds to something else.
fn comment_markers(comment_string: Option<&str>, comment_char: Option<&str>) -> Vec<String> {
    let mut markers = Vec::new();
    for configured in [comment_string, comment_char] {
        let configured = py::strip(configured.unwrap_or(""));
        if configured.is_empty() {
            continue;
        }
        if py::casefold(configured) == "auto" {
            markers.extend(AUTO_MARKERS.chars().map(String::from));
        } else {
            markers.push(configured.to_string());
        }
    }
    if markers.is_empty() {
        markers.push("#".to_string());
    }
    for marker in markers.clone() {
        let folded = comparable(&marker);
        let folded = py::strip(&folded);
        if !folded.is_empty() && folded != marker {
            markers.push(folded.to_string());
        }
    }
    let mut seen = HashSet::new();
    markers.retain(|marker| seen.insert(marker.clone()));
    markers
}

/// The line as written, then again with each comment marker peeled off,
/// repeated markers in turn.
fn readings(text: &str, markers: &[String]) -> Vec<String> {
    let mut found = vec![text.to_string()];
    let mut seen = HashSet::from([text.to_string()]);
    let mut index = 0;
    while index < found.len() {
        let rest = lstrip(&found[index]).to_string();
        for marker in markers {
            if let Some(candidate) = rest.strip_prefix(marker.as_str()) {
                let candidate = lstrip(candidate).to_string();
                if seen.insert(candidate.clone()) {
                    found.push(candidate);
                }
            }
        }
        index += 1;
    }
    found
}

/// For each physical line, whether a fence delimiter or fenced content
/// makes the scan skip it. Resolved before trailer folding, so an indented
/// closing fence still closes its block.
fn fenced(lines: &[&str]) -> Vec<bool> {
    let mut skip = Vec::with_capacity(lines.len());
    let mut open: Option<(char, usize)> = None;
    for &line in lines {
        let mut fence = FENCE
            .captures(line)
            .expect("Python's re has no backtracking limit");
        if let Some(captures) = &fence {
            // CommonMark: a backtick fence's info string may not contain a
            // backtick, so this line is ordinary text and opens nothing.
            if open.is_none()
                && captures["fence"].starts_with('`')
                && captures["info"].contains('`')
            {
                fence = None;
            }
        }
        if let Some(captures) = fence {
            let marker = &captures["fence"];
            let (c, length) = (marker.chars().next().expect("a fence"), marker.len());
            match open {
                None => {
                    open = Some((c, length));
                    skip.push(true);
                    continue;
                }
                Some((open_c, open_len))
                    if c == open_c
                        && length >= open_len
                        && py::strip(&captures["info"]).is_empty() =>
                {
                    open = None;
                    skip.push(true);
                    continue;
                }
                Some(_) => {}
            }
        }
        skip.push(open.is_some());
    }
    skip
}

/// The first rule a reading of `text` breaks, as the hook reports it.
fn line_hit(text: &str, at: usize, markers: &[String]) -> Option<String> {
    let shown = py::prefix_chars(py::strip(text), 120);
    // Markers are peeled from the line as written and again from the folded
    // line, because either order can be the one that exposes a credit.
    let mut all = readings(text, markers);
    all.extend(readings(&comparable(text), markers));
    for reading in all {
        let reading = comparable(&reading);
        for (name, rx) in RX.iter() {
            if match_end(rx, &reading).is_some() {
                return Some(format!("line {at}: {shown} ({name})"));
            }
        }
        if prose_credit(&reading) {
            return Some(format!("line {at}: {shown} (authorship credit)"));
        }
    }
    None
}

static IDENT: LazyLock<Regex> =
    LazyLock::new(|| compile_full(r"([^<>\n]*) <([^<>\n]*)> -?[0-9]+ [+-][0-9]{4}", false));
static ACCOUNT: LazyLock<Regex> =
    LazyLock::new(|| compile_full(r"(?:[0-9]+\+)?([^@]+)@users\.noreply\.github\.com", true));
static AI_NAME_FULL: LazyLock<Regex> = LazyLock::new(|| compile_full(&AI_NAME, true));

/// The shapes and the raw-character check match the shared action, which
/// refuses a non-printable identity before normalising it.
fn check_identity(role: &str, ident: &str, failures: &mut Vec<String>) {
    let Some(identity) = IDENT
        .captures(ident)
        .expect("Python's re has no backtracking limit")
    else {
        failures.push(format!("{role} identity is malformed: {ident}"));
        return;
    };
    let (name, email) = (&identity[1], &identity[2]);
    if name
        .chars()
        .chain(email.chars())
        .any(|c| !py::is_printable(c) || c == '\u{FFFD}')
    {
        failures.push(format!("{role} identity carries a non-printable character"));
        return;
    }
    let (name, email) = (comparable(name), comparable(email));
    let (name, email) = (py::strip(&name), py::strip(&email));
    let account = ACCOUNT
        .captures(email)
        .expect("Python's re has no backtracking limit");
    if match_end(&AI_NAME_FULL, name).is_some()
        || BLOCKED_EMAILS.contains(&py::casefold(email).as_str())
        || account.is_some_and(|account| match_end(&AI_NAME_FULL, &account[1]).is_some())
    {
        failures.push(format!("AI {role} identity: {name} <{email}>"));
    }
}

/// What the hook is given: the message file's bytes, the identities
/// `git var` printed and the comment settings `git config` printed.
pub struct Input<'a> {
    pub message: &'a [u8],
    pub author: &'a str,
    pub committer: &'a str,
    pub comment_string: Option<&'a str>,
    pub comment_char: Option<&'a str>,
}

/// Every finding, in the order the hook reports them.
pub fn check(input: &Input) -> Vec<String> {
    let markers = comment_markers(input.comment_string, input.comment_char);
    // open(..., errors="replace").read(): lossy UTF-8, universal newlines.
    let raw = py::universal_newlines(&String::from_utf8_lossy(input.message));
    let lines: Vec<&str> = raw.split('\n').collect();
    let skip = fenced(&lines);
    let mut failures = Vec::new();
    let mut folded: Option<(String, usize)> = None;
    for (index, line) in lines.iter().enumerate() {
        let number = index + 1;
        if skip[index] {
            folded = None;
            continue;
        }
        // Every physical line is scanned on its own. A continuation is scanned
        // a second time joined onto its trailer, so folding only adds detections.
        let mut candidates = vec![(line.to_string(), number)];
        match folded.take() {
            Some((trailer, at)) if line.starts_with([' ', '\t']) => {
                let joined = format!("{trailer} {}", py::strip(line));
                candidates.push((joined.clone(), at));
                folded = Some((joined, at));
            }
            _ if match_end(&TRAILER_START, line).is_some() => {
                folded = Some((line.to_string(), number));
            }
            _ => {}
        }
        if let Some(hit) = candidates
            .iter()
            .find_map(|(text, at)| line_hit(text, *at, &markers))
        {
            failures.push(hit);
        }
    }
    check_identity("author", input.author, &mut failures);
    check_identity("committer", input.committer, &mut failures);
    failures
}

/// The hook's standard error for these findings.
pub fn report(failures: &[String]) -> String {
    let mut out = String::from("commit-msg: AI attribution found:\n\n");
    for failure in failures {
        out.push_str(&format!("  {failure}\n"));
    }
    out.push_str(concat!(
        "\n",
        "Commit refused: this repository does not carry AI authorship credit.\n",
        "\n",
        "Remove the reported trailer or footer from the message. If the report names an\n",
        "author or committer identity, set a human identity for this repository:\n",
        "\n",
        "    git config user.name  \"Your Name\"\n",
        "    git config user.email \"you@example.com\"\n",
        "\n",
        "For a commit that already exists, retry with:\n",
        "\n",
        "    git commit --amend --reset-author\n",
        "\n",
    ));
    out
}

/// Check the message file with the identities and comment settings in
/// `env`; write any report to standard error and return the exit code.
pub fn run(message: &Path, env: impl Fn(&str) -> Option<String>) -> i32 {
    let bytes = match std::fs::read(message) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("commit-msg: cannot read {}: {error}", message.display());
            return 1;
        }
    };
    let (author, committer) = (env("AUTHOR_IDENT"), env("COMMITTER_IDENT"));
    let (comment_string, comment_char) = (env("COMMENT_STRING"), env("COMMENT_CHAR"));
    let failures = check(&Input {
        message: &bytes,
        author: author.as_deref().unwrap_or_default(),
        committer: committer.as_deref().unwrap_or_default(),
        comment_string: comment_string.as_deref(),
        comment_char: comment_char.as_deref(),
    });
    if failures.is_empty() {
        return 0;
    }
    eprint!("{}", report(&failures));
    1
}
