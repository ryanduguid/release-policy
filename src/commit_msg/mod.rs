// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `release-policy commit-msg`: the commit-msg hook's attribution check.
//!
//! A port of the Python check in `.githooks/commit-msg`, which copies the
//! message and identity rules of `.github/actions/no-ai-attribution/action.yml`.
//! The patterns keep Python's spelling and `pattern::py_re` translates them, so a
//! change to the action copies across line for line. Matching follows CPython
//! 3.15's `re` and `unicodedata`: `\s` uses its table, `\w` and `\b` its word
//! table through `pattern::for_matching`, and under `re.I` an ASCII `i` also
//! matches U+0131, as Python's does.

mod pattern;
mod prose;

use crate::py;
use fancy_regex::Regex;
use pattern::{checked, comparable, compile_full, compile_match, for_matching, lstrip, match_end};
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

static RX: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(line_rules);

/// The line rules, in the order the hook tries them.
fn line_rules() -> Vec<(&'static str, Regex)> {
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
}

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
///
/// Python reads a setting that is not UTF-8 with surrogateescape. Its
/// surrogates never start a line of the message, which is read with
/// errors="replace", so such a marker peels nothing as written; comparable()
/// drops them, so its folded form is the fold of its valid UTF-8 alone.
fn comment_markers(comment_string: Option<&[u8]>, comment_char: Option<&[u8]>) -> Vec<String> {
    // (the marker as written, if it can start a line; the text it folds from)
    let mut configured_markers: Vec<(Option<String>, String)> = Vec::new();
    for setting in [comment_string, comment_char].into_iter().flatten() {
        let configured = String::from_utf8_lossy(setting);
        let configured = py::strip(&configured);
        if configured.is_empty() {
            continue;
        }
        if py::casefold(configured) == "auto" {
            let auto = AUTO_MARKERS.chars().map(|c| (Some(c.into()), c.into()));
            configured_markers.extend(auto);
        } else if std::str::from_utf8(setting).is_ok() {
            configured_markers.push((Some(configured.into()), configured.into()));
        } else {
            configured_markers.push((None, setting.utf8_chunks().map(|c| c.valid()).collect()));
        }
    }
    if configured_markers.is_empty() {
        configured_markers.push((Some("#".into()), "#".into()));
    }
    let mut markers: Vec<String> = configured_markers
        .iter()
        .filter_map(|(marker, _)| marker.clone())
        .collect();
    for (marker, source) in configured_markers {
        let folded = comparable(&source);
        let folded = py::strip(&folded);
        if !folded.is_empty() && marker.as_deref() != Some(folded) {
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
        let mut fence = checked(FENCE.captures(line));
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
        let matched = for_matching(&reading);
        for (name, rx) in RX.iter() {
            if match_end(rx, &matched).is_some() {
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
fn check_identity(role: &str, raw: &[u8], failures: &mut Vec<String>) {
    // Python reads the identity with surrogateescape: a byte that is not
    // UTF-8 becomes a surrogate, refused below as U+FFFD is, and standard
    // error shows it as `\udcXX`.
    let ident = String::from_utf8_lossy(raw);
    let Some(identity) = checked(IDENT.captures(ident.as_ref())) else {
        failures.push(format!("{role} identity is malformed: {}", escaped(raw)));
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
    let matched_email = for_matching(email);
    let account = checked(ACCOUNT.captures(matched_email.as_str()));
    if match_end(&AI_NAME_FULL, &for_matching(name)).is_some()
        || BLOCKED_EMAILS.contains(&py::casefold(email).as_str())
        || account.is_some_and(|account| match_end(&AI_NAME_FULL, &account[1]).is_some())
    {
        failures.push(format!("AI {role} identity: {name} <{email}>"));
    }
}

/// The bytes as Python's standard error shows the surrogateescape string:
/// each byte that is not UTF-8 as `\udcXX`.
fn escaped(raw: &[u8]) -> String {
    let mut out = String::new();
    for chunk in raw.utf8_chunks() {
        out.push_str(chunk.valid());
        for byte in chunk.invalid() {
            out.push_str(&format!("\\udc{byte:02x}"));
        }
    }
    out
}

/// What the hook is given: the message file's bytes, the identities
/// `git var` printed and the comment settings `git config` printed.
pub struct Input<'a> {
    pub message: &'a [u8],
    pub author: &'a [u8],
    pub committer: &'a [u8],
    pub comment_string: Option<&'a [u8]>,
    pub comment_char: Option<&'a [u8]>,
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

/// Why a check that unwound refused the commit: a match the regex engine
/// could not finish (`pattern::checked`), or a panic.
fn unfinished(payload: &(dyn std::any::Any + Send)) -> &'static str {
    if payload.is::<fancy_regex::Error>() {
        "commit-msg: the check could not finish; a line may be too long. Commit refused."
    } else {
        "commit-msg: the check panicked. Commit refused."
    }
}

/// Check the message file with the identities and comment settings in
/// `env`; write any report to standard error and return the exit code.
pub fn run(message: &Path, env: impl Fn(&str) -> Option<Vec<u8>>) -> i32 {
    let bytes = match std::fs::read(message) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("commit-msg: cannot read {}: {error}", message.display());
            return 1;
        }
    };
    let (author, committer) = (env("AUTHOR_IDENT"), env("COMMITTER_IDENT"));
    let (comment_string, comment_char) = (env("COMMENT_STRING"), env("COMMENT_CHAR"));
    let input = Input {
        message: &bytes,
        author: author.as_deref().unwrap_or_default(),
        committer: committer.as_deref().unwrap_or_default(),
        comment_string: comment_string.as_deref(),
        comment_char: comment_char.as_deref(),
    };
    let failures = match std::panic::catch_unwind(|| check(&input)) {
        Ok(failures) => failures,
        Err(payload) => {
            eprintln!("{}", unfinished(payload.as_ref()));
            return 1;
        }
    };
    if failures.is_empty() {
        return 0;
    }
    eprint!("{}", report(&failures));
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Run both sides back-to-back in each round so a parallel-test CPU burst
    /// lands on the pair together instead of biasing the earlier block.
    fn best_pair(first: impl Fn(), second: impl Fn()) -> (Duration, Duration) {
        (0..5)
            .map(|_| {
                let start = Instant::now();
                first();
                let a = start.elapsed();
                let start = Instant::now();
                second();
                (a, start.elapsed())
            })
            .reduce(|(min_a, min_b), (a, b)| (min_a.min(a), min_b.min(b)))
            .expect("5 rounds")
    }

    /// Each commit is a new process, so building the patterns is paid on every
    /// one. Measured against compiles of CPython's `\w` table, which every `\w`
    /// and `\b` copied before `pattern::for_matching` (about 920 copies a run),
    /// so a loaded machine slows both sides alike. The build now costs about
    /// 95 such compiles; before, it took 12 times as long. Allowing 600
    /// equivalent compiles leaves headroom for noisy CI runners whilst still
    /// catching the regression.
    #[test]
    fn building_the_patterns_costs_less_than_600_compiles_of_the_full_word_class() {
        let (patterns, full) = best_pair(
            || {
                drop(line_rules());
                drop(prose::build());
                drop(compile_full(&AI_NAME, true));
            },
            || {
                for _ in 0..300 {
                    drop(Regex::new(&py::W).expect("the class compiles"));
                }
            },
        );
        assert!(patterns < full * 2, "{patterns:?} against {full:?}");
    }

    /// A line of comment markers is read once per marker, and each reading
    /// scans for a tool name. Before `prose::TOOL` gained `(?=\w)`, a scan over
    /// markers cost 16 times one over letters: 3,000 '#' took 80 s against 19 s
    /// for the Python hook (down to 8 s after adding `(?=\w)`).
    #[test]
    fn a_name_scan_over_comment_markers_costs_about_what_one_over_letters_does() {
        let line = |filler: &str| format!("{} Claude-Session: 01ab", filler.repeat(2000));
        let (marks, letters) = (line("#"), line("x"));
        let (marks, letters) = best_pair(
            || {
                std::hint::black_box(prose_credit(&marks));
            },
            || {
                std::hint::black_box(prose_credit(&letters));
            },
        );
        assert!(marks < letters * 10, "{marks:?} against {letters:?}");
    }

    #[test]
    fn a_panic_is_reported_as_a_panic() {
        assert_eq!(
            unfinished(&"boom"),
            "commit-msg: the check panicked. Commit refused."
        );
        // What pattern::checked unwinds with when the VM stack runs out.
        let error = fancy_regex::Error::RuntimeError(fancy_regex::RuntimeError::StackOverflow);
        assert!(unfinished(&error).contains("a line may be too long"));
    }
}
