// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! `release-policy commit-msg`: the commit-msg hook's attribution check.
//!
//! A port of the Python check in `.githooks/commit-msg`, which copies the
//! message and identity rules of `.github/actions/no-ai-attribution/action.yml`.
//! The patterns keep Python's spelling and [`py_re`] translates them, so a
//! change to the action copies across line for line. Matching follows CPython
//! 3.15's `re` and `unicodedata`: `\w`, `\s` and `\b` use its tables, and under
//! `re.I` an ASCII `i` also matches U+0131, as Python's does.

use crate::py;
use crate::pyunicodedata as data;
use fancy_regex::{Captures, Regex, RegexBuilder};
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

/// Python's `re` has no backtracking limit; fancy-regex's default would
/// refuse a long line that Python checks.
fn compile(pattern: &str, ignore_case: bool) -> Regex {
    RegexBuilder::new(&py_re(pattern, ignore_case))
        .backtrack_limit(usize::MAX)
        .build()
        .expect("the attribution patterns compile")
}

/// `re.match`: anchored at the start.
fn compile_match(pattern: &str, ignore_case: bool) -> Regex {
    compile(&format!(r"\A(?:{pattern})"), ignore_case)
}

/// `re.fullmatch`: anchored at both ends.
fn compile_full(pattern: &str, ignore_case: bool) -> Regex {
    compile(&format!(r"\A(?:{pattern})\z"), ignore_case)
}

/// A Python `str` pattern as a fancy-regex pattern.
fn py_re(pattern: &str, ignore_case: bool) -> String {
    let word = py::class_body(crate::pyunicode::WORD);
    let space = py::class_body(crate::pyunicode::SPACE);
    let pattern = pattern.replace(r"[\W_]", &format!("(?:[^{word}]|_)"));
    let mut out = String::from(if ignore_case { "(?i)" } else { "" });
    let mut chars = pattern.chars();
    let mut class = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let escape = chars.next().expect("no pattern ends on a backslash");
                match escape {
                    'w' | 's' => {
                        let body = if escape == 'w' { &word } else { &space };
                        if class {
                            out.push_str(body);
                        } else {
                            out.push('[');
                            out.push_str(body);
                            out.push(']');
                        }
                    }
                    'b' => out.push_str(&py::word_boundary()),
                    'u' | 'U' => {
                        let digits: String = chars
                            .by_ref()
                            .take(if escape == 'u' { 4 } else { 8 })
                            .collect();
                        out.push_str(&format!("\\x{{{digits}}}"));
                    }
                    _ => {
                        out.push('\\');
                        out.push(escape);
                    }
                }
            }
            // A group name is copied as written, never case-widened.
            '<' if out.ends_with("(?P") => {
                out.push('<');
                for name in chars.by_ref() {
                    out.push(name);
                    if name == '>' {
                        break;
                    }
                }
            }
            '[' if !class => {
                class = true;
                out.push('[');
            }
            ']' if class => {
                class = false;
                out.push(']');
            }
            'i' | 'I' if ignore_case && !class => out.push_str("[i\u{131}]"),
            'z' if ignore_case && class && out.ends_with("a-") => out.push_str("z\u{131}"),
            _ => out.push(c),
        }
    }
    out
}

/// `re.finditer`, returning each match's captures. After an empty match the
/// search moves on one character, as Python's does.
fn finditer<'t>(regex: &Regex, text: &'t str) -> Vec<Captures<'t, str>> {
    let mut found = Vec::new();
    let mut pos = 0;
    while pos <= text.len() {
        let Some(captures) = regex
            .captures_from_pos(text, pos)
            .expect("Python's re has no backtracking limit")
        else {
            break;
        };
        let (start, end) = span(&captures);
        pos = end;
        if start == end {
            pos += text[end..].chars().next().map_or(1, char::len_utf8);
        }
        found.push(captures);
    }
    found
}

fn search(regex: &Regex, text: &str) -> bool {
    regex
        .is_match(text)
        .expect("Python's re has no backtracking limit")
}

/// The end of a `re.match` on `text`, if it matches.
fn match_end(regex: &Regex, text: &str) -> Option<usize> {
    regex
        .find(text)
        .expect("Python's re has no backtracking limit")
        .map(|found| found.end())
}

/// `re.split(regex, text)[-1]`.
fn last_split<'t>(regex: &Regex, text: &'t str) -> &'t str {
    let end = finditer(regex, text)
        .last()
        .map_or(0, |found| found.get(0).expect("group 0 is the match").end());
    &text[end..]
}

fn span(captures: &Captures<'_, str>) -> (usize, usize) {
    let whole = captures.get(0).expect("group 0 is the match");
    (whole.start(), whole.end())
}

fn lstrip(text: &str) -> &str {
    text.trim_start_matches(py::is_space)
}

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

/// Visible letters without hidden characters or combining marks: NFKD, then
/// whitespace as a space and dashes as a hyphen.
pub fn comparable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut keep = |c: char| {
        if (py::is_printable(c) || py::is_space(c)) && !py::in_table(c as u32, data::MARK) {
            out.push(if py::is_space(c) {
                ' '
            } else if py::in_table(c as u32, data::DASH) {
                '-'
            } else {
                c
            });
        }
    };
    for c in text.chars() {
        let cp = c as u32;
        if (0xAC00..=0xD7A3).contains(&cp) {
            // Hangul syllables decompose by arithmetic, not by table.
            let s = cp - 0xAC00;
            keep(char::from_u32(0x1100 + s / 588).expect("a leading jamo"));
            keep(char::from_u32(0x1161 + s % 588 / 28).expect("a vowel jamo"));
            if !s.is_multiple_of(28) {
                keep(char::from_u32(0x11A7 + s % 28).expect("a trailing jamo"));
            }
        } else {
            match data::NFKD.binary_search_by_key(&cp, |&(key, _)| key) {
                Ok(index) => data::NFKD[index].1.chars().for_each(&mut keep),
                Err(_) => keep(c),
            }
        }
    }
    out
}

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

// --- prose credit grammar, ported verbatim from the shared action -------

const SEP: &str = r"[^\w;|\n]+";
const PRODUCT: &str = r"(?:API|SDK|clients?|integrations?|models?|parsers?|prompts?)";
const DATA_NOUN: &str =
    r"(?:errors?|responses?|requests?|pagination|tokens?|records?|IDs?|JSON|XML|CSV|data)";
const AUTHOR_PREFIX: &str = r"^(?:['’]s)?[\W_]*(?:(?:as|is|was|are|were|who|the|a|an)\s+)*";
const AUTHOR: &str = r"(?:co[- ]?author(?:ed|s)?|author(?:ed|s)?|wrote)";

static TOOL: LazyLock<String> = LazyLock::new(|| {
    format!(
        r"(?<!\w)(?:{ai}|(?:github(?:['’]s)?{SEP})?{VENDOR})(?!\w)(?:{SEP}(?:code|agent|bot|assist|review|codex)(?!\w))*(?:[- ]+[0-9]+(?:\.[0-9]+)*)?(?!\w)",
        ai = *AI_NAME
    )
});
static DESCRIPTOR: LazyLock<String> =
    LazyLock::new(|| format!(r"(?:(?:the|ai|assistant|agent|bot|and|by|with|via|using){SEP})*"));
static NAME_END: LazyLock<String> = LazyLock::new(|| {
    format!(r"(?!(?:['’]s)?(?:\s+|-)(?:{PRODUCT}|pagination|deletion|support)\b)")
});
static HANDLING: LazyLock<String> = LazyLock::new(|| {
    concat!(
        r"\b(?:add(?:s|ed|ing)?|updat(?:e|es|ed|ing)|fix(?:es|ed|ing)?|handl(?:e|es|ed|ing)|",
        r"pars(?:e|es|ed|ing)|validat(?:e|es|ed|ing)|reject(?:s|ed|ing)?|block(?:s|ed|ing)?|",
        r"detect(?:s|ed|ing)?|filter(?:s|ed|ing)?|remov(?:e|es|ed|ing)|ignor(?:e|es|ed|ing)|",
        r"test(?:s|ed|ing)?|prevent(?:s|ed|ing)?|support(?:s|ed|ing)?|enabl(?:e|es|ed|ing))\b\s*[:\-]?\s*(?:(?!\s+-\s)[^.!?,:;|\n])*$"
    )
    .to_string()
});

struct Prose {
    title_credit: Regex,
    reverse_credit: Regex,
    coauthors: Regex,
    credit_relation: Regex,
    technical: Regex,
    handling_match: Regex,
    handling_search: Regex,
    handling_starts: Regex,
    output_phrase: Regex,
    author_statement: Regex,
    qualifier: Regex,
    product_words: Regex,
    byline: Regex,
    tool: Regex,
    tool_name: Regex,
    task_split: Regex,
    credit_prefix: Regex,
    policy_object: Regex,
    data_verb: Regex,
    data_object: Regex,
    feature: Regex,
    pronoun: Regex,
    product: Regex,
    clause_split: Regex,
    together: Regex,
}

static PROSE: LazyLock<Prose> = LazyLock::new(|| {
    let (tool, descriptor, cv) = (&*TOOL, &*DESCRIPTOR, CREDIT_VERB);
    Prose {
        title_credit: compile(
            &format!(r"(?<!\w){cv}{SEP}(?:by|with|via|using){SEP}{descriptor}{tool}"),
            true,
        ),
        reverse_credit: compile(&format!(r"{tool}{SEP}{cv}(?!\w)"), true),
        coauthors: compile(&format!(r"\bco[-_ ]?authored{SEP}by{SEP}"), true),
        credit_relation: compile(
            &format!(r"(?<!\w){cv}{SEP}(?:by|with|via|using){SEP}"),
            true,
        ),
        technical: compile(
            &format!(
                r"\bimplemented{SEP}(?:with|via|using){SEP}{descriptor}(?:cursor[- ]+(?:based[- ]+)?pagination|cascade[- ]+deletion|{tool}(?:['’]s)?(?:\s+|-){PRODUCT})\b|\b{DATA_NOUN}{SEP}generated{SEP}by{SEP}{descriptor}{tool}(?:['’]s)?(?:\s+|-){PRODUCT}\b"
            ),
            true,
        ),
        handling_match: compile_match(&HANDLING, true),
        handling_search: compile(&HANDLING, true),
        handling_starts: compile(&format!(r"(?=({}))", *HANDLING), true),
        output_phrase: compile_full(
            &format!(r"{tool}\s*[-:]\s*{cv}(?!\w)|{tool}{SEP}(?:code{SEP})?review{SEP}implemented"),
            true,
        ),
        author_statement: compile_match(&format!(r"{AUTHOR_PREFIX}{AUTHOR}\b"), true),
        qualifier: compile_match(
            &format!(r"{AUTHOR_PREFIX}(?:{AUTHOR}|assistance|help)\b"),
            true,
        ),
        product_words: compile(r"\b(?:integration|support|pars(?:e|es|ed|ing))\b", true),
        byline: compile(
            &format!(
                r"\b(?P<relation>by|with|via|using|and){SEP}{descriptor}{tool}{}",
                *NAME_END
            ),
            true,
        ),
        tool: compile(tool, true),
        tool_name: compile(&format!("{tool}{}", *NAME_END), true),
        task_split: compile(r"\s+-\s+|[;|,\n]|\band\b", true),
        credit_prefix: compile(r"\b(?:support|assistance|help)\s+from\s*$", true),
        policy_object: compile_match(
            &format!(
                r"{SEP}(?:commits?|PRs?|pull requests?|credits?|attributions?|authorship|trailers?|identities|contributors?)\b"
            ),
            true,
        ),
        data_verb: compile(r"\b(?:generated|created|produced)$", true),
        data_object: compile_match(&format!(r"{SEP}(?:API\s+)?{DATA_NOUN}\b"), true),
        feature: compile(r"\breview\s+implemented$", true),
        pronoun: compile_match(r"\s+(?:this|the|these|those|it|them|our|my)\b", true),
        product: compile_match(
            &format!(r"(?:['’]s)?(?:(?:\s+|-)(?:{PRODUCT}|pagination|deletion)\b)+"),
            true,
        ),
        clause_split: compile(r"\.(?=\s|$)|[,;|\n]", false),
        together: compile(r"\b(?:together|alongside)\s*$", true),
    }
});

const POLICY_ACTIONS: [&str; 9] = [
    "reject", "block", "detect", "filter", "remov", "ignor", "test", "validat", "prevent",
];

/// A span from `technical` or, when `reverse` is set, from `reverse_credit`.
struct Object {
    start: usize,
    end: usize,
    reverse: bool,
}

fn inside(objects: &[Object], (start, end): (usize, usize)) -> bool {
    objects
        .iter()
        .any(|obj| obj.start <= start && end <= obj.end)
}

/// Whether the text carries prose authorship credit. The action lists each
/// finding; the hook only asks whether there is one, so this stops at the first.
fn prose_credit(text: &str) -> bool {
    let p = &*PROSE;
    let text = comparable(text).replace('_', " ");
    let text = text.as_str();
    // Classify each match in the original text; removing words can join clauses.
    let mut objects: Vec<Object> = finditer(&p.technical, text)
        .iter()
        .map(|found| {
            let (start, end) = span(found);
            Object {
                start,
                end,
                reverse: false,
            }
        })
        .collect();
    if finditer(&p.title_credit, text)
        .iter()
        .any(|found| !inside(&objects, span(found)))
    {
        return true;
    }
    let relations = finditer(&p.coauthors, text)
        .into_iter()
        .chain(finditer(&p.credit_relation, text));
    for found in relations {
        let (start, end) = span(&found);
        if inside(&objects, (start, end)) {
            continue;
        }
        // Read names in place so punctuation inside a decoration cannot split one.
        let tail = &text[end..];
        for name in finditer(&p.tool_name, tail) {
            let (name_start, name_end) = span(&name);
            let local = lstrip(last_split(&p.task_split, &tail[..name_start]));
            let task = match_end(&p.handling_match, local).is_some();
            let credit_prefix = search(&p.credit_prefix, local);
            if task && !credit_prefix && match_end(&p.qualifier, &tail[name_end..]).is_none() {
                continue;
            }
            return true;
        }
    }
    for found in finditer(&p.reverse_credit, text) {
        let (start, end) = span(&found);
        let whole = &text[start..end];
        let after = &text[end..];
        let action = finditer(&p.handling_starts, &text[..start])
            .last()
            .map(|starts| starts.get(1).expect("the lookahead captures").as_str());
        let policy_action = action.is_some_and(|action| {
            let action = py::casefold(action);
            POLICY_ACTIONS.iter().any(|verb| action.starts_with(verb))
                && match_end(&p.policy_object, after).is_some()
        });
        let data_output = search(&p.data_verb, whole) && match_end(&p.data_object, after).is_some();
        let feature = search(&p.feature, whole);
        let output = match_end(&p.output_phrase, whole).is_some();
        if action.is_some()
            && (policy_action || (output && (data_output || feature)))
            && match_end(&p.pronoun, after).is_none()
        {
            objects.push(Object {
                start,
                end,
                reverse: true,
            });
            continue;
        }
        return true;
    }
    for name in finditer(&p.tool, text) {
        let (start, end) = span(&name);
        if objects
            .iter()
            .any(|obj| obj.reverse && obj.start <= start && end <= obj.end)
        {
            continue;
        }
        let mut suffix = &text[end..];
        if let Some(product) = match_end(&p.product, suffix) {
            suffix = &suffix[product..];
        }
        if match_end(&p.author_statement, suffix).is_some() {
            return true;
        }
    }
    for found in finditer(&p.byline, text) {
        let (start, end) = span(&found);
        if inside(&objects, (start, end)) {
            continue;
        }
        let earlier = objects.iter().filter(|obj| obj.end <= start);
        let any_earlier = earlier.clone().next().is_some();
        let from = earlier.map(|obj| obj.end).max().unwrap_or(0);
        let prefix = &text[from..start];
        let local = last_split(&p.clause_split, prefix);
        let relation = py::casefold(found.name("relation").expect("a relation").as_str());
        // Explicit author wording takes priority over a product task.
        let explicit = relation == "by"
            || match_end(&p.qualifier, &text[end..]).is_some()
            || search(&p.together, local);
        let same_clause = any_earlier && !search(&p.clause_split, prefix);
        let mut context = same_clause || search(&p.credit_relation, local);
        if relation != "and" {
            context = context || any_earlier || search(&p.handling_search, local);
        }
        if explicit || (context && !search(&p.product_words, local)) {
            return true;
        }
    }
    // ponytail: explicit credit grammar; ambiguous prose still needs review.
    // Add a pattern for any attribution wording found to slip past.
    false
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
