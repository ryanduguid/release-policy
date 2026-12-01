// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! The prose credit grammar of the shared action.

use super::pattern::{
    comparable, compile, compile_full, compile_match, finditer, for_matching, last_split, lstrip,
    match_end, search, span,
};
use super::{AI_NAME, CREDIT_VERB, VENDOR};
use crate::py;
use fancy_regex::Regex;
use std::sync::LazyLock;

// --- prose credit grammar, ported verbatim from the shared action -------

const SEP: &str = r"[^\w;|\n]+";
const PRODUCT: &str = r"(?:API|SDK|clients?|integrations?|models?|parsers?|prompts?)";
const DATA_NOUN: &str =
    r"(?:errors?|responses?|requests?|pagination|tokens?|records?|IDs?|JSON|XML|CSV|data)";
const AUTHOR_PREFIX: &str = r"^(?:['’]s)?[\W_]*(?:(?:as|is|was|are|were|who|the|a|an)\s+)*";
const AUTHOR: &str = r"(?:co[- ]?author(?:ed|s)?|author(?:ed|s)?|wrote)";

/// The shared action's pattern plus `(?=\w)`, which changes no match: every
/// name starts with an ASCII letter, which `\w` matches in either case mode.
/// fancy-regex has no prefilter, so without it each position after a non-word
/// character tried every name, and a line of 3,000 comment markers (3,001
/// readings) took 3 times as long as the hook.
static TOOL: LazyLock<String> = LazyLock::new(|| {
    format!(
        r"(?<!\w)(?=\w)(?:{ai}|(?:github(?:['’]s)?{SEP})?{VENDOR})(?!\w)(?:{SEP}(?:code|agent|bot|assist|review|codex)(?!\w))*(?:[- ]+[0-9]+(?:\.[0-9]+)*)?(?!\w)",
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
static TECHNICAL: LazyLock<String> = LazyLock::new(|| {
    let (tool, descriptor) = (&*TOOL, &*DESCRIPTOR);
    format!(
        r"\bimplemented{SEP}(?:with|via|using){SEP}{descriptor}(?:cursor[- ]+(?:based[- ]+)?pagination|cascade[- ]+deletion|{tool}(?:['’]s)?(?:\s+|-){PRODUCT})\b|\b{DATA_NOUN}{SEP}generated{SEP}by{SEP}{descriptor}{tool}(?:['’]s)?(?:\s+|-){PRODUCT}\b"
    )
});
static OUTPUT_PHRASE: LazyLock<String> = LazyLock::new(|| {
    let (tool, cv) = (&*TOOL, CREDIT_VERB);
    format!(r"{tool}\s*[-:]\s*{cv}(?!\w)|{tool}{SEP}(?:code{SEP})?review{SEP}implemented")
});
static BYLINE: LazyLock<String> = LazyLock::new(|| {
    let (tool, descriptor, end) = (&*TOOL, &*DESCRIPTOR, &*NAME_END);
    format!(r"\b(?P<relation>by|with|via|using|and){SEP}{descriptor}{tool}{end}")
});

pub(super) struct Prose {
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

static PROSE: LazyLock<Prose> = LazyLock::new(build);

/// Every prose pattern, compiled.
pub(super) fn build() -> Prose {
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
        technical: compile(&TECHNICAL, true),
        handling_match: compile_match(&HANDLING, true),
        handling_search: compile(&HANDLING, true),
        handling_starts: compile(&format!(r"(?=({}))", *HANDLING), true),
        output_phrase: compile_full(&OUTPUT_PHRASE, true),
        author_statement: compile_match(&format!(r"{AUTHOR_PREFIX}{AUTHOR}\b"), true),
        qualifier: compile_match(
            &format!(r"{AUTHOR_PREFIX}(?:{AUTHOR}|assistance|help)\b"),
            true,
        ),
        product_words: compile(r"\b(?:integration|support|pars(?:e|es|ed|ing))\b", true),
        byline: compile(&BYLINE, true),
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
}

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
/// finding; the hook only asks whether there is one, so this stops at the
/// first. The passes run in the action's order: each later one sees the
/// spans the earlier ones excused.
pub(super) fn prose_credit(text: &str) -> bool {
    let p = &*PROSE;
    let text = for_matching(&comparable(text).replace('_', " "));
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
    title_or_relation_credit(p, text, &objects)
        || reverse_credit(p, text, &mut objects)
        || author_statement(p, text, &objects)
        || trailing_credit(p, text, &objects)
    // ponytail: explicit credit grammar; ambiguous prose still needs review.
    // Add a pattern for any attribution wording found to slip past.
}

/// A credit verb with its relation before a tool, unless the tool is the
/// object of a task ("fixed by handling Claude errors").
fn title_or_relation_credit(p: &Prose, text: &str, objects: &[Object]) -> bool {
    if finditer(&p.title_credit, text)
        .iter()
        .any(|found| !inside(objects, span(found)))
    {
        return true;
    }
    let relations = finditer(&p.coauthors, text)
        .into_iter()
        .chain(finditer(&p.credit_relation, text));
    for found in relations {
        let (start, end) = span(&found);
        if inside(objects, (start, end)) {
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
    false
}

/// A tool before a credit verb, unless a policy or product task frames it;
/// each excused span joins `objects`.
fn reverse_credit(p: &Prose, text: &str, objects: &mut Vec<Object>) -> bool {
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
    false
}

/// A tool followed by author wording ("Claude Code wrote this").
fn author_statement(p: &Prose, text: &str, objects: &[Object]) -> bool {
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
    false
}

/// A trailing "by", "with" or "and" before a tool, read in its clause.
fn trailing_credit(p: &Prose, text: &str, objects: &[Object]) -> bool {
    for found in finditer(&p.byline, text) {
        let (start, end) = span(&found);
        if inside(objects, (start, end)) {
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
    false
}
