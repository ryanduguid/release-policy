// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Release-family canary pins and live successful-run evidence.
//! Ported from tests/test_canaries.py and tests/test_canaries_refusals.py.
mod support;

use jiff::Timestamp;
use release_policy::check_canaries::{
    self as cc, Canary, CheckResult, Failure, GitHubError, Live, LiveError,
};
use release_policy::pyjson::{self, Json};
use serde_json::{Value, json};
use support::{FakeGh, rule};

const SHA: &str = "1111111111111111111111111111111111111111";
const OLDER_SHA: &str = "2222222222222222222222222222222222222222";
const HEAD: &str = "3333333333333333333333333333333333333333";
const RECORDED: &str = "2026-08-27T00:00:00Z";

fn before_expiry() -> Timestamp {
    "2026-11-25T00:00:00Z".parse().unwrap()
}

fn after_expiry() -> Timestamp {
    "2026-11-27T00:00:00Z".parse().unwrap()
}

fn policy_workflow(family: &str) -> String {
    if family == "verify" {
        "verify-skills.yml".into()
    } else {
        format!("release-{family}.yml")
    }
}

fn pin(family: &str) -> String {
    format!(
        "uses: ryanduguid/release-policy/.github/workflows/{}@{SHA}\n",
        policy_workflow(family)
    )
}

fn manifest_with(
    current: &str,
    evidence: &str,
    family: &str,
    reference: &str,
    fields: Value,
) -> Value {
    let mut entry = json!({
        "family": family,
        "repository": "ryanduguid/example",
        "workflow_path": ".github/workflows/release.yml",
        "policy_workflow": format!(".github/workflows/{}", policy_workflow(family)),
        "current_policy_sha": current,
        "evidence": {"run_id": 123, "head_sha": HEAD, "ref": reference, "policy_sha": evidence, "started_at": RECORDED},
    });
    for (key, value) in fields.as_object().unwrap() {
        entry[key] = value.clone();
    }
    json!({"schema": 1, "families": [entry]})
}

fn manifest(family: &str, reference: &str, fields: Value) -> Value {
    manifest_with(SHA, SHA, family, reference, fields)
}

fn python() -> Value {
    manifest("python", "v1.2.3", json!({}))
}

fn run_payload(policy_sha: &str, run_id: i64, family: &str, reference: Value) -> Value {
    json!({
        "id": run_id,
        "conclusion": "success",
        "event": "push",
        "head_branch": reference,
        "head_sha": HEAD,
        "path": ".github/workflows/release.yml",
        "run_started_at": RECORDED,
        "referenced_workflows": [{
            "path": format!("ryanduguid/release-policy/.github/workflows/{}@{policy_sha}", policy_workflow(family)),
            "sha": policy_sha,
        }],
    })
}

fn run(reference: &str) -> Value {
    run_payload(SHA, 123, "python", json!(reference))
}

fn to_json(value: &Value) -> Json {
    pyjson::loads(&value.to_string()).unwrap()
}

fn parse(document: &Value) -> Result<Vec<Canary>, String> {
    cc::parse_manifest(&to_json(document))
}

/// A GitHub answer: a document, or a failed read with its HTTP status.
enum Reply {
    Body(Value),
    Fail(&'static str, Option<u16>),
}

fn body(value: Value) -> Reply {
    Reply::Body(value)
}

type Verifier = Box<dyn FnMut(&Canary) -> Result<(), String>>;

struct Fake<F: FnMut(&str) -> Reply> {
    json: F,
    pin: String,
    verifier: Option<Verifier>,
    requests: Vec<String>,
}

impl<F: FnMut(&str) -> Reply> Live for Fake<F> {
    fn fetch_json(&mut self, endpoint: &str) -> Result<Json, LiveError> {
        self.requests.push(endpoint.into());
        match (self.json)(endpoint) {
            Reply::Body(value) => Ok(to_json(&value)),
            Reply::Fail(message, status) => Err(LiveError::GitHub(GitHubError {
                message: message.into(),
                status,
            })),
        }
    }
    fn fetch_text(&mut self, endpoint: &str) -> Result<String, LiveError> {
        self.requests.push(endpoint.into());
        Ok(self.pin.clone())
    }
    fn verify_provenance(&mut self, canary: &Canary) -> Result<(), Failure> {
        (self.verifier.as_mut().unwrap())(canary).map_err(Failure::Runtime)
    }
}

fn audit_with(
    document: &Value,
    json: impl FnMut(&str) -> Reply,
    pin: &str,
    verifier: Option<Verifier>,
    now: Timestamp,
) -> CheckResult {
    let canaries = parse(document).unwrap();
    let release_evidence = verifier.is_some();
    let mut json = json;
    let mut fake = Fake {
        json: move |endpoint: &str| {
            if endpoint.contains("/rulesets?") {
                body(json!([{"id": 7, "enforcement": "active"}]))
            } else if endpoint.contains("/rulesets/") {
                body(ruleset(json!({"include": ["~ALL"], "exclude": []})))
            } else {
                json(endpoint)
            }
        },
        pin: pin.into(),
        verifier,
        requests: Vec::new(),
    };
    cc::check_live(&canaries, &mut fake, release_evidence, now).unwrap()
}

/// An active tag ruleset blocking update and deletion for these ref conditions.
fn ruleset(ref_name: Value) -> Value {
    json!({"id": 7, "target": "tag", "enforcement": "active",
           "conditions": {"ref_name": ref_name},
           "rules": [{"type": "update"}, {"type": "deletion"}], "bypass_actors": []})
}

/// The tag ruleset errors of a release-evidence audit, with the rulesets answered by `json`.
fn ruleset_errors(document: &Value, json: impl FnMut(&str) -> Reply) -> Vec<String> {
    let mut fake = Fake {
        json,
        pin: pin("python"),
        verifier: accept(),
        requests: Vec::new(),
    };
    cc::check_live(&parse(document).unwrap(), &mut fake, true, before_expiry())
        .unwrap()
        .errors
        .into_iter()
        .filter(|error| error.contains("tag ruleset"))
        .collect()
}

/// Answer the listing with one active ruleset, and its read with `detail`.
fn one_ruleset(detail: Value) -> impl FnMut(&str) -> Reply {
    let mut other = standard("identical", run("v1.2.3"), vec![run("v1.2.3")]);
    move |endpoint| {
        if endpoint.contains("/rulesets?") {
            body(json!([{"id": 7, "enforcement": "active"}]))
        } else if endpoint.ends_with("/rulesets/7") {
            body(detail.clone())
        } else {
            other(endpoint)
        }
    }
}

const NO_RULESET: &str = "python (ryanduguid/example): no recognised active tag ruleset without bypass actors blocks update and deletion of refs/tags/v*";

#[test]
fn visible_bypass_actors_fail_and_an_unseen_list_is_only_a_notice() {
    let good = || ruleset(json!({"include": ["refs/tags/v*"], "exclude": []}));
    for actors in [
        json!([{"actor_id": 5, "bypass_mode": "always"}]),
        json!("unexpected"),
    ] {
        let mut detail = good();
        detail["bypass_actors"] = actors;
        assert_eq!(ruleset_errors(&python(), one_ruleset(detail)), [NO_RULESET]);
    }
    let notices = |detail: Value| {
        let mut fake = Fake {
            json: one_ruleset(detail),
            pin: pin("python"),
            verifier: accept(),
            requests: Vec::new(),
        };
        let result =
            cc::check_live(&parse(&python()).unwrap(), &mut fake, true, before_expiry()).unwrap();
        assert!(!has(&result.errors, "tag ruleset"), "{:?}", result.errors);
        result
            .notices
            .into_iter()
            .filter(|notice| notice.contains("bypass"))
            .collect::<Vec<_>>()
    };
    assert_eq!(notices(good()), Vec::<String>::new());
    let unseen = "python (ryanduguid/example): this token cannot see the bypass list of tag ruleset 7, so its bypass actors were not checked";
    let mut null = good();
    null["bypass_actors"] = Value::Null;
    assert_eq!(notices(null), [unseen]);
    let mut hidden = good();
    hidden.as_object_mut().unwrap().remove("bypass_actors");
    assert_eq!(notices(hidden), [unseen]);
}

#[test]
fn a_ruleset_blocking_update_and_deletion_of_version_tags_passes() {
    for include in ["refs/tags/v*", "~ALL"] {
        let detail = ruleset(json!({"include": [include], "exclude": []}));
        assert_eq!(
            ruleset_errors(&python(), one_ruleset(detail)),
            Vec::<String>::new()
        );
    }
    // Rule types beside update and deletion do not matter.
    let mut extra = ruleset(json!({"include": ["refs/tags/v*"], "exclude": []}));
    extra["rules"] = json!([{"type": "update"}, {"type": "deletion"}, {"type": "creation"}]);
    assert_eq!(
        ruleset_errors(&python(), one_ruleset(extra)),
        Vec::<String>::new()
    );
}

#[test]
fn a_namespaced_family_needs_its_own_namespace_covered() {
    let document = manifest("python", "tool/v1.2.3", json!({"tag_prefix": "tool"}));
    let root_only = ruleset(json!({"include": ["refs/tags/v*"], "exclude": []}));
    assert_eq!(
        ruleset_errors(&document, one_ruleset(root_only)),
        [
            "python (ryanduguid/example): no recognised active tag ruleset without bypass actors blocks update and deletion of refs/tags/tool/v*"
        ]
    );
    let covered = ruleset(json!({"include": ["refs/tags/tool/v*"], "exclude": []}));
    assert_eq!(
        ruleset_errors(&document, one_ruleset(covered)),
        Vec::<String>::new()
    );
}

#[test]
fn a_ruleset_that_does_not_protect_the_tags_fails() {
    let good = || ruleset(json!({"include": ["refs/tags/v*"], "exclude": []}));
    let with = |key: &str, value: Value| {
        let mut detail = good();
        detail[key] = value;
        detail
    };
    let ref_name = |value: Value| json!({"ref_name": value});
    for detail in [
        with("enforcement", json!("disabled")),
        with("enforcement", json!("evaluate")),
        with("target", json!("branch")),
        with("rules", json!([{"type": "deletion"}])),
        with("rules", json!([{"type": "update"}])),
        with("rules", Value::Null),
        with("conditions", Value::Null),
        with(
            "conditions",
            ref_name(json!({"include": ["refs/tags/*"], "exclude": []})),
        ),
        with(
            "conditions",
            ref_name(json!({"include": ["~ALL"], "exclude": ["refs/tags/v0*"]})),
        ),
        with("conditions", ref_name(json!({"include": ["~ALL"]}))),
        with("conditions", ref_name(json!({"exclude": []}))),
    ] {
        assert_eq!(
            ruleset_errors(&python(), one_ruleset(detail.clone())),
            [NO_RULESET],
            "{detail}"
        );
    }
    // No ruleset, and one the listing does not call active.
    for listed in [
        json!([]),
        json!([null, {"id": 7, "enforcement": "disabled"}]),
    ] {
        let mut other = standard("identical", run("v1.2.3"), vec![run("v1.2.3")]);
        let errors = ruleset_errors(&python(), move |endpoint| {
            if endpoint.contains("/rulesets?") {
                body(listed.clone())
            } else {
                other(endpoint)
            }
        });
        assert_eq!(errors, [NO_RULESET]);
    }
    // The listing decides what counts as active: a ruleset it calls
    // `evaluate` is refused even when its detail would protect the tags.
    assert_eq!(
        ruleset_errors(
            &python(),
            rulesets(json!([{"id": 7, "enforcement": "evaluate"}]), [good()])
        ),
        [NO_RULESET]
    );
    // A later active ruleset can satisfy the check after an earlier one does not.
    assert_eq!(
        ruleset_errors(
            &python(),
            rulesets(
                json!([{"id": 7, "enforcement": "active"}, {"id": 8, "enforcement": "active"}]),
                [with("rules", json!([])), good()]
            )
        ),
        Vec::<String>::new()
    );
}

/// Answer the listing with `listed`, and the read of ruleset 7, 8 and so on
/// with each of `details` in turn.
fn rulesets<const N: usize>(listed: Value, details: [Value; N]) -> impl FnMut(&str) -> Reply {
    let mut other = standard("identical", run("v1.2.3"), vec![run("v1.2.3")]);
    move |endpoint| {
        if endpoint.contains("/rulesets?") {
            return body(listed.clone());
        }
        for (id, detail) in (7..).zip(&details) {
            if endpoint.ends_with(&format!("/rulesets/{id}")) {
                return body(detail.clone());
            }
        }
        other(endpoint)
    }
}

#[test]
fn unreadable_rulesets_fail_and_never_pass() {
    let denied = "python (ryanduguid/example): could not read tag rulesets: forbidden";
    let mut other = standard("identical", run("v1.2.3"), vec![run("v1.2.3")]);
    let listing_denied = ruleset_errors(&python(), move |endpoint| {
        if endpoint.contains("/rulesets") {
            Reply::Fail("forbidden", Some(403))
        } else {
            other(endpoint)
        }
    });
    assert_eq!(listing_denied, [denied]);
    let mut other = standard("identical", run("v1.2.3"), vec![run("v1.2.3")]);
    let detail_denied = ruleset_errors(&python(), move |endpoint| {
        if endpoint.contains("/rulesets?") {
            body(json!([{"id": 7, "enforcement": "active"}]))
        } else if endpoint.contains("/rulesets/") {
            Reply::Fail("forbidden", Some(403))
        } else {
            other(endpoint)
        }
    });
    assert_eq!(detail_denied, [denied]);
    let mut other = standard("identical", run("v1.2.3"), vec![run("v1.2.3")]);
    let not_a_list = ruleset_errors(&python(), move |endpoint| {
        if endpoint.contains("/rulesets?") {
            body(json!({}))
        } else {
            other(endpoint)
        }
    });
    assert_eq!(
        not_a_list,
        ["python (ryanduguid/example): tag ruleset listing is not a list"]
    );
    // An active ruleset whose detail reads as null protects nothing.
    assert_eq!(
        ruleset_errors(&python(), one_ruleset(Value::Null)),
        [NO_RULESET]
    );
}

/// `check_live` with no verifier, at the default clock of the earlier tests.
fn live(document: &Value, json: impl FnMut(&str) -> Reply, pin: &str) -> CheckResult {
    audit_with(document, json, pin, None, Timestamp::now())
}

fn accept() -> Option<Verifier> {
    Some(Box::new(|_| Ok(())))
}

fn has(errors: &[String], fragment: &str) -> bool {
    errors.iter().any(|e| e.contains(fragment))
}

/// A listing of successes, newest first as the tests give them.
fn listing(runs: Vec<Value>) -> Reply {
    body(json!({"workflow_runs": runs}))
}

/// The usual fetcher: compare `status`, the evidence run, then `runs`.
fn standard(status: &'static str, evidence: Value, runs: Vec<Value>) -> impl FnMut(&str) -> Reply {
    move |endpoint| {
        if endpoint.contains("/compare/") {
            body(json!({"status": status}))
        } else if endpoint.ends_with("/actions/runs/123") {
            body(evidence.clone())
        } else {
            listing(runs.clone())
        }
    }
}

#[test]
fn the_live_audit_reads_rulesets_only_for_release_families_with_evidence() {
    let audit = |family: &str, verifier: Option<Verifier>| {
        let reference = if family == "verify" { "main" } else { "v1.2.3" };
        let evidence = run_payload(SHA, 123, family, json!(reference));
        let release_evidence = verifier.is_some();
        let mut fake = Fake {
            json: move |endpoint: &str| {
                if endpoint.contains("/rulesets") {
                    body(json!([]))
                } else if endpoint.contains("/compare/") {
                    body(json!({"status": "behind"}))
                } else if endpoint.contains("/releases?") {
                    body(json!([release(reference, "2026-08-27T00:05:00Z", false)]))
                } else if endpoint.contains("/workflows/") {
                    listing(vec![evidence.clone()])
                } else {
                    body(evidence.clone())
                }
            },
            pin: pin(family),
            verifier,
            requests: Vec::new(),
        };
        let document = manifest(family, reference, json!({}));
        let result = cc::check_live(
            &parse(&document).unwrap(),
            &mut fake,
            release_evidence,
            before_expiry(),
        )
        .unwrap();
        assert_eq!(
            fake.requests
                .iter()
                .any(|endpoint| endpoint.contains("/rulesets")),
            family != "verify" && release_evidence,
            "{family}: {:?}",
            fake.requests
        );
        result
            .errors
            .iter()
            .filter(|error| error.contains("tag ruleset"))
            .count()
    };
    assert_eq!(audit("python", accept()), 1);
    assert_eq!(audit("python", None), 0);
    assert_eq!(audit("verify", accept()), 0);
}

// CanaryManifestTests

#[test]
fn ci_live_audit_runs_on_schedule_or_explicit_manual_selection() {
    let workflow = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows/ci.yml"),
    )
    .unwrap();
    for expected in [
        "schedule:",
        "workflow_dispatch:",
        "live-canary-audit:\n        description: Audit current consumer pins and live release evidence\n        type: boolean\n        default: false",
        "run: target/debug/release-policy check-canaries\n",
        "!cancelled() &&\n      (github.event_name == 'schedule' ||\n      (github.event_name == 'workflow_dispatch' && inputs.live-canary-audit))\n",
        "\"$rp\" check-canaries --live --require-current-evidence \"${refresh[@]}\" \\\n",
    ] {
        assert!(workflow.contains(expected), "ci.yml lacks {expected:?}");
    }
    let group = workflow
        .lines()
        .find_map(|line| line.trim().strip_prefix("group: "))
        .unwrap();
    let groups: std::collections::BTreeSet<String> = ["schedule", "push", "workflow_dispatch"]
        .iter()
        .map(|event| {
            group
                .replace("${{ github.workflow }}", "CI")
                .replace(
                    "${{ github.event_name == 'pull_request' && github.ref || github.sha }}",
                    &"0".repeat(40),
                )
                .replace("${{ github.event_name }}", event)
        })
        .collect();
    assert_eq!(
        groups.len(),
        3,
        "live audit must not share a cancellation group"
    );
}

#[test]
fn root_tags_remain_valid_with_an_omitted_or_empty_prefix() {
    for family in ["archive", "binary", "python", "skills", "verify"] {
        let reference = if family == "verify" { "main" } else { "v1.2.3" };
        for fields in [json!({}), json!({"tag_prefix": ""})] {
            let parsed = parse(&manifest(family, reference, fields)).unwrap();
            assert_eq!(parsed[0].tag_prefix, "");
            assert_eq!(parsed[0].evidence.reference, reference);
        }
    }
}

#[test]
fn accepts_explicit_namespaces_for_archive_and_python() {
    for family in ["archive", "python"] {
        for reference in ["example-tool/v0.0.0", "example-tool/v1.2.3"] {
            let parsed = parse(&manifest(
                family,
                reference,
                json!({"tag_prefix": "example-tool"}),
            ))
            .unwrap();
            assert_eq!(parsed[0].tag_prefix, "example-tool");
            assert_eq!(parsed[0].evidence.reference, reference);
        }
    }
}

#[test]
fn rejects_malformed_prefixes_and_unsupported_families() {
    for prefix in [
        Value::Null,
        json!(false),
        json!(42),
        json!([]),
        json!({}),
        json!(" "),
        json!("../tool"),
        json!("./tool"),
        json!("foo/bar"),
        json!("foo\\bar"),
        json!("/foo"),
        json!("foo/"),
        json!("Foo"),
        json!("foo_bar"),
        json!("foo.bar"),
        json!("-foo"),
        json!("foo-"),
        json!("foo--bar"),
        json!("foo\n"),
    ] {
        let error = parse(&manifest(
            "python",
            "example-tool/v1.2.3",
            json!({"tag_prefix": prefix}),
        ))
        .unwrap_err();
        assert!(error.contains("tag_prefix"), "{prefix}: {error}");
    }
    for family in ["skills", "verify"] {
        let error = parse(&manifest(
            family,
            "main",
            json!({"tag_prefix": "example-tool"}),
        ))
        .unwrap_err();
        assert!(error.contains("tag_prefix"), "{family}: {error}");
    }
}

#[test]
fn rejects_tags_outside_the_opted_in_namespace() {
    for fields in [json!({}), json!({"tag_prefix": ""})] {
        let error = parse(&manifest("python", "example-tool/v1.2.3", fields)).unwrap_err();
        assert!(error.contains("canonical version tag"));
    }
    for reference in [
        "v1.2.3",
        "other-tool/v1.2.3",
        "example-tool-extra/v1.2.3",
        "example-tool//v1.2.3",
        "example-tool/../v1.2.3",
        "example-tool/nested/v1.2.3",
        "Example-tool/v1.2.3",
        "example-tool/1.2.3",
        "example-tool/v01.2.3",
        "example-tool/v1.02.3",
        "example-tool/v1.2.03",
        "example-tool/v1.2",
        "example-tool/v1.2.3-rc1",
        "example-tool/v1.2.3+build",
        "example-tool/v1.2.3\n",
        "refs/tags/example-tool/v1.2.3",
    ] {
        let error = parse(&manifest(
            "python",
            reference,
            json!({"tag_prefix": "example-tool"}),
        ))
        .unwrap_err();
        assert!(
            error.contains("canonical version tag"),
            "{reference:?}: {error}"
        );
    }
}

#[test]
fn optional_prefix_does_not_allow_unknown_or_missing_keys() {
    for document in [
        Value::Null,
        json!({"schema": 1}),
        manifest(
            "python",
            "v1.2.3",
            json!({"tag_prefix": "example-tool", "extra": true}),
        ),
        manifest("python", "v1.2.3", json!({"tag_prefixes": "example-tool"})),
        json!({"schema": 1, "families": [{"tag_prefix": "example-tool"}]}),
    ] {
        assert!(
            parse(&document).unwrap_err().contains("must contain"),
            "{document}"
        );
    }
}

#[test]
fn live_namespaced_audit_ignores_unrelated_or_invalid_successes() {
    for family in ["archive", "python"] {
        let recorded = run_payload(SHA, 123, family, json!("example-tool/v1.2.3"));
        let mut failed = run_payload(SHA, 123, family, json!("example-tool/v1.2.4"));
        failed["conclusion"] = json!("failure");
        let mut runs = vec![Value::Null, failed];
        for reference in [
            Value::Null,
            json!(123),
            json!("main"),
            json!("v9.9.9"),
            json!("other-tool/v9.9.9"),
            json!("example-tool/v01.2.3"),
            json!("example-tool/v1.2.3-rc1"),
        ] {
            runs.push(run_payload(SHA, 456, family, reference));
        }
        runs.push(recorded.clone());
        let document = manifest(
            family,
            "example-tool/v1.2.3",
            json!({"tag_prefix": "example-tool"}),
        );
        let result = live(&document, standard("behind", recorded, runs), &pin(family));
        assert_eq!(result.errors, Vec::<String>::new());
        assert_eq!(result.warnings, Vec::<String>::new());
    }
}

#[test]
fn live_namespaced_audit_rejects_stale_missing_or_wrong_evidence() {
    let recorded = run("example-tool/v1.2.3");
    let sibling = run_payload(SHA, 456, "python", json!("other-tool/v1.2.3"));
    let newer = run_payload(SHA, 789, "python", json!("example-tool/v1.2.4"));
    for (evidence, runs, message) in [
        (
            recorded.clone(),
            vec![newer, recorded.clone()],
            "latest successful run",
        ),
        (
            recorded.clone(),
            vec![sibling.clone()],
            "no relevant successful workflow run",
        ),
        (sibling, vec![recorded], "evidence run head_branch"),
    ] {
        let document = manifest(
            "python",
            "example-tool/v1.2.3",
            json!({"tag_prefix": "example-tool"}),
        );
        let result = live(
            &document,
            standard("behind", evidence, runs),
            &pin("python"),
        );
        assert!(
            has(&result.errors, message),
            "{message}: {:?}",
            result.errors
        );
        assert!(result.warnings.is_empty());
    }
}

#[test]
fn live_audit_orders_successes_by_start_time() {
    let recorded = run("v1.2.3");
    let mut older = run_payload(SHA, 100, "python", json!("v1.2.2"));
    older["run_started_at"] = json!("2026-08-01T00:00:00Z");
    let result = live(
        &python(),
        standard("behind", recorded.clone(), vec![older, recorded]),
        &pin("python"),
    );
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.warnings.is_empty());
}

#[test]
fn live_legacy_release_and_verify_select_only_their_expected_refs() {
    for family in ["archive", "binary", "python", "skills", "verify"] {
        let reference = if family == "verify" { "main" } else { "v1.2.3" };
        let recorded = run_payload(SHA, 123, family, json!(reference));
        let runs = vec![
            run_payload(SHA, 456, family, json!("other/v9.9.9")),
            recorded.clone(),
        ];
        let result = live(
            &manifest(family, reference, json!({})),
            standard("identical", recorded, runs),
            &pin(family),
        );
        assert!(result.errors.is_empty(), "{family}: {:?}", result.errors);
        assert!(result.warnings.is_empty());
    }
}

#[test]
fn validates_shape_and_rejects_duplicates_or_bad_sha() {
    let parsed = parse(&python()).unwrap();
    assert_eq!(
        parsed.iter().map(|c| c.family.as_str()).collect::<Vec<_>>(),
        ["python"]
    );
    let mut duplicate = python();
    let entry = duplicate["families"][0].clone();
    duplicate["families"] = json!([entry.clone(), entry]);
    assert!(parse(&duplicate).unwrap_err().contains("duplicate"));
    let invalid = manifest_with("main", SHA, "python", "v1.2.3", json!({}));
    assert!(parse(&invalid).unwrap_err().contains("full lower-case SHA"));
}

#[test]
fn live_check_accepts_current_pin_and_latest_exact_success() {
    let canaries = parse(&python()).unwrap();
    let mut fake = Fake {
        json: |endpoint: &str| {
            if endpoint == format!("repos/ryanduguid/release-policy/compare/main...{SHA}") {
                body(json!({"status": "behind"}))
            } else if endpoint.ends_with("/actions/runs/123") {
                body(run("v1.2.3"))
            } else if endpoint.contains("/actions/workflows/") {
                listing(vec![run("v1.2.3")])
            } else {
                panic!("{endpoint}")
            }
        },
        pin: pin("python"),
        verifier: None,
        requests: Vec::new(),
    };
    let result = cc::check_live(&canaries, &mut fake, false, Timestamp::now()).unwrap();
    assert!(result.errors.is_empty() && result.warnings.is_empty());
    assert_eq!(fake.requests.len(), 4);
}

#[test]
fn detects_stale_current_pin_and_newer_success() {
    let older_pin = format!(
        "uses: ryanduguid/release-policy/.github/workflows/release-python.yml@{OLDER_SHA}\n"
    );
    let runs = vec![
        run_payload(SHA, 456, "python", json!("v1.2.3")),
        run("v1.2.3"),
    ];
    let result = live(
        &python(),
        standard("behind", run("v1.2.3"), runs),
        &older_pin,
    );
    assert!(has(&result.errors, "current pin"));
    assert!(has(&result.errors, "latest successful"));
}

#[test]
fn records_prior_pin_release_evidence_as_an_explicit_warning() {
    let document = manifest_with(SHA, OLDER_SHA, "python", "v1.2.3", json!({}));
    let evidence = run_payload(OLDER_SHA, 123, "python", json!("v1.2.3"));
    let result = live(
        &document,
        standard("behind", evidence.clone(), vec![evidence]),
        &pin("python"),
    );
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(result.warnings.len(), 1);
    assert!(result.warnings[0].contains("current pin lacks release evidence"));
}

#[test]
fn verify_accepts_a_newer_success_running_the_current_pin() {
    let recorded = run_payload(SHA, 123, "verify", json!("main"));
    let newer = run_payload(SHA, 456, "verify", json!("main"));
    let result = live(
        &manifest("verify", "main", json!({})),
        standard("behind", recorded.clone(), vec![newer, recorded]),
        &pin("verify"),
    );
    assert!(
        result.errors.is_empty() && result.warnings.is_empty(),
        "{:?}",
        result.errors
    );
}

#[test]
fn verify_rejects_a_latest_success_on_a_superseded_pin() {
    let recorded = run_payload(SHA, 123, "verify", json!("main"));
    let superseded = run_payload(OLDER_SHA, 456, "verify", json!("main"));
    let result = live(
        &manifest("verify", "main", json!({})),
        standard("behind", recorded.clone(), vec![superseded, recorded]),
        &pin("verify"),
    );
    assert_eq!(result.errors.len(), 1);
    assert!(result.errors[0].contains("used policy pin"));
    assert!(result.warnings.is_empty());
}

#[test]
fn verify_does_not_record_a_release_evidence_warning() {
    let recorded = run_payload(OLDER_SHA, 123, "verify", json!("main"));
    let newer = run_payload(SHA, 456, "verify", json!("main"));
    let document = manifest_with(SHA, OLDER_SHA, "verify", "main", json!({}));
    let result = live(
        &document,
        standard("behind", recorded.clone(), vec![newer, recorded]),
        &pin("verify"),
    );
    assert!(
        result.errors.is_empty() && result.warnings.is_empty(),
        "{:?}",
        result.errors
    );
}

#[test]
fn rejects_a_current_pin_unreachable_from_policy_main() {
    for (compare, message) in [
        (Some(json!({"status": "ahead"})), "compare status 'ahead'"),
        (
            Some(json!({"status": "diverged"})),
            "compare status 'diverged'",
        ),
        (Some(json!({"unexpected": true})), "compare status None"),
        (None, "No commit found"),
    ] {
        let result = live(
            &python(),
            move |endpoint: &str| {
                if endpoint.contains("/compare/") {
                    match &compare {
                        Some(value) => body(value.clone()),
                        None => Reply::Fail("HTTP 404: No commit found", None),
                    }
                } else if endpoint.ends_with("/actions/runs/123") {
                    body(run("v1.2.3"))
                } else {
                    listing(vec![run("v1.2.3")])
                }
            },
            &pin("python"),
        );
        assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
        assert!(result.errors[0].contains("is not reachable from release-policy main"));
        assert!(result.errors[0].contains(message), "{:?}", result.errors);
        assert!(result.warnings.is_empty());
    }
}

#[test]
fn load_rejects_noncanonical_json() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("canaries.json");
    std::fs::write(&path, "{\"families\": [], \"schema\": 1}").unwrap();
    assert!(cc::load_manifest(&path).unwrap_err().contains("canonical"));
}

#[test]
fn live_finds_a_namespaced_run_hidden_behind_a_full_first_page() {
    let recorded = run("example-tool/v1.2.3");
    let irrelevant = (0..100)
        .map(|i| run_payload(SHA, 900 + i, "python", json!("other-tool/v1.0.0")))
        .collect::<Vec<_>>();
    let document = manifest(
        "python",
        "example-tool/v1.2.3",
        json!({"tag_prefix": "example-tool"}),
    );
    let mut pages = [("page=1", irrelevant), ("page=2", vec![recorded.clone()])].into_iter();
    let result = live(
        &document,
        |endpoint: &str| {
            if endpoint.contains("/compare/") {
                body(json!({"status": "behind"}))
            } else if endpoint.ends_with("/actions/runs/123") {
                body(recorded.clone())
            } else {
                let (page, runs) = pages.next().expect("unexpected third page");
                assert!(
                    endpoint.split(['?', '&']).any(|part| part == page),
                    "{endpoint}"
                );
                listing(runs)
            }
        },
        &pin("python"),
    );
    assert_eq!(pages.len(), 0);
    assert!(
        result.errors.is_empty() && result.warnings.is_empty(),
        "{:?}",
        result.errors
    );
}

#[test]
fn live_reports_its_own_condition_when_every_page_is_searched() {
    let page = (0..100)
        .map(|i| run_payload(SHA, 900 + i, "python", json!("other-tool/v1.0.0")))
        .collect::<Vec<_>>();
    let document = manifest(
        "python",
        "example-tool/v1.2.3",
        json!({"tag_prefix": "example-tool"}),
    );
    let result = live(
        &document,
        move |endpoint: &str| {
            if endpoint.contains("/compare/") {
                body(json!({"status": "behind"}))
            } else {
                listing(page.clone())
            }
        },
        &pin("python"),
    );
    assert!(
        has(&result.errors, "pages of successful runs"),
        "{:?}",
        result.errors
    );
    assert!(!has(&result.errors, "no relevant successful workflow run"));
}

// CanaryRetentionTests

fn release(tag: &str, published_at: &str, draft: bool) -> Value {
    json!({"tag_name": tag, "published_at": published_at, "draft": draft})
}

#[derive(Clone)]
struct Expired {
    status: u16,
    releases: Option<Result<Value, &'static str>>,
    listing: Option<Value>,
    details: Vec<(i64, Result<Value, &'static str>)>,
}

impl Default for Expired {
    fn default() -> Self {
        Expired {
            status: 404,
            releases: None,
            listing: None,
            details: Vec::new(),
        }
    }
}

fn expired(spec: Expired) -> impl FnMut(&str) -> Reply {
    move |endpoint| {
        if endpoint.contains("/compare/") {
            return body(json!({"status": "behind"}));
        }
        if endpoint.ends_with("/actions/runs/123") {
            return Reply::Fail("gone", Some(spec.status));
        }
        if endpoint.contains("/releases?") {
            return match &spec.releases {
                None => body(json!([release("v1.2.3", "2026-08-27T00:05:00Z", false)])),
                Some(Ok(value)) => body(value.clone()),
                Some(Err(message)) => Reply::Fail(message, Some(429)),
            };
        }
        if endpoint.contains("/actions/workflows/") {
            return body(spec.listing.clone().unwrap_or(json!({"workflow_runs": []})));
        }
        for (run_id, detail) in &spec.details {
            if endpoint.ends_with(&format!("/actions/runs/{run_id}")) {
                return match detail {
                    Ok(value) => body(value.clone()),
                    Err(message) => Reply::Fail(message, Some(404)),
                };
            }
        }
        panic!("{endpoint}")
    }
}

fn verify_run(run_id: i64, started: &str, policy_sha: &str) -> Value {
    let mut value = run_payload(policy_sha, run_id, "verify", json!("main"));
    value["run_started_at"] = json!(started);
    value
}

fn verify_manifest() -> Value {
    manifest("verify", "main", json!({}))
}

#[test]
fn manifest_requires_a_utc_start_time() {
    let mut document = python();
    document["families"][0]["evidence"]["started_at"] = json!("2026-08-27 00:00");
    assert!(parse(&document).unwrap_err().contains("UTC timestamp"));
}

#[test]
fn a_404_before_retention_ends_is_a_missing_run() {
    let result = audit_with(
        &python(),
        expired(Expired::default()),
        &pin("python"),
        accept(),
        before_expiry(),
    );
    assert!(has(&result.errors, "missing before its retention"));
    assert!(result.notices.is_empty());
}

#[test]
fn a_run_expires_only_once_more_than_91_days_have_passed() {
    // RECORDED is 2026-08-27T00:00:00Z, so 91 days end at 2026-11-26T00:00:00Z.
    for (now, expired_run) in [
        ("2026-11-26T00:00:00Z", false),
        ("2026-11-26T00:00:00.000000001Z", true),
    ] {
        let result = audit_with(
            &python(),
            expired(Expired::default()),
            &pin("python"),
            accept(),
            now.parse().unwrap(),
        );
        assert_eq!(
            has(&result.errors, "missing before its retention"),
            !expired_run,
            "{now}: {:?}",
            result.errors
        );
    }
}

#[test]
fn a_404_for_a_run_started_in_9999_is_a_missing_run() {
    let mut document = python();
    document["families"][0]["evidence"]["started_at"] = json!("9999-12-31T23:59:59Z");
    let result = audit_with(
        &document,
        expired(Expired::default()),
        &pin("python"),
        accept(),
        after_expiry(),
    );
    assert!(has(&result.errors, "missing before its retention"));
}

#[test]
fn start_times_follow_the_gregorian_calendar() {
    let parsed = |value: &str| {
        cc::parse_started_at(value)
            .map(|t| t.to_string())
            .map_err(|f| match f {
                Failure::Runtime(m) | Failure::Unexpected(m) => m,
            })
    };
    for (value, expected) in [
        ("0001-01-01T00:00:00Z", Ok("0001-01-01T00:00:00")),
        ("2000-02-29T00:00:00Z", Ok("2000-02-29T00:00:00")),
        ("9999-12-31T23:59:59Z", Ok("9999-12-31T23:59:59")),
        (
            "1900-02-29T00:00:00Z",
            Err("ValueError: day 29 must be in range 1..28 for month 2 in year 1900"),
        ),
        (
            "2026-04-31T00:00:00Z",
            Err("ValueError: day 31 must be in range 1..30 for month 4 in year 2026"),
        ),
    ] {
        assert_eq!(
            parsed(value),
            expected.map(String::from).map_err(String::from),
            "{value}"
        );
    }
}

#[test]
fn other_failures_after_retention_are_not_expiry() {
    let spec = Expired {
        status: 500,
        ..Expired::default()
    };
    let result = audit_with(
        &python(),
        expired(spec),
        &pin("python"),
        accept(),
        after_expiry(),
    );
    assert!(has(&result.errors, "could not read evidence run"));
    assert!(result.notices.is_empty());
}

#[test]
fn expired_release_with_verified_provenance_passes_with_a_notice() {
    let checked = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let seen = checked.clone();
    let verifier: Verifier = Box::new(move |c| {
        seen.borrow_mut().push(c.family.clone());
        Ok(())
    });
    let result = audit_with(
        &python(),
        expired(Expired::default()),
        &pin("python"),
        Some(verifier),
        after_expiry(),
    );
    assert!(
        result.errors.is_empty() && result.warnings.is_empty(),
        "{:?}",
        result.errors
    );
    assert_eq!(*checked.borrow(), ["python"]);
    assert!(result.notices[0].contains("signed provenance were verified instead"));
}

#[test]
fn expired_release_without_a_verifier_fails() {
    let result = audit_with(
        &python(),
        expired(Expired::default()),
        &pin("python"),
        None,
        after_expiry(),
    );
    assert!(has(&result.errors, "no provenance verifier"));
}

fn retained() -> impl FnMut(&str) -> Reply {
    |endpoint| {
        if endpoint.contains("/compare/") {
            body(json!({"status": "behind"}))
        } else if endpoint.contains("/releases?") {
            body(json!([release("v1.2.3", "2026-08-27T00:05:00Z", false)]))
        } else if endpoint.ends_with("/actions/runs/123") {
            body(run("v1.2.3"))
        } else {
            listing(vec![run("v1.2.3")])
        }
    }
}

#[test]
fn failed_provenance_fails_with_or_without_expiry() {
    let reject =
        || -> Option<Verifier> { Some(Box::new(|_| Err("signature did not verify".into()))) };
    let result = audit_with(
        &python(),
        expired(Expired::default()),
        &pin("python"),
        reject(),
        after_expiry(),
    );
    assert!(has(&result.errors, "release provenance not verified"));
    assert!(result.notices.is_empty());
    let result = audit_with(
        &python(),
        retained(),
        &pin("python"),
        reject(),
        after_expiry(),
    );
    assert!(has(&result.errors, "release provenance not verified"));
    assert!(result.notices.is_empty());
}

#[test]
fn live_probe_verifies_provenance_while_the_run_exists() {
    let checked = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let seen = checked.clone();
    let verifier: Verifier = Box::new(move |c| {
        seen.borrow_mut().push(c.family.clone());
        Ok(())
    });
    let result = audit_with(
        &python(),
        retained(),
        &pin("python"),
        Some(verifier),
        after_expiry(),
    );
    assert!(
        result.errors.is_empty() && result.notices.is_empty(),
        "{:?}",
        result.errors
    );
    assert_eq!(*checked.borrow(), ["python"]);
}

#[test]
fn a_newer_published_release_needs_review_even_with_a_lower_version() {
    let releases = json!([
        release("v1.2.3", "2026-08-27T00:05:00Z", false),
        release("v1.0.9", "2026-09-30T00:00:00Z", false)
    ]);
    let spec = Expired {
        releases: Some(Ok(releases)),
        ..Expired::default()
    };
    let result = audit_with(
        &python(),
        expired(spec),
        &pin("python"),
        accept(),
        after_expiry(),
    );
    assert!(
        result
            .errors
            .iter()
            .any(|e| e.contains("NEWER_RELEASE_REVIEW_REQUIRED") && e.contains("v1.0.9")),
        "{:?}",
        result.errors
    );
}

#[test]
fn drafts_and_sibling_namespaces_do_not_overtake_the_record() {
    let releases = json!([
        release("example-tool/v1.2.3", "2026-08-27T00:05:00Z", false),
        release("other-tool/v2.0.0", "2026-10-01T00:00:00Z", false),
        release("example-tool/v1.3.0", "2026-10-02T00:00:00Z", true),
    ]);
    let document = manifest(
        "python",
        "example-tool/v1.2.3",
        json!({"tag_prefix": "example-tool"}),
    );
    let spec = Expired {
        releases: Some(Ok(releases)),
        ..Expired::default()
    };
    let result = audit_with(
        &document,
        expired(spec),
        &pin("python"),
        accept(),
        after_expiry(),
    );
    assert!(result.errors.is_empty(), "{:?}", result.errors);
}

#[test]
fn an_older_release_listed_after_the_record_does_not_overtake_it() {
    let releases = json!([
        release("v1.2.3", "2026-08-27T00:05:00Z", false),
        release("v1.2.2", "2026-08-01T00:00:00Z", false),
    ]);
    let spec = Expired {
        releases: Some(Ok(releases)),
        ..Expired::default()
    };
    let result = audit_with(
        &python(),
        expired(spec),
        &pin("python"),
        accept(),
        after_expiry(),
    );
    assert!(result.errors.is_empty(), "{:?}", result.errors);
}

#[test]
fn release_listing_failures_fail_closed() {
    let full_page = Value::Array(
        (0..100)
            .map(|i| release(&format!("other/v{i}.0.0"), "2026-09-01T00:00:00Z", false))
            .collect(),
    );
    for (expected, releases) in [
        ("not a list", Ok(json!({"releases": []}))),
        ("could not read releases", Err("rate limited")),
        ("pages of releases", Ok(full_page)),
        (
            "no published release",
            Ok(json!([release("v1.2.3", "2026-08-27T00:05:00Z", true)])),
        ),
    ] {
        let spec = Expired {
            releases: Some(releases),
            ..Expired::default()
        };
        let result = audit_with(
            &python(),
            expired(spec),
            &pin("python"),
            accept(),
            after_expiry(),
        );
        assert!(
            has(&result.errors, expected),
            "{expected}: {:?}",
            result.errors
        );
    }
}

#[test]
fn a_retained_newer_release_run_names_the_review_action() {
    let runs = vec![
        run_payload(SHA, 456, "python", json!("v1.2.4")),
        run("v1.2.3"),
    ];
    let result = audit_with(
        &python(),
        standard("behind", run("v1.2.3"), runs),
        &pin("python"),
        None,
        after_expiry(),
    );
    assert!(
        result
            .errors
            .iter()
            .any(|e| e.contains("NEWER_RELEASE_REVIEW_REQUIRED") && e.contains("456")),
        "{:?}",
        result.errors
    );
}

#[test]
fn expired_verify_run_is_replaced_by_a_later_readable_success() {
    let later = verify_run(789, "2026-11-20T00:00:00Z", SHA);
    let spec = Expired {
        listing: Some(json!({"workflow_runs": [later.clone()]})),
        details: vec![(789, Ok(later))],
        ..Expired::default()
    };
    let result = audit_with(
        &verify_manifest(),
        expired(spec),
        &pin("verify"),
        accept(),
        after_expiry(),
    );
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.notices[0].contains("current success 789"));
}

#[test]
fn expired_verify_run_without_a_good_later_success_fails() {
    let later = verify_run(789, "2026-11-20T00:00:00Z", SHA);
    let mut failed = later.clone();
    failed["conclusion"] = json!("failure");
    for (expected, latest, details) in [
        ("no later success", verify_run(123, RECORDED, SHA), vec![]),
        (
            "no later success",
            verify_run(789, "2026-08-26T00:00:00Z", SHA),
            vec![],
        ),
        (
            "could not read current success",
            later.clone(),
            vec![(789, Err("gone"))],
        ),
        (
            "response is not an object",
            later.clone(),
            vec![(789, Ok(json!([])))],
        ),
        ("conclusion", later, vec![(789, Ok(failed))]),
    ] {
        let spec = Expired {
            listing: Some(json!({"workflow_runs": [latest]})),
            details,
            ..Expired::default()
        };
        let result = audit_with(
            &verify_manifest(),
            expired(spec),
            &pin("verify"),
            None,
            after_expiry(),
        );
        assert!(
            has(&result.errors, expected),
            "{expected}: {:?}",
            result.errors
        );
        assert!(result.notices.is_empty());
    }
}

#[test]
fn expired_verify_run_on_a_superseded_pin_still_fails() {
    let later = verify_run(789, "2026-11-20T00:00:00Z", OLDER_SHA);
    let spec = Expired {
        listing: Some(json!({"workflow_runs": [later]})),
        ..Expired::default()
    };
    let result = audit_with(
        &verify_manifest(),
        expired(spec),
        &pin("verify"),
        None,
        after_expiry(),
    );
    assert!(has(&result.errors, "used policy pin"));
}

#[test]
fn a_non_object_run_and_an_unreadable_listing_are_reported_once_each() {
    let fetch = |endpoint: &str| {
        if endpoint.contains("/compare/") {
            body(json!({"status": "behind"}))
        } else if endpoint.ends_with("/actions/runs/123") {
            body(json!([]))
        } else {
            Reply::Fail("rate limited", Some(429))
        }
    };
    let result = audit_with(&python(), fetch, &pin("python"), None, after_expiry());
    let reported = result
        .errors
        .iter()
        .filter(|e| e.contains("not an object") || e.contains("latest successes"))
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(
        reported,
        [
            "python (ryanduguid/example): evidence run response is not an object",
            "python (ryanduguid/example): could not read latest successes: rate limited",
        ]
    );
}

#[test]
fn a_null_evidence_run_fails_in_every_mode_and_never_expires() {
    // Only a 404 can mark a run expired; a JSON null body is not a run record.
    for (document, family, latest) in [
        (python(), "python", run("v1.2.3")),
        (
            verify_manifest(),
            "verify",
            verify_run(123, "2026-08-27T00:00:00Z", SHA),
        ),
    ] {
        let fetch = |endpoint: &str| {
            if endpoint.contains("/compare/") {
                body(json!({"status": "identical"}))
            } else if endpoint.ends_with("/actions/runs/123") {
                body(Value::Null)
            } else if endpoint.contains("/releases?") {
                body(json!([release("v1.2.3", "2026-08-27T00:05:00Z", false)]))
            } else {
                listing(vec![latest.clone()])
            }
        };
        for release_evidence in [false, true] {
            for now in [before_expiry(), after_expiry()] {
                let verifier = if release_evidence { accept() } else { None };
                let result = audit_with(&document, fetch, &pin(family), verifier, now);
                assert_eq!(
                    (result.errors, result.warnings, result.notices),
                    (
                        vec![format!(
                            "{family} (ryanduguid/example): evidence run response is not an object"
                        )],
                        vec![],
                        vec![]
                    ),
                    "{family} release_evidence={release_evidence} now={now}"
                );
            }
        }
    }
}

#[test]
fn a_newer_release_without_a_successful_run_fails_while_the_run_exists() {
    let releases = std::rc::Rc::new(std::cell::RefCell::new(json!([
        release("v1.2.3", "2026-08-27T00:05:00Z", false),
        release("v1.2.4", "2026-09-30T00:00:00Z", false),
        release("other-tool/v9.0.0", "2026-10-01T00:00:00Z", false),
    ])));
    let fetch = |releases: std::rc::Rc<std::cell::RefCell<Value>>| {
        move |endpoint: &str| {
            if endpoint.contains("/compare/") {
                body(json!({"status": "behind"}))
            } else if endpoint.contains("/releases?") {
                body(releases.borrow().clone())
            } else if endpoint.ends_with("/actions/runs/123") {
                body(run("v1.2.3"))
            } else {
                listing(vec![run("v1.2.3")])
            }
        }
    };
    let result = audit_with(
        &python(),
        fetch(releases.clone()),
        &pin("python"),
        accept(),
        before_expiry(),
    );
    assert!(
        result
            .errors
            .iter()
            .any(|e| e.contains("NEWER_RELEASE_REVIEW_REQUIRED") && e.contains("v1.2.4")),
        "{:?}",
        result.errors
    );
    releases.borrow_mut().as_array_mut().unwrap().remove(1);
    let result = audit_with(
        &python(),
        fetch(releases),
        &pin("python"),
        accept(),
        before_expiry(),
    );
    assert!(result.errors.is_empty(), "{:?}", result.errors);
}

#[test]
fn expired_verify_run_trusts_only_the_replacement_run_record() {
    let later = verify_run(789, "2026-11-20T00:00:00Z", SHA);
    let older_pin = verify_run(789, "2026-11-20T00:00:00Z", OLDER_SHA);
    let mut no_pin = later.clone();
    no_pin
        .as_object_mut()
        .unwrap()
        .remove("referenced_workflows");
    let with = |field: &str, value: Value| {
        let mut changed = later.clone();
        changed[field] = value;
        changed
    };
    for (expected, detail) in [
        ("id 790 != 789", with("id", json!(790))),
        ("used policy pin", older_pin),
        ("used policy pin", no_pin),
        ("is not later", with("run_started_at", json!(RECORDED))),
        ("is not later", with("run_started_at", json!("soon"))),
    ] {
        let spec = Expired {
            listing: Some(json!({"workflow_runs": [later.clone()]})),
            details: vec![(789, Ok(detail))],
            ..Expired::default()
        };
        let result = audit_with(
            &verify_manifest(),
            expired(spec),
            &pin("verify"),
            None,
            after_expiry(),
        );
        assert!(
            has(&result.errors, expected),
            "{expected}: {:?}",
            result.errors
        );
        assert!(result.notices.is_empty());
    }
    let spec = Expired {
        listing: Some(json!({"workflow_runs": [with("id", json!("789"))]})),
        ..Expired::default()
    };
    let result = audit_with(
        &verify_manifest(),
        expired(spec),
        &pin("verify"),
        None,
        after_expiry(),
    );
    assert!(
        has(&result.errors, "no later success"),
        "{:?}",
        result.errors
    );
}

#[test]
fn main_prints_notices_without_failing_strict_mode() {
    let result = CheckResult {
        notices: vec!["expired".into()],
        ..CheckResult::default()
    };
    let (text, code) = cc::render(&result, 4, true);
    assert_eq!(code, 0);
    assert!(text.starts_with("INFO expired\n"));
}

// GitHubReadTests: the gh helpers, run against the fake gh.

fn with_gh<T>(rules: Value, body: impl FnOnce() -> T) -> T {
    FakeGh::new(rules).with_env(body)
}

#[test]
fn gh_json_returns_the_body_and_reads_the_status_on_failure() {
    let include = ["api", "--include", "repos/x"];
    let value = with_gh(
        json!([rule(&include, "HTTP/2.0 200 OK\nX: y\n\n{\"a\": 1}", "", 0)]),
        || cc::GhCli::json("repos/x"),
    );
    assert_eq!(value.unwrap(), to_json(&json!({"a": 1})));
    let error = with_gh(
        json!([rule(
            &include,
            "HTTP/2.0 404 Not Found\nX: y\n\n{}",
            "gh: Not Found",
            1
        )]),
        || cc::GhCli::json("repos/x"),
    );
    assert_eq!(
        error.unwrap_err(),
        LiveError::GitHub(GitHubError {
            message: "gh: Not Found".into(),
            status: Some(404)
        })
    );
    let error = with_gh(json!([rule(&include, "", "", 1)]), || {
        cc::GhCli::json("repos/x")
    });
    assert_eq!(
        error.unwrap_err(),
        LiveError::GitHub(GitHubError {
            message: "gh api failed for repos/x".into(),
            status: None
        })
    );
    let error = with_gh(
        json!([rule(&include, "HTTP/2.0 200 OK\n\nnot json", "", 0)]),
        || cc::GhCli::json("repos/x"),
    );
    assert!(
        matches!(error.unwrap_err(), LiveError::GitHub(e) if e.message.contains("invalid JSON"))
    );
}

#[test]
fn gh_text_returns_raw_content_or_raises() {
    let args = [
        "api",
        "-H",
        "Accept: application/vnd.github.raw+json",
        "repos/x/contents/f",
    ];
    let text = with_gh(json!([rule(&args, "uses: x@y", "", 0)]), || {
        cc::GhCli.fetch_text("repos/x/contents/f")
    });
    assert_eq!(text.unwrap(), "uses: x@y");
    let error = with_gh(json!([rule(&args, "", "", 1)]), || {
        cc::GhCli.fetch_text("repos/x/contents/f")
    });
    assert!(
        matches!(error.unwrap_err(), LiveError::GitHub(e) if e.message.contains("gh api failed"))
    );
}

#[test]
fn run_gh_returns_output_or_raises() {
    let args = ["release", "view"];
    assert_eq!(
        with_gh(json!([rule(&args, "ok", "", 0)]), || cc::GhCli::command(
            &args
        ))
        .unwrap(),
        "ok"
    );
    let error = with_gh(json!([rule(&args, "", "", 1)]), || {
        cc::GhCli::command(&args)
    })
    .unwrap_err();
    assert_eq!(error, Failure::Runtime("gh release failed".into()));
    let error = with_gh(json!([rule(&args, "", "denied", 1)]), || {
        cc::GhCli::command(&args)
    })
    .unwrap_err();
    assert_eq!(error, Failure::Runtime("denied".into()));
}

#[test]
fn tag_commit_dereferences_annotated_tags_and_refuses_the_rest() {
    let reply = |endpoint: &str, value: Value| {
        rule(
            &["api", "--include", endpoint],
            &format!("HTTP/2.0 200 OK\n\n{value}"),
            "",
            0,
        )
    };
    let rules = json!([
        reply(
            "repos/r/git/ref/tags/v1",
            json!({"object": {"type": "tag", "sha": "t1"}})
        ),
        reply(
            "repos/r/git/tags/t1",
            json!({"object": {"type": "commit", "sha": HEAD}})
        ),
        reply(
            "repos/r/git/ref/tags/light",
            json!({"object": {"type": "commit", "sha": HEAD}})
        ),
        reply(
            "repos/r/git/ref/tags/blob",
            json!({"object": {"type": "blob", "sha": "b"}})
        ),
        reply(
            "repos/r/git/ref/tags/odd",
            json!({"object": {"type": "commit", "sha": 7}})
        ),
        reply("repos/r/git/ref/tags/none", json!({})),
        reply(
            "repos/r/git/ref/tags/loop",
            json!({"object": {"type": "tag", "sha": "loop"}})
        ),
        reply(
            "repos/r/git/tags/loop",
            json!({"object": {"type": "tag", "sha": "loop"}})
        ),
    ]);
    with_gh(rules, || {
        assert_eq!(
            cc::GhCli::tag_commit("r", "v1").unwrap().as_deref(),
            Some(HEAD)
        );
        assert_eq!(
            cc::GhCli::tag_commit("r", "light").unwrap().as_deref(),
            Some(HEAD)
        );
        for tag in ["blob", "odd", "none", "loop"] {
            assert_eq!(cc::GhCli::tag_commit("r", tag).unwrap(), None, "{tag}");
        }
    });
}

#[test]
fn names_run_matches_the_exact_run_only() {
    let result = |uri: Value| json!({"verificationResult": {"signature": {"certificate": {"runInvocationURI": uri}}}});
    let base = "https://github.com/o/r/actions/runs/";
    let id = Json::Int(123.into());
    assert!(cc::names_run(
        &to_json(&json!([result(json!(format!("{base}123/attempts/2")))])),
        "o/r",
        &id
    ));
    for results in [
        json!([result(json!(format!("{base}1234/attempts/1")))]),
        json!([result(json!(format!("{base}123/attempts/")))]),
        json!([result(json!(format!("{base}123")))]),
        json!([result(json!(7)), {"verificationResult": null}, {}]),
        json!({"not": "a list"}),
    ] {
        assert!(!cc::names_run(&to_json(&results), "o/r", &id), "{results}");
    }
}

// ProvenanceVerifierTests

const ASSET: &[u8] = b"release bytes";

fn verifier_rules(
    release_doc: Option<Value>,
    tag_sha: &str,
    verified: Option<Value>,
    asset: &[u8],
) -> Value {
    let digest = format!("sha256:{}", release_policy::common::sha256(ASSET));
    let release_doc = release_doc.unwrap_or_else(|| {
        json!({"draft": false, "immutable": true, "assets": [
            {"name": "pkg-1.2.3.tar.gz", "digest": digest},
            {"name": "pkg-1.2.3.spdx.json", "digest": "sha256:0"},
        ]})
    });
    let verified = verified.unwrap_or_else(|| {
        json!([{"verificationResult": {"signature": {"certificate": {
            "runInvocationURI": "https://github.com/ryanduguid/example/actions/runs/123/attempts/1"
        }}}}])
    });
    let include = |endpoint: &str, value: &Value| {
        rule(
            &["api", "--include", endpoint],
            &format!("HTTP/2.0 200 OK\n\n{value}"),
            "",
            0,
        )
    };
    json!([
        include("repos/ryanduguid/example/releases/tags/v1.2.3", &release_doc),
        include("repos/ryanduguid/example/git/ref/tags/v1.2.3", &json!({"object": {"type": "commit", "sha": tag_sha}})),
        {"args": ["release", "download", "v1.2.3", "--repo", "ryanduguid/example", "--pattern", "pkg-1.2.3.tar.gz", "--dir", "<dir>"],
         "stdout": "", "stderr": "", "code": 0, "files": {"pkg-1.2.3.tar.gz": String::from_utf8(asset.to_vec()).unwrap()}},
        rule(&["attestation", "verify", "pkg-1.2.3.tar.gz", "--repo", "ryanduguid/example", "--signer-workflow",
               "ryanduguid/release-policy/.github/workflows/release-python.yml", "--signer-digest", SHA,
               "--source-ref", "refs/tags/v1.2.3", "--source-digest", HEAD, "--deny-self-hosted-runners", "--predicate-type",
               "https://slsa.dev/provenance/v1", "--format", "json"], &verified.to_string(), "", 0),
    ])
}

fn verify(rules: Value) -> Result<(), Failure> {
    let canary = parse(&python()).unwrap().remove(0);
    with_gh(rules, || cc::GhCli.verify_provenance(&canary))
}

#[test]
fn verifies_the_tarball_against_the_pinned_signer_source_and_run() {
    // Every flag is part of the rule the fake gh matches exactly.
    verify(verifier_rules(None, HEAD, None, ASSET)).unwrap();
}

#[test]
fn refuses_each_broken_binding() {
    let other_run = json!([{"verificationResult": {"signature": {"certificate": {
        "runInvocationURI": "https://github.com/ryanduguid/example/actions/runs/1234/attempts/1"
    }}}}]);
    for (expected, rules) in [
        (
            "published immutable",
            verifier_rules(
                Some(json!({"draft": false, "immutable": false})),
                HEAD,
                None,
                ASSET,
            ),
        ),
        ("points to", verifier_rules(None, OLDER_SHA, None, ASSET)),
        (
            "expected 1",
            verifier_rules(
                Some(json!({"draft": false, "immutable": true, "assets": []})),
                HEAD,
                None,
                ASSET,
            ),
        ),
        ("digest", verifier_rules(None, HEAD, None, b"other bytes")),
        (
            "names run",
            verifier_rules(None, HEAD, Some(other_run), ASSET),
        ),
    ] {
        match verify(rules) {
            Err(Failure::Runtime(message)) => {
                assert!(message.contains(expected), "{expected}: {message}")
            }
            other => panic!("{expected}: {other:?}"),
        }
    }
}

// ManifestRefusalTests

#[test]
fn parse_rejects_each_malformed_field() {
    let family = |key: &str, value: Value| {
        let mut document = python();
        document["families"][0][key] = value;
        document
    };
    let mut schema = python();
    schema["schema"] = json!(2);
    let mut families = python();
    families["families"] = json!({});
    let mut run_id = python();
    run_id["families"][0]["evidence"]["run_id"] = json!(0);
    for (document, message) in [
        (schema, "manifest schema must be 1"),
        (families, "manifest families must be a list"),
        (
            family("family", json!("")),
            "family[0].family must be a non-empty string",
        ),
        (
            family("family", json!("nightly")),
            "unsupported canary family: nightly",
        ),
        (
            family("repository", json!("example")),
            "python.repository must be owner/name",
        ),
        (
            family("workflow_path", json!("release.yml")),
            "python.workflow_path is not a workflow path",
        ),
        (
            family("policy_workflow", json!("release.yml")),
            "python.policy_workflow is not a workflow path",
        ),
        (run_id, "python.evidence.run_id must be positive"),
        (
            manifest("verify", "v1.2.3", json!({})),
            "verify evidence must use main",
        ),
    ] {
        let error = parse(&document).unwrap_err();
        assert!(error.contains(message), "{message}: {error}");
    }
}

#[test]
fn load_rejects_a_bom_invalid_text_and_missing_families() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("canaries.json");
    let canonical = format!(
        "{}\n",
        pyjson::dumps(
            &to_json(&python()),
            pyjson::Dump {
                indent: Some(2),
                sort_keys: true,
                ensure_ascii: true
            }
        )
    );
    for (raw, message) in [
        (
            [b"\xef\xbb\xbf".as_slice(), canonical.as_bytes()].concat(),
            "must not contain a UTF-8 BOM",
        ),
        (b"{\xff}".to_vec(), "must be valid UTF-8 JSON"),
        (canonical.into_bytes(), "must cover"),
    ] {
        std::fs::write(&path, raw).unwrap();
        assert!(
            cc::load_manifest(&path).unwrap_err().contains(message),
            "{message}"
        );
    }
}

// LiveAuditHelperTests

#[test]
fn a_workflow_without_one_literal_pin_is_an_audit_error() {
    let result = audit_with(
        &python(),
        expired(Expired::default()),
        "no pin here",
        accept(),
        before_expiry(),
    );
    assert!(has(&result.errors, "expected one literal"));
}

/// Only one live `uses:` line pinned to a full SHA counts: a recorded pin in a
/// comment or a script must not stand in for the call GitHub runs.
#[test]
fn only_a_live_uses_line_supplies_the_current_pin() {
    let call = "ryanduguid/release-policy/.github/workflows/release-python.yml";
    let live_pin = format!("    uses: {call}@{SHA}");
    let refused = [
        format!("    # uses: {call}@{SHA}\n    uses: {call}@main\n"),
        format!("{live_pin}\n  other:\n    uses: {call}@main\n"),
        format!(
            "{live_pin}\n  other:\n    uses: RyanDuguid/Release-Policy/.github/workflows/release-python.yml@v0\n"
        ),
        format!("{live_pin}\n    # uses: {call}@{SHA}\n"),
        format!("    # uses: {call}@{SHA}\n"),
        format!("      - run: echo {call}@{SHA}\n"),
        format!("    uses: {call}@main # {SHA}\n"),
        format!("{live_pin}a\n"),
        format!("{live_pin}-branch\n"),
    ];
    for workflow in &refused {
        let result = live(
            &python(),
            standard("behind", run("v1.2.3"), vec![run("v1.2.3")]),
            workflow,
        );
        assert!(has(&result.errors, "expected one literal"), "{workflow}");
    }
    for workflow in [
        format!("{live_pin}\r\n"),
        format!("{live_pin} # v0.19.0\n"),
        format!("    uses: \"{call}@{SHA}\"\n"),
        format!("    uses:  '{call}@{SHA}'\n"),
    ] {
        let result = live(
            &python(),
            standard("behind", run("v1.2.3"), vec![run("v1.2.3")]),
            &workflow,
        );
        assert_eq!(result.errors, Vec::<String>::new(), "{workflow}");
    }
}

#[test]
fn referenced_workflows_ignore_malformed_and_unrelated_entries() {
    let canary = parse(&python()).unwrap().remove(0);
    let run =
        json!({"referenced_workflows": ["not a mapping", {"path": "other/repo@x", "sha": SHA}]});
    assert_eq!(cc::referenced_policy_sha(&to_json(&run), &canary), None);
}

#[test]
fn a_listing_without_workflow_runs_has_no_relevant_run() {
    let canary = parse(&python()).unwrap().remove(0);
    assert_eq!(
        cc::latest_relevant_run(&to_json(&json!({"total_count": 0})), &canary),
        None
    );
    assert_eq!(cc::latest_relevant_run(&to_json(&json!([])), &canary), None);
}

// MainTests

#[test]
fn offline_validation_of_the_recorded_manifest() {
    let out = support::cli(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        &["check-canaries"],
        "",
    );
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout, "canary manifest valid: 5 release families\n");
}

#[test]
fn live_audit_reports_and_fails_on_errors_or_required_warnings() {
    let failing = CheckResult {
        errors: vec!["pin drift".into()],
        ..CheckResult::default()
    };
    assert_eq!(
        cc::render(&failing, 4, false),
        ("FAIL pin drift\n".into(), 1)
    );
    let stale = CheckResult {
        warnings: vec!["stale run".into()],
        ..CheckResult::default()
    };
    assert_eq!(cc::render(&stale, 4, true), ("WARN stale run\n".into(), 1));
}

struct UnexpectedLive;

impl Live for UnexpectedLive {
    fn fetch_json(&mut self, _endpoint: &str) -> Result<Json, LiveError> {
        Err(LiveError::Unexpected("boom: transport".into()))
    }
    fn fetch_text(&mut self, _endpoint: &str) -> Result<String, LiveError> {
        Err(LiveError::Unexpected("boom: transport".into()))
    }
    fn verify_provenance(&mut self, _canary: &Canary) -> Result<(), Failure> {
        Err(Failure::Runtime("not reached in this test".into()))
    }
}

#[test]
fn failure_conversions_preserve_live_error_messages() {
    assert_eq!(
        Failure::from(LiveError::GitHub(GitHubError {
            message: "Not Found".into(),
            status: Some(404),
        })),
        Failure::Runtime("Not Found".into())
    );
    assert_eq!(
        Failure::from(LiveError::Unexpected("boom".into())),
        Failure::Unexpected("boom".into())
    );
}

#[test]
fn unexpected_transport_errors_escape_the_audit() {
    let canaries = parse(&python()).unwrap();
    let error =
        cc::check_live(&canaries, &mut UnexpectedLive, false, Timestamp::now()).unwrap_err();
    assert_eq!(error, "boom: transport");
}

#[test]
fn malformed_manifest_fields_are_refused_with_field_names() {
    let cases = [
        (
            json!({"workflow_path": "workflow.yml"}),
            "python.workflow_path is not a workflow path",
        ),
        (
            json!({"policy_workflow": "nope.yml"}),
            "python.policy_workflow is not a workflow path",
        ),
        (
            json!({"current_policy_sha": "xyz"}),
            "python.current_policy_sha",
        ),
        (
            json!({"evidence": {
                "run_id": 0,
                "head_sha": HEAD,
                "ref": "v1.2.3",
                "policy_sha": SHA,
                "started_at": RECORDED,
            }}),
            "python.evidence.run_id",
        ),
        (
            json!({"evidence": {
                "run_id": 123,
                "head_sha": HEAD,
                "ref": "v1.2.3",
                "policy_sha": SHA,
                "started_at": "2026-08-27",
            }}),
            "python.evidence.started_at must be a UTC timestamp",
        ),
        (
            json!({"evidence": {
                "run_id": 123,
                "ref": "v1.2.3",
                "policy_sha": SHA,
                "started_at": RECORDED,
            }}),
            "python.evidence",
        ),
    ];
    for (fields, expected) in cases {
        let error = parse(&manifest("python", "v1.2.3", fields)).unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn unhashable_compare_statuses_raise_type_errors() {
    for (status, kind) in [(json!([]), "list"), (json!({}), "dict")] {
        let closure = move |endpoint: &str| {
            if endpoint.contains("/compare/") {
                body(json!({"status": status.clone()}))
            } else {
                listing(vec![])
            }
        };
        let error = cc::check_live(
            &parse(&python()).unwrap(),
            &mut Fake {
                json: closure,
                pin: SHA.into(),
                verifier: None,
                requests: Vec::new(),
            },
            false,
            Timestamp::now(),
        )
        .unwrap_err();
        assert!(error.contains("TypeError: unhashable type"), "{error}");
        assert!(error.contains(kind), "{error}");
    }
}

#[test]
fn non_object_evidence_run_responses_are_reported() {
    let result = live(
        &python(),
        |endpoint| {
            if endpoint.contains("/compare/") {
                body(json!({"status": "identical"}))
            } else if endpoint.ends_with("/actions/runs/123") {
                body(json!(5))
            } else {
                listing(vec![])
            }
        },
        &pin("python"),
    );
    assert!(has(
        &result.errors,
        "evidence run response is not an object"
    ));
}

#[test]
fn a_boolean_run_id_counts_as_python_int() {
    let mut document = python();
    document["families"][0]["evidence"]["run_id"] = json!(false);
    assert_eq!(
        parse(&document).unwrap_err(),
        "python.evidence.run_id must be positive"
    );
    document["families"][0]["evidence"]["run_id"] = json!(true);
    let canary = parse(&document).unwrap().remove(0);
    assert_eq!(canary.evidence.run_id, Json::Bool(true));
}

#[test]
fn manifest_text_and_sha_fields_are_refused_with_field_names() {
    let family = |key: &str, value: Value| {
        let mut document = python();
        document["families"][0][key] = value;
        document
    };
    let evidence = |key: &str, value: Value| {
        let mut document = python();
        document["families"][0]["evidence"][key] = value;
        document
    };
    for (document, message) in [
        (
            family("workflow_path", json!(5)),
            "python.workflow_path must be a non-empty string",
        ),
        (
            family("policy_workflow", Value::Null),
            "python.policy_workflow must be a non-empty string",
        ),
        (
            evidence("started_at", json!(20260827)),
            "python.evidence.started_at must be a non-empty string",
        ),
        (
            evidence("head_sha", json!("abc")),
            "python.evidence.head_sha must be a full lower-case SHA",
        ),
        (
            evidence("policy_sha", json!("A".repeat(40))),
            "python.evidence.policy_sha must be a full lower-case SHA",
        ),
    ] {
        assert_eq!(parse(&document).unwrap_err(), message);
    }
}

#[test]
fn runs_without_a_start_time_sort_after_dated_runs() {
    let canary = parse(&python()).unwrap().remove(0);
    // The dated run has the smallest id and is neither first nor last, so
    // neither id order nor listing order would pick it.
    let mut undated = run_payload(SHA, 9, "python", json!("v1.2.3"));
    undated.as_object_mut().unwrap().remove("run_started_at");
    let mut null_dated = run_payload(SHA, 8, "python", json!("v1.2.3"));
    null_dated["run_started_at"] = Value::Null;
    let dated = run_payload(SHA, 7, "python", json!("v1.2.3"));
    let payload = to_json(&json!({"workflow_runs": [undated, dated, null_dated]}));
    let latest = cc::latest_relevant_run(&payload, &canary).unwrap();
    assert_eq!(latest.get("id"), Some(&Json::Int(7.into())));
}

#[test]
fn a_replacement_run_needs_a_textual_start_time() {
    let later = verify_run(789, "2026-11-20T00:00:00Z", SHA);
    let mut detail = later.clone();
    detail["run_started_at"] = json!(20261120);
    let spec = Expired {
        listing: Some(json!({"workflow_runs": [later]})),
        details: vec![(789, Ok(detail))],
        ..Expired::default()
    };
    let result = audit_with(
        &verify_manifest(),
        expired(spec),
        &pin("verify"),
        None,
        after_expiry(),
    );
    assert!(
        has(&result.errors, "run_started_at 20261120 is not later"),
        "{:?}",
        result.errors
    );
}

#[test]
fn an_unparsable_recorded_start_escapes_when_the_run_is_gone() {
    // The manifest pattern admits month 13; strptime then refuses it.
    let mut document = python();
    document["families"][0]["evidence"]["started_at"] = json!("2026-13-27T00:00:00Z");
    let canaries = parse(&document).unwrap();
    let mut fake = Fake {
        json: |endpoint: &str| {
            if endpoint.contains("/compare/") {
                body(json!({"status": "identical"}))
            } else if endpoint.ends_with("/actions/runs/123") {
                Reply::Fail("Not Found", Some(404))
            } else {
                listing(vec![])
            }
        },
        pin: pin("python"),
        verifier: None,
        requests: Vec::new(),
    };
    let error = cc::check_live(&canaries, &mut fake, false, after_expiry()).unwrap_err();
    assert_eq!(
        error,
        "ValueError: time data '2026-13-27T00:00:00Z' does not match format '%Y-%m-%dT%H:%M:%SZ'"
    );
}

/// The usual fake, with a verifier that fails unexpectedly.
struct CrashingVerifier<F: FnMut(&str) -> Reply>(Fake<F>);

impl<F: FnMut(&str) -> Reply> Live for CrashingVerifier<F> {
    fn fetch_json(&mut self, endpoint: &str) -> Result<Json, LiveError> {
        self.0.fetch_json(endpoint)
    }
    fn fetch_text(&mut self, endpoint: &str) -> Result<String, LiveError> {
        self.0.fetch_text(endpoint)
    }
    fn verify_provenance(&mut self, _canary: &Canary) -> Result<(), Failure> {
        Err(Failure::Unexpected("OSError: disk full".into()))
    }
}

#[test]
fn unexpected_provenance_failures_escape_the_audit() {
    let mut live = CrashingVerifier(Fake {
        json: standard("identical", run("v1.2.3"), vec![run("v1.2.3")]),
        pin: pin("python"),
        verifier: None,
        requests: Vec::new(),
    });
    let error =
        cc::check_live(&parse(&python()).unwrap(), &mut live, true, before_expiry()).unwrap_err();
    assert_eq!(error, "OSError: disk full");
}

#[test]
fn gh_cli_reads_json_and_reports_raw_read_failures() {
    let include = ["api", "--include", "repos/x"];
    let value = with_gh(
        json!([rule(&include, "HTTP/2.0 200 OK\n\n{\"a\": 1}", "", 0)]),
        || cc::GhCli.fetch_json("repos/x"),
    );
    assert_eq!(value.unwrap(), to_json(&json!({"a": 1})));
    let raw = [
        "api",
        "-H",
        "Accept: application/vnd.github.raw+json",
        "repos/x/contents/f",
    ];
    let error = with_gh(json!([rule(&raw, "", "HTTP 404: Not Found", 1)]), || {
        cc::GhCli.fetch_text("repos/x/contents/f")
    });
    assert_eq!(
        error.unwrap_err(),
        LiveError::GitHub(GitHubError {
            message: "HTTP 404: Not Found".into(),
            status: None
        })
    );
}

#[test]
fn gh_output_that_is_not_utf8_escapes_as_a_decode_error() {
    let rules = json!([{"args": ["api", "--include", "repos/x"], "stdout_bytes": [255],
                        "stderr": "", "code": 0}]);
    match with_gh(rules, || cc::GhCli::json("repos/x")) {
        Err(LiveError::Unexpected(message)) => {
            assert!(message.starts_with("UnicodeDecodeError: "), "{message}")
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn attestation_output_that_is_not_json_escapes_the_verifier() {
    let mut rules = verifier_rules(None, HEAD, None, ASSET);
    rules[3]["stdout"] = json!("not json");
    match verify(rules) {
        Err(Failure::Unexpected(message)) => assert!(
            message.starts_with("json.decoder.JSONDecodeError: "),
            "{message}"
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_binary_release_verifies_sha256sums_signed_by_the_binary_workflow() {
    let canary = parse(&manifest("binary", "v1.2.3", json!({})))
        .unwrap()
        .remove(0);
    let digest = format!("sha256:{}", release_policy::common::sha256(ASSET));
    // Its source and Unix archives are all tar archives; SHA256SUMS lists them.
    let tars = json!([
        {"name": "pkg-1.2.3.tar.gz", "digest": "sha256:0"},
        {"name": "pkg-1.2.3-x86_64-unknown-linux-musl.tar.gz", "digest": "sha256:0"},
        {"name": "pkg-1.2.3-aarch64-apple-darwin.tar.gz", "digest": "sha256:0"},
    ]);
    let mut assets = tars.as_array().unwrap().clone();
    assets.push(json!({"name": "SHA256SUMS", "digest": digest}));
    let mut rules = verifier_rules(
        Some(json!({"draft": false, "immutable": true, "assets": assets})),
        HEAD,
        None,
        ASSET,
    );
    rules[2]["args"][6] = json!("SHA256SUMS");
    rules[2]["files"] = json!({"SHA256SUMS": String::from_utf8(ASSET.to_vec()).unwrap()});
    rules[3]["args"][2] = json!("SHA256SUMS");
    rules[3]["args"][6] = json!("ryanduguid/release-policy/.github/workflows/release-binary.yml");
    with_gh(rules.clone(), || cc::GhCli.verify_provenance(&canary)).unwrap();
    rules[0] = verifier_rules(
        Some(json!({"draft": false, "immutable": true, "assets": tars})),
        HEAD,
        None,
        ASSET,
    )[0]
    .clone();
    assert_eq!(
        with_gh(rules, || cc::GhCli.verify_provenance(&canary)),
        Err(Failure::Runtime(
            "release v1.2.3 has 0 SHA256SUMS assets, expected 1".into()
        ))
    );
}

#[test]
fn archive_provenance_is_signed_by_the_archive_publisher() {
    let canary = parse(&manifest("archive", "v1.2.3", json!({})))
        .unwrap()
        .remove(0);
    let mut rules = verifier_rules(None, HEAD, None, ASSET);
    // The Python signer does not vouch for an archive release.
    let python_signed = with_gh(rules.clone(), || cc::GhCli.verify_provenance(&canary));
    assert!(
        matches!(&python_signed, Err(Failure::Runtime(m)) if m.contains("no rule")),
        "{python_signed:?}"
    );
    rules[3]["args"][6] = json!("ryanduguid/release-policy/.github/workflows/publish-archives.yml");
    with_gh(rules, || cc::GhCli.verify_provenance(&canary)).unwrap();
}

#[test]
fn release_assets_must_be_a_list() {
    let release = |assets: Option<Value>| {
        let mut document = json!({"draft": false, "immutable": true});
        if let Some(assets) = assets {
            document["assets"] = assets;
        }
        verifier_rules(Some(document), HEAD, None, ASSET)
    };
    // An absent, empty, mapping or string listing holds no asset mapping.
    for assets in [
        None,
        Some(json!([])),
        Some(json!({"a": 1})),
        Some(json!("x")),
    ] {
        assert_eq!(
            verify(release(assets.clone())),
            Err(Failure::Runtime(
                "release v1.2.3 has 0 .tar.gz assets, expected 1".into()
            )),
            "{assets:?}"
        );
    }
    for (assets, kind) in [
        (json!(5), "int"),
        (json!(true), "bool"),
        (json!(1.5), "float"),
    ] {
        assert_eq!(
            verify(release(Some(assets))),
            Err(Failure::Unexpected(format!(
                "TypeError: '{kind}' object is not iterable"
            )))
        );
    }
}

#[test]
fn a_download_that_writes_no_asset_is_an_unexpected_failure() {
    let mut rules = verifier_rules(None, HEAD, None, ASSET);
    rules[2].as_object_mut().unwrap().remove("files");
    match verify(rules) {
        Err(Failure::Unexpected(message)) => {
            assert!(message.starts_with("[Errno 2] "), "{message}");
            assert!(message.ends_with("pkg-1.2.3.tar.gz'"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn main_refuses_an_unreadable_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("canaries.json");
    std::fs::write(&path, b"\xff").unwrap();
    let out = support::cli(
        dir.path(),
        &["check-canaries", "--manifest", &path.to_string_lossy()],
        "",
    );
    assert_eq!(out.code, 1);
    assert!(out.stdout.is_empty());
    assert!(
        out.stderr.starts_with("check_canaries: ") && out.stderr.contains("must be valid UTF-8"),
        "{}",
        out.stderr
    );
}

#[test]
fn main_live_audit_fails_each_family_github_will_not_answer() {
    let fake = FakeGh::new(json!([]));
    let out = fake.run(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        &["check-canaries", "--live"],
        "",
    );
    assert_eq!(out.code, 1, "{}", out.stderr);
    assert!(out.stderr.is_empty(), "{}", out.stderr);
    // The manifest itself may warn about a pin without release evidence;
    // every other line must be a failure.
    let lines = out.stdout.lines().collect::<Vec<_>>();
    assert!(
        lines
            .iter()
            .all(|l| l.starts_with("FAIL ") || l.starts_with("WARN ")),
        "{lines:?}"
    );
    for family in ["archive", "binary", "python", "skills", "verify"] {
        let prefix = format!("FAIL {family} (");
        assert!(
            lines.iter().any(|l| l.starts_with(&prefix)),
            "{family}: {lines:?}"
        );
    }
}

#[test]
fn main_live_audit_without_gh_is_an_unexpected_error() {
    let empty = tempfile::tempdir().unwrap();
    let out = support::cli_env(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        &["check-canaries", "--live"],
        "",
        &[("PATH", &empty.path().to_string_lossy())],
    );
    assert_eq!(out.code, 1);
    assert!(out.stdout.is_empty());
    let expected = if cfg!(windows) {
        "check_canaries: unexpected error: program not found\n"
    } else {
        "check_canaries: unexpected error: [Errno 2] No such file or directory: 'gh'\n"
    };
    assert_eq!(out.stderr, expected);
}

/// A fake `gh` under which the live audit of the 5 families in their own
/// repositories finds nothing wrong, except that python's recorded run used
/// `OLDER_SHA`: one warning and nothing else.
fn one_warning_audit() -> (Value, Value) {
    let include = |endpoint: String, value: Value| {
        rule(
            &["api", "--include", &endpoint],
            &format!("HTTP/2.0 200 OK\n\n{value}"),
            "",
            0,
        )
    };
    let compare = format!("repos/ryanduguid/release-policy/compare/main...{SHA}");
    let mut rules = vec![include(compare, json!({"status": "identical"}))];
    let mut families = Vec::new();
    for family in ["archive", "binary", "python", "skills", "verify"] {
        let repository = format!("ryanduguid/{family}-example");
        let api = |path: &str| format!("repos/{repository}/{path}");
        let reference = if family == "verify" { "main" } else { "v1.2.3" };
        let evidence = if family == "python" { OLDER_SHA } else { SHA };
        let mut entry =
            manifest_with(SHA, evidence, family, reference, json!({}))["families"][0].clone();
        entry["repository"] = json!(repository);
        families.push(entry);
        let recorded = run_payload(evidence, 123, family, json!(reference));
        rules.push(rule(
            &[
                "api",
                "-H",
                "Accept: application/vnd.github.raw+json",
                &api("contents/.github/workflows/release.yml?ref=main"),
            ],
            &pin(family),
            "",
            0,
        ));
        rules.push(include(api("actions/runs/123"), recorded.clone()));
        rules.push(include(
            api("actions/workflows/release.yml/runs?status=success&per_page=100&page=1"),
            json!({"workflow_runs": [recorded]}),
        ));
        if family == "verify" {
            continue;
        }
        let asset = if family == "binary" {
            "SHA256SUMS"
        } else {
            "pkg-1.2.3.tar.gz"
        };
        let digest = format!("sha256:{}", release_policy::common::sha256(ASSET));
        let signer = match family {
            "binary" => "release-binary.yml",
            "python" => "release-python.yml",
            _ => "publish-archives.yml",
        };
        let verified = json!([{"verificationResult": {"signature": {"certificate": {
            "runInvocationURI": format!("https://github.com/{repository}/actions/runs/123/attempts/1")
        }}}}]);
        rules.extend([
            include(
                api("releases/tags/v1.2.3"),
                json!({"draft": false, "immutable": true, "assets": [{"name": asset, "digest": digest}]}),
            ),
            include(
                api("git/ref/tags/v1.2.3"),
                json!({"object": {"type": "commit", "sha": HEAD}}),
            ),
            json!({"args": ["release", "download", "v1.2.3", "--repo", repository, "--pattern", asset, "--dir", "<dir>"],
                   "stdout": "", "stderr": "", "code": 0,
                   "files": {asset: String::from_utf8(ASSET.to_vec()).unwrap()}}),
            rule(
                &["attestation", "verify", asset, "--repo", &repository, "--signer-workflow",
                  &format!("ryanduguid/release-policy/.github/workflows/{signer}"), "--signer-digest", evidence,
                  "--source-ref", "refs/tags/v1.2.3", "--source-digest", HEAD, "--deny-self-hosted-runners", "--predicate-type",
                  cc::SLSA_PROVENANCE, "--format", "json"],
                &verified.to_string(),
                "",
                0,
            ),
            include(
                api("releases?per_page=100&page=1"),
                json!([{"tag_name": "v1.2.3", "draft": false, "published_at": RECORDED}]),
            ),
            include(
                api("rulesets?targets=tag&per_page=100"),
                json!([{"id": 7, "enforcement": "active"}]),
            ),
            include(
                api("rulesets/7"),
                ruleset(json!({"include": ["refs/tags/v*"], "exclude": []})),
            ),
        ]);
    }
    (json!({"schema": 1, "families": families}), json!(rules))
}

#[test]
fn require_current_evidence_on_the_command_line_fails_a_warning() {
    let (document, rules) = one_warning_audit();
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("canaries.json");
    let options = pyjson::Dump {
        indent: Some(2),
        sort_keys: true,
        ensure_ascii: true,
    };
    std::fs::write(
        &manifest,
        format!("{}\n", pyjson::dumps(&to_json(&document), options)),
    )
    .unwrap();
    let fake = FakeGh::new(rules);
    let warning = format!(
        "WARN python (ryanduguid/python-example): current pin lacks release evidence; latest success used {OLDER_SHA}\n"
    );
    let lenient = fake.run(dir.path(), &["check-canaries", "--live"], "");
    assert_eq!(
        (lenient.code, lenient.stdout.as_str()),
        (
            0,
            format!("{warning}canary audit passed: 5 families\n").as_str()
        ),
        "{}",
        lenient.stderr
    );
    let strict = fake.run(
        dir.path(),
        &["check-canaries", "--live", "--require-current-evidence"],
        "",
    );
    assert_eq!(
        (strict.code, strict.stdout.as_str()),
        (1, warning.as_str()),
        "{}",
        strict.stderr
    );
    // Only the live audit reads evidence, so the flag alone must not pass.
    let offline = fake.run(
        dir.path(),
        &["check-canaries", "--require-current-evidence"],
        "",
    );
    assert_eq!((offline.code, offline.stdout.as_str()), (2, ""));
    assert!(offline.stderr.contains("--live"), "{}", offline.stderr);
}

/// The python audit once run 456 has released v1.2.4, then its refresh.
///
/// `listed` is run 456 in the run listing and `detail` its own record.
fn refreshed(
    document: &Value,
    listed: Option<&Value>,
    detail: Result<&Value, &'static str>,
    declared: &str,
    verifier: Verifier,
    now: Timestamp,
) -> Result<cc::Refresh, Vec<String>> {
    // The recorded tag, v1.2.3 in the family's namespace.
    let recorded = document["families"][0]["evidence"]["ref"].as_str().unwrap();
    let (recorded, released) = (recorded.to_owned(), recorded.replace("1.2.3", "1.2.4"));
    let runs = listed.into_iter().cloned().chain([run(&recorded)]);
    let runs = runs.collect::<Vec<_>>();
    let detail = detail.cloned();
    let mut fake = Fake {
        json: move |endpoint: &str| {
            if endpoint.contains("/rulesets?") {
                body(json!([{"id": 7, "enforcement": "active"}]))
            } else if endpoint.contains("/rulesets/") {
                body(ruleset(json!({"include": ["~ALL"], "exclude": []})))
            } else if endpoint.contains("/compare/") {
                body(json!({"status": "identical"}))
            } else if endpoint.contains("/releases?") {
                body(json!([
                    {"tag_name": recorded, "draft": false, "published_at": RECORDED},
                    {"tag_name": released, "draft": false, "published_at": LATER},
                ]))
            } else if endpoint.ends_with("/actions/runs/123") {
                if now > before_expiry() {
                    Reply::Fail("HTTP 404", Some(404))
                } else {
                    body(run(&recorded))
                }
            } else if endpoint.ends_with("/actions/runs/456") {
                detail
                    .clone()
                    .map_or_else(|e| Reply::Fail(e, Some(502)), body)
            } else {
                listing(runs.clone())
            }
        },
        pin: declared.into(),
        verifier: Some(verifier),
        requests: Vec::new(),
    };
    let canaries = parse(document).unwrap();
    let found = cc::check_live(&canaries, &mut fake, true, now).unwrap();
    cc::refresh(&canaries, &found, &mut fake, now).unwrap()
}

const LATER: &str = "2026-09-27T00:00:00Z";
const NEWER_HEAD: &str = "4444444444444444444444444444444444444444";

/// Run 456, which released v1.2.4 from another commit on the current pin.
fn newer_run(fields: Value) -> Value {
    let mut run = run_payload(SHA, 456, "python", json!("v1.2.4"));
    run["head_sha"] = json!(NEWER_HEAD);
    run["run_started_at"] = json!(LATER);
    for (key, value) in fields.as_object().unwrap() {
        run[key] = value.clone();
    }
    run
}

#[test]
fn a_newer_release_that_passes_every_check_is_recorded() {
    // An expired record is overtaken by the published release alone.
    for (namespace, fields, now) in [
        ("", json!({}), before_expiry()),
        ("", json!({}), after_expiry()),
        ("mcp/", json!({"tag_prefix": "mcp"}), before_expiry()),
    ] {
        let (old, new) = (format!("{namespace}v1.2.3"), format!("{namespace}v1.2.4"));
        let document = manifest("python", &old, fields);
        let mut expected = document.clone();
        expected["families"][0]["evidence"] = json!({
            "run_id": 456, "head_sha": NEWER_HEAD, "ref": new, "policy_sha": SHA, "started_at": LATER,
        });
        let newer = newer_run(json!({"head_branch": new}));
        let refresh = refreshed(
            &document,
            Some(&newer),
            Ok(&newer),
            &pin("python"),
            accept().unwrap(),
            now,
        )
        .unwrap();
        let written = std::str::from_utf8(&refresh.manifest).unwrap();
        assert!(pyjson::loads(written).unwrap().py_eq(&to_json(&expected)));
        assert_eq!(
            refresh.changes,
            [format!(
                "python (ryanduguid/example): {old} to {new}, run https://github.com/ryanduguid/example/actions/runs/456, source commit {NEWER_HEAD}, policy pin {SHA}"
            )]
        );
        assert!(refresh.audit.errors.is_empty() && refresh.audit.warnings.is_empty());
    }
}

#[test]
fn a_newer_release_is_not_recorded_unless_its_own_evidence_verifies() {
    let newer = newer_run(json!({}));
    let older_pin = run_payload(OLDER_SHA, 456, "python", json!("v1.2.4"));
    let older_pin = newer_run(json!({"referenced_workflows": older_pin["referenced_workflows"]}));
    let cases: [(Option<Value>, Result<Value, &str>, &str); 9] = [
        // The run's own record disagrees with the listing, or cannot be read.
        (
            Some(newer.clone()),
            Ok(newer_run(json!({"conclusion": "failure"}))),
            "evidence run conclusion 'failure' != 'success'",
        ),
        (
            Some(newer.clone()),
            Ok(newer_run(json!({"head_sha": HEAD}))),
            "evidence run head_sha",
        ),
        (
            Some(newer.clone()),
            Err("HTTP 502"),
            "could not read evidence run: HTTP 502",
        ),
        (
            Some(newer.clone()),
            Ok(older_pin.clone()),
            "evidence policy pin",
        ),
        // The release did not run the pin the consumer declares today.
        (
            Some(older_pin.clone()),
            Ok(older_pin),
            "current pin lacks release evidence",
        ),
        // The listing gives no usable evidence.
        (
            Some(newer_run(json!({"referenced_workflows": []}))),
            Ok(newer.clone()),
            "python.evidence.policy_sha must be",
        ),
        (
            Some(newer_run(json!({"head_sha": null}))),
            Ok(newer.clone()),
            "python.evidence.head_sha must be",
        ),
        (
            Some(newer_run(json!({"head_branch": "v1.2.5"}))),
            Ok(newer_run(json!({"head_branch": "v1.2.5"}))),
            "is overtaken by release 'v1.2.4'",
        ),
        // A release was published without a successful run to show for it.
        (
            None,
            Ok(newer.clone()),
            "latest successful run 123 did not start after the recorded run",
        ),
    ];
    for (listed, detail, reason) in cases {
        let errors = refreshed(
            &python(),
            listed.as_ref(),
            detail.as_ref().map_err(|e| *e),
            &pin("python"),
            accept().unwrap(),
            before_expiry(),
        )
        .unwrap_err();
        assert!(has(&errors, reason), "{errors:?} lacks {reason:?}");
        assert!(
            errors
                .iter()
                .all(|e| e.starts_with("refreshed record refused: "))
        );
    }

    let unsigned: Verifier = Box::new(|canary| {
        if canary.evidence.reference == "v1.2.4" {
            Err("no verified attestation".into())
        } else {
            Ok(())
        }
    });
    let errors = refreshed(
        &python(),
        Some(&newer),
        Ok(&newer),
        &pin("python"),
        unsigned,
        before_expiry(),
    )
    .unwrap_err();
    assert_eq!(
        errors,
        [
            "refreshed record refused: python (ryanduguid/example): release provenance not verified: no verified attestation"
        ]
    );
}

#[test]
fn any_other_finding_refuses_the_refresh() {
    let newer = newer_run(json!({}));
    let mut wrong_head = python();
    wrong_head["families"][0]["evidence"]["head_sha"] = json!(NEWER_HEAD);
    let unsigned: Verifier = Box::new(|canary| {
        if canary.evidence.reference == "v1.2.3" {
            Err("no verified attestation".into())
        } else {
            Ok(())
        }
    });
    for (document, declared, verifier) in [
        // A drifted pin, a recorded run that no longer matches and recorded
        // provenance that no longer verifies.
        (
            python(),
            pin("python").replace(SHA, OLDER_SHA),
            accept().unwrap(),
        ),
        (wrong_head, pin("python"), accept().unwrap()),
        (python(), pin("python"), unsigned),
    ] {
        let refused = refreshed(
            &document,
            Some(&newer),
            Ok(&newer),
            &declared,
            verifier,
            before_expiry(),
        );
        assert!(refused.unwrap_err().is_empty());
    }
    // With nothing overtaken there is nothing to record.
    let mut fake = UnexpectedLive;
    let nothing = cc::refresh(
        &parse(&python()).unwrap(),
        &CheckResult::default(),
        &mut fake,
        before_expiry(),
    );
    assert!(nothing.unwrap().unwrap_err().is_empty());
}

#[test]
fn an_unreadable_run_listing_refuses_the_refresh() {
    let found = CheckResult {
        errors: vec!["overtaken".into()],
        overtaken: vec!["python".into()],
        ..CheckResult::default()
    };
    let canaries = parse(&python()).unwrap();
    let mut fake = Fake {
        json: |_: &str| Reply::Fail("HTTP 502", Some(502)),
        pin: pin("python"),
        verifier: accept(),
        requests: Vec::new(),
    };
    let refused = cc::refresh(&canaries, &found, &mut fake, before_expiry()).unwrap();
    assert_eq!(
        refused.unwrap_err(),
        [
            "refreshed record refused: python (ryanduguid/example): could not read latest successes: HTTP 502"
        ]
    );
}

#[test]
fn refresh_allows_unchanged_warnings_on_unmodified_families_only() {
    let (mut document, mut rules) = overtaken_audit();
    // Make archive (families[0]) carry a pre-existing pin-evidence warning whilst python is overtaken.
    document["families"][0]["evidence"]["policy_sha"] = json!(OLDER_SHA);
    for rule in &mut rules {
        let raw = rule.to_string();
        if raw.contains("archive-example")
            && raw.contains(SHA)
            && (rule["args"][0] == "attestation"
                || rule["stdout"]
                    .as_str()
                    .is_some_and(|s| s.contains("referenced_workflows")))
        {
            *rule = serde_json::from_str(&raw.replace(SHA, OLDER_SHA)).unwrap();
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let options = pyjson::Dump {
        indent: Some(2),
        sort_keys: true,
        ensure_ascii: true,
    };
    let canonical = |doc: &Value| format!("{}\n", pyjson::dumps(&to_json(doc), options));
    std::fs::write(dir.path().join("canaries.json"), canonical(&document)).unwrap();
    let fake = FakeGh::new(json!(rules));
    let written = dir.path().join("refreshed.json");
    let plain = fake.run(
        dir.path(),
        &["check-canaries", "--live", "--require-current-evidence"],
        "",
    );
    assert_eq!(plain.code, 1);
    assert!(plain.stdout.contains("WARN archive ("));
    assert!(
        plain
            .stdout
            .contains("WARN NEWER_RELEASE_REVIEW_REQUIRED: python (")
    );
    assert!(!plain.stdout.contains("FAIL") && !written.exists());
    let res = fake.run(
        dir.path(),
        &[
            "check-canaries",
            "--live",
            "--require-current-evidence",
            "--refresh",
            "refreshed.json",
        ],
        "",
    );
    assert_eq!(res.code, 1, "{}", res.stderr);
    assert!(
        res.stdout
            .contains("REFRESH python (ryanduguid/python-example): v1.2.3 to v1.2.4"),
        "{}",
        res.stdout
    );
    assert!(
        res.stdout.contains(
            "WARN archive (ryanduguid/archive-example): current pin lacks release evidence"
        ),
        "{}",
        res.stdout
    );
    assert!(
        !res.stdout.contains("refreshed record refused"),
        "{}",
        res.stdout
    );
    let mut expected = document.clone();
    expected["families"][2]["evidence"] = json!({
        "run_id": 456, "head_sha": HEAD, "ref": "v1.2.4", "policy_sha": SHA, "started_at": LATER,
    });
    assert_eq!(
        std::fs::read_to_string(&written).unwrap(),
        canonical(&expected)
    );

    // A warning on a refreshed family refuses the refresh, even one already found.
    let mut warn_doc = python();
    warn_doc["families"][0]["current_policy_sha"] = json!(SHA);
    warn_doc["families"][0]["evidence"]["policy_sha"] = json!(OLDER_SHA);
    let single = parse(&warn_doc).unwrap();
    let found_new = CheckResult {
        errors: vec!["overtaken".into()],
        overtaken: vec!["python".into()],
        warnings: vec![format!(
            "python (ryanduguid/example): current pin lacks release evidence; latest success used {OLDER_SHA}"
        )],
        notices: vec![],
    };
    let mut mismatched = newer_run(json!({}));
    mismatched["referenced_workflows"] =
        run_payload(OLDER_SHA, 456, "python", json!("v1.2.4"))["referenced_workflows"].clone();
    let mut fake_new = Fake {
        json: move |endpoint: &str| {
            if endpoint.contains("/rulesets?") {
                body(json!([{"id": 7, "enforcement": "active"}]))
            } else if endpoint.contains("/rulesets/") {
                body(ruleset(json!({"include": ["~ALL"], "exclude": []})))
            } else if endpoint.contains("/compare/") {
                body(json!({"status": "identical"}))
            } else if endpoint.contains("/releases?") {
                body(json!([
                    {"tag_name": "v1.2.3", "draft": false, "published_at": RECORDED},
                    {"tag_name": "v1.2.4", "draft": false, "published_at": LATER},
                ]))
            } else if endpoint.ends_with("/actions/runs/456") {
                body(mismatched.clone())
            } else {
                listing(vec![mismatched.clone(), run("v1.2.3")])
            }
        },
        pin: pin("python"),
        verifier: accept(),
        requests: Vec::new(),
    };
    let refused_on_refreshed = cc::refresh(&single, &found_new, &mut fake_new, before_expiry())
        .unwrap()
        .unwrap_err();
    assert_eq!(
        refused_on_refreshed,
        [format!(
            "refreshed record refused: python (ryanduguid/example): current pin lacks release evidence; latest success used {OLDER_SHA}"
        )]
    );

    // A warning on an unchanged family that was NOT in found.warnings refuses refresh too.
    let mut archive_doc = manifest_with(
        SHA,
        OLDER_SHA,
        "archive",
        "v1.2.3",
        json!({"repository": "ryanduguid/archive-example"}),
    );
    let python_doc = manifest(
        "python",
        "v1.2.3",
        json!({"repository": "ryanduguid/python-example"}),
    );
    archive_doc["families"]
        .as_array_mut()
        .unwrap()
        .push(python_doc["families"][0].clone());
    let two = parse(&archive_doc).unwrap();
    let newer = newer_run(json!({}));
    let archive_run = run_payload(OLDER_SHA, 123, "archive", json!("v1.2.3"));
    let mut fake_unseen_warn = Fake {
        json: move |endpoint: &str| {
            if endpoint.contains("/rulesets?") {
                body(json!([{"id": 7, "enforcement": "active"}]))
            } else if endpoint.contains("/rulesets/") {
                body(ruleset(json!({"include": ["~ALL"], "exclude": []})))
            } else if endpoint.contains("/compare/") {
                body(json!({"status": "identical"}))
            } else if endpoint.contains("/archive-example/releases?") {
                body(json!([
                    {"tag_name": "v1.2.3", "draft": false, "published_at": RECORDED},
                ]))
            } else if endpoint.contains("/releases?") {
                body(json!([
                    {"tag_name": "v1.2.3", "draft": false, "published_at": RECORDED},
                    {"tag_name": "v1.2.4", "draft": false, "published_at": LATER},
                ]))
            } else if endpoint.ends_with("/actions/runs/456") {
                body(newer.clone())
            } else if endpoint.ends_with("/actions/runs/123") {
                body(archive_run.clone())
            } else if endpoint.contains("/archive-example/") {
                listing(vec![archive_run.clone()])
            } else {
                listing(vec![newer.clone(), run("v1.2.3")])
            }
        },
        pin: pin("archive") + &pin("python"),
        verifier: accept(),
        requests: Vec::new(),
    };
    let found_without_archive_warn = CheckResult {
        errors: vec!["overtaken".into()],
        overtaken: vec!["python".into()],
        warnings: vec![],
        notices: vec![],
    };
    let refused_unseen = cc::refresh(
        &two,
        &found_without_archive_warn,
        &mut fake_unseen_warn,
        before_expiry(),
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(
        refused_unseen,
        [format!(
            "refreshed record refused: archive (ryanduguid/archive-example): current pin lacks release evidence; latest success used {OLDER_SHA}"
        )]
    );
}

/// `one_warning_audit` once python has released v1.2.4 from run 456 on its
/// current pin. The first rule that matches answers, so the newer release's
/// listings hide the recorded one's.
fn overtaken_audit() -> (Value, Vec<Value>) {
    let (document, rules) = one_warning_audit();
    let rules = rules.as_array().unwrap().clone();
    let newer = rules
        .iter()
        .map(Value::to_string)
        .filter(|rule| rule.contains("python-example"))
        .map(|rule| {
            let rule = rule
                .replace("1.2.3", "1.2.4")
                .replace("runs/123", "runs/456")
                .replace(":123,", ":456,")
                .replace(OLDER_SHA, SHA)
                .replace(RECORDED, LATER);
            serde_json::from_str(&rule).unwrap()
        })
        .collect::<Vec<_>>();
    (document, newer.into_iter().chain(rules).collect())
}

#[test]
fn refresh_on_the_command_line_writes_only_a_verified_record() {
    let (document, rules) = overtaken_audit();
    let dir = tempfile::tempdir().unwrap();
    let options = pyjson::Dump {
        indent: Some(2),
        sort_keys: true,
        ensure_ascii: true,
    };
    let canonical = |document: &Value| format!("{}\n", pyjson::dumps(&to_json(document), options));
    let manifest = dir.path().join("canaries.json");
    std::fs::write(&manifest, canonical(&document)).unwrap();
    let fake = FakeGh::new(json!(rules));
    let audit = ["check-canaries", "--live", "--require-current-evidence"];
    let refresh = [&audit[..], &["--refresh", "refreshed.json"]].concat();
    let written = dir.path().join("refreshed.json");

    // A read-only audit verifies the same evidence without writing a manifest.
    let plain = fake.run(dir.path(), &audit, "");
    assert_eq!(plain.code, 0, "{}{}", plain.stdout, plain.stderr);
    assert_eq!(
        plain
            .stdout
            .matches("NEWER_RELEASE_REVIEW_REQUIRED")
            .count(),
        1
    );
    assert!(plain.stdout.contains(&format!(
        "WARN NEWER_RELEASE_REVIEW_REQUIRED: python (ryanduguid/python-example): v1.2.3 to v1.2.4, run https://github.com/ryanduguid/python-example/actions/runs/456, source commit {HEAD}, policy pin {SHA}"
    )));
    assert!(plain.stdout.contains("canary audit passed: 5 families"));
    assert!(!plain.stdout.contains("REFRESH") && !written.exists());
    assert_eq!(
        std::fs::read_to_string(&manifest).unwrap(),
        canonical(&document)
    );

    let passed = fake.run(dir.path(), &refresh, "");
    assert_eq!(
        (passed.code, passed.stdout.as_str()),
        (
            0,
            format!("REFRESH python (ryanduguid/python-example): v1.2.3 to v1.2.4, run https://github.com/ryanduguid/python-example/actions/runs/456, source commit {HEAD}, policy pin {SHA}\ncanary audit passed: 5 families\n").as_str()
        ),
        "{}",
        passed.stderr
    );
    let mut expected = document.clone();
    expected["families"][2]["evidence"] = json!({
        "run_id": 456, "head_sha": HEAD, "ref": "v1.2.4", "policy_sha": SHA, "started_at": LATER,
    });
    assert_eq!(
        std::fs::read_to_string(&written).unwrap(),
        canonical(&expected)
    );
    assert_eq!(
        std::fs::read_to_string(&manifest).unwrap(),
        canonical(&document)
    );

    let unwritable = [&audit[..], &["--refresh", "."]].concat();
    let failed = fake.run(dir.path(), &unwritable, "");
    assert_eq!((failed.code, failed.stdout.as_str()), (1, ""));
    assert!(
        failed
            .stderr
            .starts_with("check_canaries: unexpected error: ")
    );

    std::fs::remove_file(&written).unwrap();
    // The newer Python release verifies, then a different family fails the second audit.
    let mut unavailable = rules.clone();
    let skills = unavailable
        .iter_mut()
        .find(|r| r["args"][2] == "repos/ryanduguid/skills-example/actions/runs/123")
        .unwrap();
    skills["sequence"] = json!([skills, {"code": 1, "stderr": "HTTP 502"}]);
    for args in [&audit[..], &refresh] {
        let refused = FakeGh::new(json!(unavailable)).run(dir.path(), args, "");
        assert_eq!(refused.code, 1, "{}", refused.stderr);
        assert!(refused.stdout.contains(
            "FAIL refreshed record refused: skills (ryanduguid/skills-example): could not read evidence run: HTTP 502"
        ), "{}", refused.stdout);
        assert!(
            !refused
                .stdout
                .contains("WARN NEWER_RELEASE_REVIEW_REQUIRED")
        );
        assert!(!written.exists());
    }

    // Evidence signed by a different workflow cannot authorise the newer release.
    let mut wrong_signer = rules.clone();
    for rule in &mut wrong_signer {
        if rule["args"][0] == "attestation" && rule["args"][2] == "pkg-1.2.4.tar.gz" {
            rule["args"][6] =
                json!("ryanduguid/release-policy/.github/workflows/release-binary.yml");
        }
    }
    fake.set_rules(json!(wrong_signer));
    let unsigned = fake.run(dir.path(), &audit, "");
    assert_eq!(unsigned.code, 1);
    assert!(unsigned.stdout.contains("release provenance not verified"));

    // The newer release's attestation does not verify.
    let mut spoiled = rules;
    for rule in &mut spoiled {
        if rule["args"][0] == "attestation" && rule["args"].to_string().contains("v1.2.4") {
            rule["code"] = json!(1);
            rule["stderr"] = json!("no attestations found");
        }
    }
    fake.set_rules(json!(spoiled));
    let rejected = fake.run(dir.path(), &audit, "");
    let refused = fake.run(dir.path(), &refresh, "");
    assert_eq!(rejected.code, 1);
    assert_eq!(rejected.stdout, refused.stdout);
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    for expected in [
        "FAIL python (ryanduguid/python-example): NEWER_RELEASE_REVIEW_REQUIRED",
        "FAIL refreshed record refused: python (ryanduguid/python-example): release provenance not verified: no attestations found\n",
    ] {
        assert!(refused.stdout.contains(expected), "{}", refused.stdout);
    }
    assert!(!refused.stdout.contains("REFRESH") && !written.exists());

    let offline = fake.run(dir.path(), &["check-canaries", "--refresh", "x"], "");
    assert_eq!(offline.code, 2, "{}", offline.stderr);
}

// LockedTagAdmissionTests

const POLICY: &str = "repos/ryanduguid/release-policy";
const TAG_SHA: &str = "4444444444444444444444444444444444444444";
const TREE: &str = "5555555555555555555555555555555555555555";
const CARRIER: &str = "6666666666666666666666666666666666666666";
const UNRELATED: &str = "7777777777777777777777777777777777777777";
const UNRELATED_TREE: &str = "8888888888888888888888888888888888888888";

fn carrier(sha: Value, tree: Value) -> Value {
    json!({"sha": sha, "commit": {"tree": {"sha": tree}}})
}

fn unrelated() -> Value {
    carrier(json!(UNRELATED), json!(UNRELATED_TREE))
}

/// The reads of a pin that a history rewrite took off main; `tags: None` fails.
struct Rewrite {
    failed_read: Option<String>,
    ruleset: Value,
    tags: Option<Value>,
    tag_status: Value,
    pin_commit: Value,
    history: Vec<Value>,
    main_compare: Result<Value, &'static str>,
}

fn rewrite() -> Rewrite {
    Rewrite {
        failed_read: None,
        ruleset: ruleset(json!({"include": ["refs/tags/v*"], "exclude": []})),
        tags: Some(json!([{"name": "v0.3.0", "commit": {"sha": TAG_SHA}}])),
        tag_status: json!("behind"),
        pin_commit: json!({"tree": {"sha": TREE}}),
        history: vec![json!([carrier(json!(CARRIER), json!(TREE))])],
        main_compare: Ok(json!({"status": "diverged"})),
    }
}

fn rewritten(answers: Rewrite) -> (CheckResult, Vec<String>) {
    let history_page = format!("{POLICY}/commits?sha=main&per_page=100&page=");
    let mut fake = Fake {
        json: move |endpoint: &str| {
            if answers.failed_read.as_deref() == Some(endpoint) {
                Reply::Fail("HTTP 502", None)
            } else if endpoint == format!("{POLICY}/compare/main...{SHA}") {
                match &answers.main_compare {
                    Ok(value) => body(value.clone()),
                    Err(message) => Reply::Fail(message, None),
                }
            } else if endpoint == format!("{POLICY}/rulesets?targets=tag&per_page=100") {
                body(json!([{"id": 7, "enforcement": "active"}]))
            } else if endpoint == format!("{POLICY}/rulesets/7") {
                body(answers.ruleset.clone())
            } else if endpoint == format!("{POLICY}/tags?per_page=100") {
                match &answers.tags {
                    Some(tags) => body(tags.clone()),
                    None => Reply::Fail("HTTP 502", None),
                }
            } else if endpoint == format!("{POLICY}/compare/{TAG_SHA}...{SHA}") {
                body(json!({"status": answers.tag_status}))
            } else if endpoint == format!("{POLICY}/git/commits/{SHA}") {
                body(answers.pin_commit.clone())
            } else if let Some(page) = endpoint.strip_prefix(&history_page) {
                body(answers.history[page.parse::<usize>().unwrap() - 1].clone())
            } else if endpoint.ends_with("/actions/runs/123") {
                body(run("v1.2.3"))
            } else {
                listing(vec![run("v1.2.3")])
            }
        },
        pin: pin("python"),
        verifier: None,
        requests: Vec::new(),
    };
    let result = cc::check_live(
        &parse(&python()).unwrap(),
        &mut fake,
        false,
        before_expiry(),
    )
    .unwrap();
    (result, fake.requests)
}

fn admitted() -> String {
    format!(
        "python (ryanduguid/example): current pin {SHA} is off release-policy main; locked release tag v0.3.0 reaches it and main commit {CARRIER} carries its tree, so repin to {CARRIER}"
    )
}

#[test]
fn a_locked_tag_admits_a_rewritten_pin_whose_tree_main_kept() {
    let (result, requests) = rewritten(rewrite());
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert!(result.warnings.is_empty());
    assert_eq!(result.notices, vec![admitted()]);
    assert!(requests.contains(&format!("{POLICY}/rulesets?targets=tag&per_page=100")));
    assert!(requests.contains(&format!("{POLICY}/compare/{TAG_SHA}...{SHA}")));
}

#[test]
fn an_unreadable_admission_dependency_refuses_the_pin_and_stops_the_search() {
    for path in [
        format!("compare/{TAG_SHA}...{SHA}"),
        format!("git/commits/{SHA}"),
        "commits?sha=main&per_page=100&page=1".to_owned(),
    ] {
        let endpoint = format!("{POLICY}/{path}");
        let (result, requests) = rewritten(Rewrite {
            failed_read: Some(endpoint.clone()),
            ..rewrite()
        });
        assert_eq!(
            result.errors,
            vec![format!(
                "python (ryanduguid/example): current pin {SHA} is not reachable from release-policy main (compare status 'diverged'), and no locked release tag admits it: could not read release-policy tags or history: HTTP 502"
            )]
        );
        assert!(result.notices.is_empty());
        assert_eq!(
            requests.iter().rfind(|request| request.starts_with(POLICY)),
            Some(&endpoint)
        );
    }
}

#[test]
fn the_carrier_may_sit_on_a_later_page_of_main() {
    let (result, _) = rewritten(Rewrite {
        history: vec![
            Value::Array(vec![unrelated(); 100]),
            json!([carrier(json!(CARRIER), json!(TREE))]),
        ],
        ..rewrite()
    });
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(result.notices, vec![admitted()]);
}

#[test]
fn an_unseen_policy_bypass_list_is_a_notice() {
    let mut hidden = ruleset(json!({"include": ["refs/tags/v*"], "exclude": []}));
    hidden["bypass_actors"] = Value::Null;
    let (result, _) = rewritten(Rewrite {
        ruleset: hidden,
        ..rewrite()
    });
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    assert_eq!(
        result.notices,
        vec![
            "release-policy: this token cannot see the bypass list of tag ruleset 7, so its bypass actors were not checked".to_owned(),
            admitted(),
        ]
    );
}

fn assert_refused(cases: impl IntoIterator<Item = (Rewrite, String)>) {
    for (answers, reason) in cases {
        let (result, _) = rewritten(answers);
        assert_eq!(
            result.errors,
            vec![format!(
                "python (ryanduguid/example): current pin {SHA} is not reachable from release-policy main (compare status 'diverged'), and no locked release tag admits it: {reason}"
            )]
        );
        assert!(result.notices.is_empty(), "{:?}", result.notices);
    }
}

#[test]
fn unlocked_or_unreadable_tags_admit_nothing() {
    let mut unlocked = ruleset(json!({"include": ["refs/tags/v*"], "exclude": []}));
    unlocked["rules"] = json!([{"type": "update"}]);
    assert_refused([
        (
            Rewrite {
                ruleset: unlocked,
                ..rewrite()
            },
            "release-policy: no recognised active tag ruleset without bypass actors blocks update and deletion of refs/tags/v*".to_owned(),
        ),
        (
            Rewrite {
                tags: Some(json!({})),
                ..rewrite()
            },
            "release-policy tag listing is not a list".to_owned(),
        ),
        (
            Rewrite {
                tags: None,
                ..rewrite()
            },
            "could not read release-policy tags or history: HTTP 502".to_owned(),
        ),
    ]);
}

#[test]
fn a_release_tag_must_reach_the_pin() {
    let unusable = json!([
        null,
        {"name": "latest", "commit": {"sha": TAG_SHA}},
        {"name": "v1.0.0", "commit": null},
        {"name": "v1.0.0", "commit": {"sha": 7}},
        {"name": "v1.0.0", "commit": {"sha": "short"}},
    ]);
    let tag_status = [json!("diverged"), json!("ahead"), json!(["behind"])]
        .into_iter()
        .map(|tag_status| Rewrite {
            tag_status,
            ..rewrite()
        });
    let cases = [Rewrite {
        tags: Some(unusable),
        ..rewrite()
    }]
    .into_iter()
    .chain(tag_status);
    assert_refused(cases.map(|answers| (answers, "no release tag reaches it".to_owned())));
}

#[test]
fn the_pin_must_name_a_full_tree() {
    let cases = [
        Rewrite {
            pin_commit: json!({}),
            ..rewrite()
        },
        Rewrite {
            pin_commit: json!({"tree": TREE}),
            ..rewrite()
        },
        Rewrite {
            pin_commit: json!({"tree": {"sha": "zz"}}),
            history: vec![json!([carrier(json!(CARRIER), json!("zz"))])],
            ..rewrite()
        },
    ];
    assert_refused(cases.map(|answers| (answers, "its commit record names no tree".to_owned())));
}

#[test]
fn main_must_carry_the_tree_in_well_formed_history() {
    let malformed = [
        json!(null),
        carrier(json!(7), json!(TREE)),
        carrier(json!("short"), json!(TREE)),
        json!({"sha": CARRIER, "commit": null}),
        carrier(json!(CARRIER), json!("short")),
    ]
    .into_iter()
    .map(|entry| {
        (
            Rewrite {
                history: vec![json!([entry, carrier(json!(CARRIER), json!(TREE))])],
                ..rewrite()
            },
            "main's history holds a malformed commit record".to_owned(),
        )
    });
    let cases = [
        (
            Rewrite {
                history: vec![json!({})],
                ..rewrite()
            },
            "a page of main's history is not a list".to_owned(),
        ),
        (
            Rewrite {
                history: vec![json!([unrelated()])],
                ..rewrite()
            },
            format!("no commit in the main history searched carries its tree {TREE}"),
        ),
    ];
    assert_refused(cases.into_iter().chain(malformed));
}

#[test]
fn only_a_pin_github_reports_off_main_can_be_admitted() {
    for (main_compare, shown) in [
        (Err("HTTP 502"), ": HTTP 502"),
        (Ok(json!({})), " (compare status None)"),
        (
            Ok(json!({"status": "unexpected"})),
            " (compare status 'unexpected')",
        ),
    ] {
        let (result, requests) = rewritten(Rewrite {
            main_compare,
            ..rewrite()
        });
        assert_eq!(
            result.errors,
            vec![format!(
                "python (ryanduguid/example): current pin {SHA} is not reachable from release-policy main{shown}"
            )]
        );
        assert!(result.notices.is_empty(), "{:?}", result.notices);
        assert!(!requests.contains(&format!("{POLICY}/tags?per_page=100")));
    }
}

#[test]
fn the_search_of_main_is_bounded() {
    let mut history = vec![Value::Array(vec![unrelated(); 100]); 10 + 1];
    history.push(json!([carrier(json!(CARRIER), json!(TREE))]));
    let (result, requests) = rewritten(Rewrite {
        history,
        ..rewrite()
    });
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    assert!(result.errors[0].ends_with(&format!(
        "no commit in the main history searched carries its tree {TREE}"
    )));
    assert_eq!(
        requests
            .iter()
            .filter(|endpoint| endpoint.contains("/commits?sha=main"))
            .count(),
        10
    );
}
