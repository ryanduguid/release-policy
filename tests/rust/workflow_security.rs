// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Keep the workflow security scan and the Dependabot cooldown in place.
//!
//! Replaces `tests/test_workflow_security.py`.

use std::fs;
use std::path::Path;

use regex::Regex;

fn read(relative: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(relative))
        .expect(relative)
        .replace("\r\n", "\n")
}

fn ci_job(name: &str) -> String {
    let workflow = read(".github/workflows/ci.yml");
    let header = format!("\n  {name}:\n");
    let start = workflow.find(&header).expect(name) + header.len();
    let rest = &workflow[start..];
    let next = Regex::new(r"(?m)^  \S").expect("re").find(rest);
    match next {
        Some(m) => rest[..m.start()].to_owned(),
        None => rest.to_owned(),
    }
}

#[test]
fn zizmor_runs_pinned_and_can_fail_the_required_gate() {
    let zizmor_action =
        Regex::new(r"(?m)^      - uses: zizmorcore/zizmor-action@[0-9a-f]{40} # v\d+\.\d+\.\d+$")
            .expect("re");
    let version_re = Regex::new(r"version: \d+\.\d+\.\d+\n").expect("re");
    let job = ci_job("zizmor");
    assert!(zizmor_action.is_match(&job));
    assert!(version_re.is_match(&job));
    assert!(job.contains("advanced-security: false"));
    assert!(job.contains("min-severity: low"));
    assert!(job.contains("persist-credentials: false"));
    assert!(!job.split("steps:").next().unwrap_or("").contains("write"));
    let gates = ci_job("ci-gates");
    let needs = Regex::new(r"needs: \[([^\]]*)\]")
        .expect("re")
        .captures(&gates)
        .expect("needs");
    let items: Vec<&str> = needs[1].split(',').map(str::trim).collect();
    assert!(items.contains(&"zizmor"), "{items:?}");
}

#[test]
fn accepted_findings_are_named_by_file_and_line() {
    let entry_re = Regex::new(r"^- [a-z-]+\.yml:\d+$").expect("re");
    for line in read(".github/zizmor.yml").lines() {
        if line.trim_start().starts_with("- ") {
            assert!(entry_re.is_match(line.trim()), "{line}");
        }
    }
}

#[test]
fn every_dependabot_ecosystem_waits_a_week() {
    let content = read(".github/dependabot.yml");
    let entries: Vec<&str> = content.split("\n  - package-ecosystem: ").skip(1).collect();
    let mut ecosystems: Vec<&str> = entries
        .iter()
        .map(|entry| entry.split_whitespace().next().unwrap_or(""))
        .collect();
    ecosystems.sort();
    assert_eq!(
        ecosystems,
        vec!["cargo", "github-actions", "pip", "rust-toolchain"]
    );
    for entry in entries {
        let has_cooldown = entry
            .lines()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|pair| pair == ["    cooldown:", "      default-days: 7"]);
        assert!(has_cooldown, "{entry}");
        if entry.starts_with("pip\n") {
            assert!(
                entry.contains("      - /\n") && entry.contains("      - /fixtures/demo-pkg\n"),
                "pip must cover root requirements-*.txt and /fixtures/demo-pkg:\n{entry}"
            );
        }
    }
}
