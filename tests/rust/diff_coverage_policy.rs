// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Repository contract for the risk-based changed-line coverage pilot.
//!
//! Replaces `tests/test_diff_coverage_policy.py`.

use std::fs;
use std::path::Path;

#[test]
fn python_policy_scripts_are_covered_by_one_scoped_diff_gate() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workflow = fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("ci.yml");
    let ignore = fs::read_to_string(root.join(".gitignore"))
        .expect(".gitignore")
        .replace("\r\n", "\n");
    let requirements =
        fs::read_to_string(root.join("requirements-ci.txt")).expect("requirements-ci.txt");

    assert!(workflow.contains("fetch-depth: 0"));
    assert!(workflow.contains("--requirement requirements-ci.txt"));
    assert!(requirements.contains("coverage==7.18.0"));
    assert!(requirements.contains("diff-cover==12.0.0"));
    assert!(workflow.contains("coverage run --branch --source=scripts"));
    assert!(workflow.contains("--include=\"scripts/*.py\""));
    assert!(workflow.contains("--compare-branch=origin/main"));
    assert!(workflow.contains("--branch-coverage"));
    assert!(workflow.contains("--fail-under=100"));
    assert_eq!(
        workflow
            .matches("-m unittest discover -s tests -p \"test_*.py\" -v")
            .count(),
        1
    );
    assert!(ignore.contains(".coverage\n"));
    assert!(ignore.contains("coverage.xml\n"));
}
