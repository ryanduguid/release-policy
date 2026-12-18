// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Check the maintained caller example against immutable-event ownership.
//!
//! Replaces `tests/test_attribution_guide.py`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use regex::Regex;

#[test]
fn example_separates_pr_coalescing_from_immutable_events() {
    let guide = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/attribution-consumers.md"),
    )
    .expect("read attribution-consumers.md")
    .replace("\r\n", "\n");
    let group_re = Regex::new(r"(?m)^  group: (.+)$").expect("valid regex");
    let group = &group_re.captures(&guide).expect("group line")[1];
    assert_eq!(
        group,
        "attribution-${{ github.event_name }}-${{ github.event_name == 'pull_request_target' \
         && github.event.pull_request.number || github.run_id }}"
    );
    let pushes = [(10, "main"), (11, "feature"), (12, "release")];
    let keys: BTreeSet<String> = pushes
        .iter()
        .map(|(run_id, _)| format!("attribution-push-{run_id}"))
        .collect();
    assert_eq!(keys.len(), pushes.len());
    assert!(guide.contains("cancel-in-progress: false"));
}
