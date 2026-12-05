// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use release_policy::{Result, common::print, gates};
use std::ffi::OsString;
use std::path::Path;

/// Each gate of scripts/gates.sh this command ports, with the arguments its
/// shell function requires and the most it reads.
const GATES: [(&str, usize, usize); 7] = [
    ("tag-format", 1, 2),
    ("component-identity", 4, 4),
    ("annotated-tag", 1, 1),
    ("tag-commit-matches", 2, 2),
    ("notes-header", 1, 2),
    ("clean-tree", 0, 0),
    ("archive-metadata", 2, 3),
];

/// `gates GATE ARG...`, read as the shell function reads its arguments: every
/// value literally, none as an option, a missing optional one as empty and
/// any beyond those the function reads ignored. A failed gate prints the
/// shell gate's stderr text and exits 1; a missing gate or argument exits 2.
pub(super) fn execute(cwd: &Path, args: Vec<OsString>) -> i32 {
    let gate = args.first().and_then(|name| name.to_str()).unwrap_or("");
    let Some(&(_, required, read)) = GATES.iter().find(|(name, ..)| *name == gate) else {
        let names = GATES.map(|(name, ..)| name).join(", ");
        print(
            &format!("release-policy: gates needs one of: {names}\n"),
            true,
        );
        return 2;
    };
    if args.len() <= required {
        print(
            &format!("release-policy: gates {gate} needs {required} arguments\n"),
            true,
        );
        return 2;
    }
    let Ok(values) = (1..=read)
        .map(|i| args.get(i).cloned().unwrap_or_default().into_string())
        .collect::<std::result::Result<Vec<_>, _>>()
    else {
        print(
            "release-policy: gate arguments must be valid Unicode\n",
            true,
        );
        return 1;
    };
    let value = |i: usize| values[i - 1].as_str();
    let result: Result<String> = match gate {
        "tag-format" => gates::tag_format(value(1), value(2)).map(|()| String::new()),
        "component-identity" => gates::component_identity(value(1), value(2), value(3), value(4))
            .map(|()| String::new()),
        "annotated-tag" => gates::annotated_tag(value(1)).map(|()| String::new()),
        "tag-commit-matches" => {
            gates::tag_commit_matches(value(1), value(2)).map(|()| String::new())
        }
        "notes-header" => gates::notes_header(value(1), value(2)).map(|()| String::new()),
        "clean-tree" => gates::clean_tree().map(|()| String::new()),
        _ => gates::archive_metadata(cwd, value(1), value(2), value(3))
            .map(|lines| format!("{lines}\n")),
    };
    match result {
        Ok(text) => {
            print(&text, false);
            0
        }
        Err(error) => {
            print(&format!("{error}\n"), true);
            1
        }
    }
}
