// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use release_policy::{common::print, gates};
use std::ffi::OsString;
use std::path::Path;

/// Each gate of scripts/gates.sh this command ports, with the arguments its
/// shell function requires and the most it reads.
const GATES: [(&str, usize, usize); 9] = [
    ("tag-format", 1, 2),
    ("component-identity", 4, 4),
    ("annotated-tag", 1, 1),
    ("tag-commit-matches", 2, 2),
    ("notes-header", 1, 2),
    ("clean-tree", 0, 0),
    ("archive-metadata", 2, 3),
    ("skill-archives", 3, 3),
    ("validate-skill-archives", 3, 3),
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
    let mut out = String::new();
    let result = match gate {
        "tag-format" => gates::tag_format(value(1), value(2)),
        "component-identity" => gates::component_identity(value(1), value(2), value(3), value(4)),
        "annotated-tag" => gates::annotated_tag(value(1)),
        "tag-commit-matches" => gates::tag_commit_matches(value(1), value(2)),
        "notes-header" => gates::notes_header(value(1), value(2)),
        "clean-tree" => gates::clean_tree(),
        "skill-archives" => gates::skill_archives(value(1), value(2), value(3), &mut out),
        "validate-skill-archives" => {
            gates::validate_skill_archives(value(1), value(2), value(3).as_bytes(), &mut out)
        }
        _ => gates::archive_metadata(cwd, value(1), value(2), value(3))
            .map(|lines| out = format!("{lines}\n")),
    };
    // The shell's printf fails on a closed stdout before any later message.
    if !out.is_empty() && stdout_closed() {
        print("release-policy: stdout is closed\n", true);
        return 1;
    }
    print(&out, false);
    if let Err(error) = result {
        print(&format!("{error}\n"), true);
        return 1;
    }
    0
}

/// Whether the caller closed stdout. Rust reopens a closed standard stream
/// read-write on /dev/null, where writes succeed; a redirection to
/// /dev/null opens it write-only, so a read there fails.
#[cfg(unix)]
fn stdout_closed() -> bool {
    use std::io::Read;
    use std::os::{fd::AsFd, unix::fs::MetadataExt};
    let null = std::fs::metadata("/dev/null").map(|m| m.rdev()).ok();
    let out = std::io::stdout().as_fd().try_clone_to_owned();
    out.map(std::fs::File::from).is_ok_and(|mut out| {
        out.metadata().map(|m| m.rdev()).ok() == null && out.read(&mut [0]).is_ok()
    })
}

#[cfg(not(unix))]
fn stdout_closed() -> bool {
    false
}
