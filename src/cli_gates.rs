// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use release_policy::common::{print, text_bytes};
use release_policy::{gates, gates_github, gates_release};
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

/// Each release gate, with the arguments the shell function it replaced
/// required and the most that function read.
const GATES: [(&str, usize, usize); 15] = [
    ("tag-format", 1, 2),
    ("component-identity", 4, 4),
    ("annotated-tag", 1, 1),
    ("tag-commit-matches", 2, 2),
    ("notes-header", 1, 2),
    ("clean-tree", 0, 0),
    ("archive-metadata", 2, 3),
    ("skill-archives", 3, 3),
    ("validate-skill-archives", 3, 3),
    ("main-matches", 2, 2),
    ("main-contains", 2, 3),
    ("no-existing-release", 2, 2),
    ("release", 5, 7),
    ("archive-release", 5, 7),
    ("release-inputs", 3, 3),
];

/// `gates GATE ARG...`, read as the replaced shell function read its
/// arguments: every value literally, none as an option, a missing optional one
/// as empty and any beyond those the function read ignored. A failed gate
/// prints the shell gate's stderr text and exits 1; a missing gate or argument
/// exits 2.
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
    let mut out = String::new();
    let result = run(cwd, gate, &values, &mut out);
    // The shell's printf fails on a closed stdout before any later message.
    if !out.is_empty() && stdout_closed() {
        print("release-policy: stdout is closed\n", true);
        return 1;
    }
    if let Err(error) = write_stdout(&out) {
        print(&format!("release-policy: stdout: {error}\n"), true);
        return 1;
    }
    if let Err(error) = result {
        print(&format!("{error}\n"), true);
        return 1;
    }
    0
}

/// Runs `gate` on `values`, collecting what it prints in `out`.
fn run(cwd: &Path, gate: &str, values: &[String], out: &mut String) -> release_policy::Result<()> {
    let value = |i: usize| values[i - 1].as_str();
    let composite = || std::array::from_fn(|i| value(i + 1));
    match gate {
        "tag-format" => gates::tag_format(value(1), value(2)),
        "component-identity" => gates::component_identity(value(1), value(2), value(3), value(4)),
        "annotated-tag" => gates::annotated_tag(value(1)),
        "tag-commit-matches" => gates::tag_commit_matches(value(1), value(2)),
        "notes-header" => gates::notes_header(value(1), value(2)),
        "clean-tree" => gates::clean_tree(),
        "skill-archives" => gates::skill_archives(value(1), value(2), value(3), out),
        "main-matches" => gates_github::main_matches(value(1), value(2)),
        "main-contains" => gates_github::main_contains(value(1), value(2), value(3)),
        "no-existing-release" => gates_github::no_existing_release(value(1), value(2)),
        "release" => gates_release::release(cwd, false, composite()),
        "archive-release" => gates_release::release(cwd, true, composite()),
        "release-inputs" => gates_release::input_outputs(cwd, value(1), value(2), value(3)),
        "validate-skill-archives" => {
            gates::validate_skill_archives(value(1), value(2), value(3).as_bytes(), out)
        }
        _ => gates::archive_metadata(cwd, value(1), value(2), value(3))
            .map(|lines| *out = format!("{lines}\n")),
    }
}

/// Writes a gate's output at once, failing as the shell's printf does on a
/// full device, a read-only descriptor or a pipe with no reader.
fn write_stdout(out: &str) -> std::io::Result<()> {
    if out.is_empty() {
        return Ok(());
    }
    let raw = text_bytes(out);
    // Rust's stdout treats EBADF as success; a duplicate reports it.
    #[cfg(unix)]
    let mut stdout =
        std::fs::File::from(std::os::fd::AsFd::as_fd(&std::io::stdout()).try_clone_to_owned()?);
    #[cfg(not(unix))]
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&raw)?;
    stdout.flush()
}

/// Whether the caller closed stdout. The Rust runtime reopens a closed
/// standard stream on /dev/null before `main`, where it looks like a caller's
/// /dev/null, so the descriptor is read first, from the initialiser list.
#[cfg(unix)]
static STDOUT_CLOSED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
#[used]
#[cfg_attr(
    target_vendor = "apple",
    unsafe(link_section = "__DATA,__mod_init_func")
)]
#[cfg_attr(not(target_vendor = "apple"), unsafe(link_section = ".init_array"))]
static READ_STDOUT: extern "C" fn() = {
    extern "C" fn read_stdout() {
        unsafe extern "C" {
            fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        }
        // SAFETY: F_GETFD (1 on Linux and macOS) reads descriptor 1's flags
        // and touches no memory.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let closed = unsafe { fcntl(1, 1) } == -1;
        STDOUT_CLOSED.store(closed, Ordering::Relaxed);
    }
    read_stdout
};

#[cfg(unix)]
fn stdout_closed() -> bool {
    STDOUT_CLOSED.load(Ordering::Relaxed)
}

#[cfg(not(unix))]
fn stdout_closed() -> bool {
    false
}
