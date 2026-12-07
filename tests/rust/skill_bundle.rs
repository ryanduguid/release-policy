// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;
use std::process::{Command, Output};

const SKILL_BUNDLE: &[u8] = include_bytes!("data/skill_bundle_python.zip");

struct BundleEntry {
    creator_system: u8,
    flags: u16,
    method: u16,
    dos_time: [u8; 4],
    external_attr: u32,
    name: Vec<u8>,
    payload: Vec<u8>,
}

fn u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Read stored entries from the central directory of a ZIP written by `build-skill-bundle`.
fn read_bundle_entries(path: &Path) -> Vec<BundleEntry> {
    let raw = std::fs::read(path).unwrap();
    let eocd = raw
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .expect("missing EOCD");
    let count = usize::from(u16_le(&raw, eocd + 10));
    let mut at = u32_le(&raw, eocd + 16) as usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        assert_eq!(&raw[at..at + 4], b"PK\x01\x02");
        let creator_system = raw[at + 5];
        let flags = u16_le(&raw, at + 8);
        let method = u16_le(&raw, at + 10);
        let dos_time = [raw[at + 12], raw[at + 13], raw[at + 14], raw[at + 15]];
        let size = u32_le(&raw, at + 24) as usize;
        let name_len = usize::from(u16_le(&raw, at + 28));
        let extra_len = usize::from(u16_le(&raw, at + 30));
        let comment_len = usize::from(u16_le(&raw, at + 32));
        let external_attr = u32_le(&raw, at + 38);
        let local_offset = u32_le(&raw, at + 42) as usize;
        let name = raw[at + 46..at + 46 + name_len].to_vec();

        assert_eq!(&raw[local_offset..local_offset + 4], b"PK\x03\x04");
        let l_name_len = usize::from(u16_le(&raw, local_offset + 26));
        let l_extra_len = usize::from(u16_le(&raw, local_offset + 28));
        let data_start = local_offset + 30 + l_name_len + l_extra_len;
        let payload = raw[data_start..data_start + size].to_vec();

        entries.push(BundleEntry {
            creator_system,
            flags,
            method,
            dos_time,
            external_attr,
            name,
            payload,
        });
        at += 46 + name_len + extra_len + comment_len;
    }
    entries
}

fn run_bundle(root: &Path, command: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .current_dir(root)
        .arg(command)
        .args(args)
        .output()
        .unwrap()
}

fn bundle(root: &Path, command: &str, names: &[&str]) -> Output {
    run_bundle(
        root,
        command,
        &[&["--mtime", "1234567891", "--output", "bundle.zip"], names].concat(),
    )
}

#[test]
fn skill_bundle_is_a_byte_exact_python_zip_in_either_order() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for (name, bytes) in [
        ("example-1.2.3-b-skill.zip", &b"third\r\n"[..]),
        ("example-1.2.3-a.zip", &b"second"[..]),
        ("example-1.2.3-a-two.zip", &b"first\x00"[..]),
    ] {
        std::fs::write(root.join(name), bytes).unwrap();
    }
    let mut names = [
        "example-1.2.3-b-skill.zip",
        "example-1.2.3-a.zip",
        "example-1.2.3-a-two.zip",
    ];
    let output = root.join("bundle.zip");
    for command in ["build-skill-bundle", "build_skill_bundle"] {
        let result = bundle(root, command, &names);
        assert_eq!(result.status.code(), Some(0));
        assert!(result.stdout.is_empty());
        assert!(result.stderr.is_empty());
        assert_eq!(std::fs::read(&output).unwrap(), SKILL_BUNDLE);
        let entries = read_bundle_entries(&output);
        let entry_names: Vec<&[u8]> = entries.iter().map(|e| e.name.as_slice()).collect();
        // "-" sorts before ".", so a-two comes before a.
        assert_eq!(
            entry_names,
            [
                b"example-1.2.3-a-two.zip".as_slice(),
                b"example-1.2.3-a.zip".as_slice(),
                b"example-1.2.3-b-skill.zip".as_slice(),
            ]
        );
        for entry in entries {
            assert_eq!(entry.creator_system, 3);
            assert_eq!(entry.method, 0);
            assert_eq!(entry.external_attr, 0o100644 << 16);
        }
        std::fs::remove_file(&output).unwrap();
        names.reverse();
    }
    assert_eq!(std::fs::read_dir(root).unwrap().count(), 3);
}

#[test]
fn skill_bundle_refuses_to_replace_an_existing_file() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let output = root.join("bundle.zip");
    std::fs::write(&output, b"keep").unwrap();
    let result = bundle(root, "build-skill-bundle", &["missing.zip"]);
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("File exists")
    );
    assert_eq!(std::fs::read(&output).unwrap(), b"keep");
    assert_eq!(std::fs::read_dir(root).unwrap().count(), 1);
}

#[test]
fn repeated_options_use_the_last_value() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::write(root.join("a.zip"), b"payload").unwrap();
    let result = run_bundle(
        root,
        "build-skill-bundle",
        &[
            "--mtime",
            "1",
            "--output",
            "unused.zip",
            "--mtime",
            "1234567890",
            "--output",
            "bundle.zip",
            "a.zip",
        ],
    );
    assert_eq!(result.status.code(), Some(0));
    assert!(!root.join("unused.zip").exists());
    let entries = read_bundle_entries(&root.join("bundle.zip"));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, b"a.zip");
    assert_eq!(entries[0].payload, b"payload");
    // 2009-02-13 23:31:30 UTC in DOS time/date little-endian.
    assert_eq!(entries[0].dos_time, [0xef, 0xbb, 0x4d, 0x3a]);
}

#[test]
fn unicode_names_set_utf8_flag_and_preserve_payloads() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let inputs = [
        ("example-1.2.3-Ω.zip", b"omega".as_slice()),
        ("example-1.2.3-ascii.zip", b"ascii".as_slice()),
        ("example-1.2.3-café.zip", b"cafe".as_slice()),
        ("example-1.2.3-🧪.zip", b"flask".as_slice()),
    ];
    for (name, body) in inputs {
        std::fs::write(root.join(name), body).unwrap();
    }
    let names: Vec<&str> = inputs.iter().map(|(n, _)| *n).collect();
    let result = bundle(root, "build-skill-bundle", &names);
    assert_eq!(result.status.code(), Some(0));
    assert!(result.stderr.is_empty());

    let entries = read_bundle_entries(&root.join("bundle.zip"));
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0].name, "example-1.2.3-ascii.zip".as_bytes());
    assert_eq!(entries[0].flags, 0);
    assert_eq!(entries[1].name, "example-1.2.3-café.zip".as_bytes());
    assert_eq!(entries[1].flags, 1 << 11);
    assert_eq!(entries[2].name, "example-1.2.3-Ω.zip".as_bytes());
    assert_eq!(entries[2].flags, 1 << 11);
    assert_eq!(entries[3].name, "example-1.2.3-🧪.zip".as_bytes());
    assert_eq!(entries[3].flags, 1 << 11);
    assert_eq!(entries[3].payload, b"flask");
}

#[test]
fn duplicate_basenames_warn_once_and_keep_every_entry_in_input_order() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for (dir, body) in [("a", b"first"), ("b", b"secnd"), ("c", b"third")] {
        std::fs::create_dir(root.join(dir)).unwrap();
        std::fs::write(root.join(dir).join("skill.zip"), body).unwrap();
    }
    let result = bundle(
        root,
        "build-skill-bundle",
        &["a/skill.zip", "b/skill.zip", "c/skill.zip"],
    );
    assert_eq!(result.status.code(), Some(0));
    assert!(result.stdout.is_empty());
    let stderr = String::from_utf8(result.stderr)
        .unwrap()
        .replace("\r\n", "\n");
    assert_eq!(stderr, "build-skill-bundle: Duplicate name: 'skill.zip'\n");
    let entries = read_bundle_entries(&root.join("bundle.zip"));
    let payloads: Vec<&[u8]> = entries.iter().map(|e| e.payload.as_slice()).collect();
    assert_eq!(payloads, [b"first", b"secnd", b"third"]);
}

#[test]
fn missing_and_directory_archives_fail_whilst_keeping_written_entries() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::write(root.join("a.zip"), b"alpha").unwrap();
    std::fs::create_dir(root.join("dir")).unwrap();

    // Missing archive after a good earlier entry leaves the written entry readable.
    let missing_later = bundle(root, "build-skill-bundle", &["a.zip", "z-missing.zip"]);
    assert_eq!(missing_later.status.code(), Some(1));
    let stderr = String::from_utf8(missing_later.stderr).unwrap();
    assert!(stderr.contains("No such file or directory"), "{stderr}");
    let entries = read_bundle_entries(&root.join("bundle.zip"));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, b"a.zip");
    assert_eq!(entries[0].payload, b"alpha");

    // Passing a directory as an archive fails cleanly.
    let dir_err = run_bundle(
        root,
        "build-skill-bundle",
        &["--mtime", "1234567891", "--output", "dir-err.zip", "dir"],
    );
    assert_eq!(dir_err.status.code(), Some(1));
    let err_text = String::from_utf8(dir_err.stderr).unwrap().to_lowercase();
    assert!(
        err_text.contains("directory") || err_text.contains("permission denied"),
        "{err_text}"
    );
}

#[test]
fn out_of_range_timestamps_match_python_limits_and_order() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::write(root.join("a.zip"), b"a").unwrap();

    let run_mtime = |out: &str, mtime: &str, input: &str| {
        run_bundle(
            root,
            "build-skill-bundle",
            &["--mtime", mtime, "--output", out, input],
        )
    };

    let before = run_mtime("before.zip", "315532799", "a.zip");
    assert_eq!(before.status.code(), Some(1));
    assert!(
        String::from_utf8(before.stderr)
            .unwrap()
            .contains("ZIP does not support timestamps before 1980")
    );
    assert!(read_bundle_entries(&root.join("before.zip")).is_empty());

    let after = run_mtime("after.zip", "4354819200", "a.zip");
    assert_eq!(after.status.code(), Some(1));
    assert!(
        String::from_utf8(after.stderr)
            .unwrap()
            .contains("ZIP does not support timestamps after 2107")
    );
    assert!(read_bundle_entries(&root.join("after.zip")).is_empty());

    // After-2107 checks input existence first, so missing input wins.
    let after_missing = run_mtime("after-missing.zip", "4354819200", "missing.zip");
    assert_eq!(after_missing.status.code(), Some(1));
    assert!(
        String::from_utf8(after_missing.stderr)
            .unwrap()
            .contains("No such file or directory")
    );

    let overflow = run_mtime("overflow.zip", "9223372036854775807", "a.zip");
    assert_eq!(overflow.status.code(), Some(1));
    assert!(
        String::from_utf8(overflow.stderr)
            .unwrap()
            .contains("timestamp is out of range for UTC conversion")
    );
    assert!(!root.join("overflow.zip").exists());

    // Integer exceeding i64 fails cleanly rather than panicking.
    let huge = run_mtime("huge.zip", "99999999999999999999999999999", "a.zip");
    assert_eq!(huge.status.code(), Some(1));
    assert!(!root.join("huge.zip").exists());
}

#[test]
fn output_may_appear_among_inputs() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::write(root.join("a.zip"), b"a").unwrap();
    let result = bundle(root, "build-skill-bundle", &["bundle.zip", "a.zip"]);
    assert_eq!(result.status.code(), Some(0));
    let entries = read_bundle_entries(&root.join("bundle.zip"));
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name, b"a.zip");
    assert_eq!(entries[1].name, b"bundle.zip");
    // "a.zip" sorts first and is flushed before reading "bundle.zip".
    assert!(entries[1].payload.starts_with(b"PK\x03\x04"));
}

// Linux file systems keep any bytes in a name; APFS and NTFS refuse these.
#[cfg(target_os = "linux")]
#[test]
fn non_utf8_paths_and_basenames_match_python_behaviour() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let raw = OsStr::from_bytes(b"raw-\xff");
    let nested = root.join(raw);
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(nested.join("skill.zip"), b"ok").unwrap();
    let mut path_with_slash = nested.join("skill.zip").into_os_string();
    path_with_slash.push("/");
    let out_name = OsStr::from_bytes(b"raw-\xff.zip");
    let good = Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .current_dir(root)
        .args([
            OsStr::new("build-skill-bundle"),
            OsStr::new("--mtime"),
            OsStr::new("1234567891"),
            OsStr::new("--output"),
            out_name,
            path_with_slash.as_os_str(),
        ])
        .output()
        .unwrap();
    assert_eq!(good.status.code(), Some(0));
    assert_eq!(read_bundle_entries(&root.join(out_name)).len(), 1);

    let bad_input = OsStr::from_bytes(b"bad-\xff.zip");
    std::fs::write(root.join(bad_input), b"no").unwrap();
    let bad = Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .current_dir(root)
        .args([
            OsStr::new("build-skill-bundle"),
            OsStr::new("--mtime"),
            OsStr::new("1234567891"),
            OsStr::new("--output"),
            OsStr::new("bad-out.zip"),
            bad_input,
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(bad.stderr).unwrap(),
        "release-policy: ZIP archive basename must be valid UTF-8\n"
    );
}
