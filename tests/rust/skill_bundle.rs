// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;
use std::process::{Command, Output};

const SKILL_BUNDLE: &[u8] = include_bytes!("data/skill_bundle_python.zip");

fn bundle(root: &Path, command: &str, names: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .current_dir(root)
        .args([command, "--mtime", "1234567891", "--output", "bundle.zip"])
        .args(names)
        .output()
        .unwrap()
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
