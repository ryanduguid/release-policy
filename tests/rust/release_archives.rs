// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Deterministic source-release archives. Ported from the builder tests of
//! the retired Python archive builder in tests/test_release_archives.py; its
//! workflow-contract tests read the reusable workflow YAML, which stays as it
//! is, and remain in Python.
mod support;

use release_policy::archives::{
    self, build_release_archives, build_release_archives_with, preflight,
};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use support::{Repo, cli, cli_env};

fn checkout() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn zip_files(path: &Path) -> BTreeMap<String, Vec<u8>> {
    // Listed through git's own reader would need a repository; read the
    // central directory with the zip format's fixed layout instead.
    let raw = std::fs::read(path).unwrap();
    let mut files = BTreeMap::new();
    let mut at = 0;
    while at + 30 <= raw.len() && raw[at..at + 4] == [0x50, 0x4b, 0x03, 0x04] {
        let u16_at = |i: usize| u16::from_le_bytes([raw[i], raw[i + 1]]) as usize;
        let u32_at =
            |i: usize| u32::from_le_bytes([raw[i], raw[i + 1], raw[i + 2], raw[i + 3]]) as usize;
        let method = u16_at(at + 8);
        let size = u32_at(at + 18);
        let name_len = u16_at(at + 26);
        let extra_len = u16_at(at + 28);
        let name = String::from_utf8(raw[at + 30..at + 30 + name_len].to_vec()).unwrap();
        let start = at + 30 + name_len + extra_len;
        let data = &raw[start..start + size];
        let content = match method {
            0 => data.to_vec(),
            8 => inflate(data),
            other => panic!("unexpected zip method {other}"),
        };
        if !name.ends_with('/') {
            files.insert(name, content);
        }
        at = start + size;
    }
    files
}

/// Decompress raw deflate data through gzip -d, which every CI image has.
fn inflate(data: &[u8]) -> Vec<u8> {
    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    gz.extend_from_slice(data);
    gz.extend_from_slice(&[0; 8]);
    let mut child = std::process::Command::new("gzip")
        .args(["-dc"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    std::thread::spawn(move || std::io::Write::write_all(&mut stdin, &gz));
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    let _ = child.wait();
    out
}

fn gunzip(path: &Path) -> Vec<u8> {
    Command::new("gzip")
        .args(["-dc"])
        .arg(path)
        .output()
        .unwrap()
        .stdout
}

/// The ZIP central directory without the fields that depend on the zlib git
/// links: method, flags, version needed, compressed size and offset. Names,
/// modes, times, CRCs and sizes of the content stay, as does the archive
/// comment.
fn zip_record(path: &Path) -> String {
    let raw = std::fs::read(path).unwrap();
    let u16_at = |i: usize| u16::from_le_bytes([raw[i], raw[i + 1]]) as usize;
    let end = raw.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
    let mut at =
        u32::from_le_bytes([raw[end + 16], raw[end + 17], raw[end + 18], raw[end + 19]]) as usize;
    let mut out = Vec::new();
    for _ in 0..u16_at(end + 10) {
        assert_eq!(&raw[at..at + 4], b"PK\x01\x02");
        let tail = u16_at(at + 28) + u16_at(at + 30) + u16_at(at + 32);
        for (from, to) in [(4, 6), (12, 20), (24, 28), (36, 42), (46, 46 + tail)] {
            out.extend_from_slice(&raw[at + from..at + to]);
        }
        at += 46 + tail;
    }
    out.extend_from_slice(&raw[end + 22..end + 22 + u16_at(end + 20)]);
    release_policy::common::sha256(&out)
}

fn tar_files(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let raw = gunzip(path);
    let mut files = BTreeMap::new();
    let mut at = 0;
    while at + 512 <= raw.len() && raw[at] != 0 {
        let header = &raw[at..at + 512];
        let field = |a: usize, b: usize| {
            String::from_utf8(
                header[a..b]
                    .iter()
                    .take_while(|c| **c != 0)
                    .copied()
                    .collect(),
            )
            .unwrap()
        };
        let name = format!(
            "{}{}",
            if field(345, 500).is_empty() {
                String::new()
            } else {
                field(345, 500) + "/"
            },
            field(0, 100)
        );
        let size = usize::from_str_radix(field(124, 136).trim(), 8).unwrap_or(0);
        let kind = header[156];
        let data = raw[at + 512..at + 512 + size].to_vec();
        if kind == b'0' || kind == 0 {
            files.insert(name, data);
        }
        at += 512 + size.div_ceil(512) * 512;
    }
    files
}

fn sha(path: &Path) -> String {
    release_policy::common::sha256(&std::fs::read(path).unwrap())
}

fn refused<T: std::fmt::Debug>(result: Result<T, String>, fragment: &str) {
    let error = result.unwrap_err();
    assert!(error.contains(fragment), "{error:?} lacks {fragment:?}");
}

fn tree(root: &Path) -> Vec<PathBuf> {
    fn walk(path: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            out.push(path.clone());
            if path.is_dir() && !support_is_link(&path) {
                walk(&path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out.sort();
    out
}

fn support_is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

#[test]
fn parser_defaults_to_the_repository_root() {
    let out_dir = support::tempdir();
    let base = out_dir
        .path()
        .join("example")
        .to_string_lossy()
        .into_owned();
    let out = cli(
        checkout(),
        &[
            "build-release-archives",
            "--commit",
            "HEAD",
            "--prefix",
            "example/",
            "--output-base",
            &base,
        ],
        "",
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(zip_files(&out_dir.path().join("example.zip")).contains_key("example/README.md"));
}

#[test]
fn builder_pins_git_conversion_and_timezone() {
    let temp = support::tempdir();
    type Call = (Vec<String>, Vec<(String, String)>);
    let mut calls: Vec<Call> = Vec::new();
    let outputs = build_release_archives_with(
        checkout(),
        "HEAD",
        "example-1.2.3/",
        &temp.path().join("dist").join("example-1.2.3"),
        ".",
        &mut |args, env| {
            calls.push((
                args.to_vec(),
                env.iter()
                    .map(|(k, v)| ((*k).into(), (*v).into()))
                    .collect(),
            ));
            Ok((
                true,
                if args[0] == "show" {
                    "1234567890\n".into()
                } else {
                    String::new()
                },
            ))
        },
    )
    .unwrap();
    // resolve_commit's own rev-parse is not one of the builder's calls.
    assert_eq!(calls.len(), 3);
    let head = release_policy::git_revision::resolve_commit(checkout(), "HEAD").unwrap();
    assert_eq!(calls[0].0, ["show", "-s", "--format=%ct", &head]);
    let names = outputs
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert_eq!(names, ["example-1.2.3.zip", "example-1.2.3.tar.gz"]);
    for (args, env) in &calls[1..] {
        assert_eq!(
            args[..5],
            ["-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive"]
        );
        assert_eq!(env, &[("TZ".to_owned(), "UTC".to_owned())]);
        assert!(args.contains(&"--mtime=@1234567890".to_owned()));
    }
}

#[test]
fn builder_rejects_a_non_numeric_commit_timestamp() {
    let temp = support::tempdir();
    let result = build_release_archives_with(
        checkout(),
        "HEAD",
        "example-1.2.3/",
        &temp.path().join("dist").join("example-1.2.3"),
        ".",
        &mut |_, _| Ok((true, "not-a-timestamp\n".into())),
    );
    refused(result, "timestamp");
}

#[test]
fn repeated_archives_are_identical_and_formats_agree() {
    let temp = support::tempdir();
    // The builder sets TZ itself, so the caller's zone cannot reach the archive.
    let first = build_release_archives(
        checkout(),
        "HEAD",
        "release-test/",
        &temp.path().join("first").join("release-test"),
        ".",
    )
    .unwrap();
    let second = build_release_archives(
        checkout(),
        "HEAD",
        "release-test/",
        &temp.path().join("second").join("release-test"),
        ".",
    )
    .unwrap();
    assert_eq!(
        first.iter().map(|p| sha(p)).collect::<Vec<_>>(),
        second.iter().map(|p| sha(p)).collect::<Vec<_>>()
    );
    let zip = zip_files(&first[0]);
    assert_eq!(zip, tar_files(&first[1]));
    assert!(zip.keys().all(|name| name.starts_with("release-test/")));
}

/// The component half of tests/test_determinism.sh, which ran the retired
/// Python builder twice on the demo fixture at HEAD.
#[test]
fn component_archives_of_the_demo_fixture_are_repeatable() {
    let temp = support::tempdir();
    let build = |run: &str| {
        build_release_archives(
            checkout(),
            "HEAD",
            "demo-pkg-component/",
            &temp.path().join(run).join("demo-pkg-component"),
            "fixtures/demo-pkg",
        )
        .unwrap()
        .iter()
        .map(|p| sha(p))
        .collect::<Vec<_>>()
    };
    assert_eq!(build("first"), build("second"));
}

const FIXTURE: [(&str, &str); 8] = [
    ("root.txt", "root\n"),
    (
        "fixtures/demo-pkg/.gitattributes",
        "skipped.txt export-ignore\n",
    ),
    ("fixtures/demo-pkg/.python-version", "3.14\n"),
    (
        "fixtures/demo-pkg/demo_pkg/__init__.py",
        "\"\"\"Demo package.\"\"\"\n\n__version__ = \"0.1.0\"\n",
    ),
    ("fixtures/demo-pkg/notes/crlf.txt", "first\r\nsecond\r\n"),
    (
        "fixtures/demo-pkg/pyproject.toml",
        "[project]\nname = \"demo-pkg\"\nversion = \"0.1.0\"\n",
    ),
    ("fixtures/demo-pkg/scripts/run.sh", "#!/bin/sh\necho demo\n"),
    ("fixtures/demo-pkg/skipped.txt", "not shipped\n"),
];

/// The retired Python builder's output on `FIXTURE`, recorded before it was
/// deleted: prefix, source directory, `zip_record` and the tar stream's
/// SHA-256. The archive files themselves depend on the zlib git links (a
/// zlib-ng git writes other deflate bytes), so the frozen digests cover what
/// git writes before compression. On one machine both builders wrote
/// byte-identical archives for these inputs and for the demo fixture.
const PYTHON_ARCHIVES: [(&str, &str, &str, &str); 2] = [
    (
        "demo-pkg-component/",
        "fixtures/demo-pkg",
        "175192ee91a531ee317822f04587e39c54e8826df309ed11c4abf9cf18b75f0f",
        "322dd0b7a82448c180663c5a4e61fd3c19daeb5f6046bdc733224edbe0413c29",
    ),
    (
        "release-test/",
        ".",
        "b42cf33fc099f307e596fa4f0757d300c775b029888f51da2a0507b24e7ff092",
        "08248a3a8469b092269e0ba4bc9196a9f3dd6a1f25ee98343503841ec1bcc695",
    ),
];
const PYTHON_FIXTURE_HEAD: &str = "ff516fd1a568d31cd18e9c01757479e27f4a90a8";

/// git with a fixed date and no system or global configuration, so the
/// fixture commit is the one the Python builder archived.
fn fixed_git(root: &Path, args: &[&str]) {
    let date = "2026-01-01T00:00:00+0000";
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_AUTHOR_DATE", date)
        .env("GIT_COMMITTER_DATE", date)
        .env_remove("GIT_AUTHOR_NAME")
        .env_remove("GIT_AUTHOR_EMAIL")
        .env_remove("GIT_COMMITTER_NAME")
        .env_remove("GIT_COMMITTER_EMAIL")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn archives_match_the_frozen_python_builder_output() {
    let repo = Repo::new();
    for (relative, data) in FIXTURE {
        repo.write(relative, data);
    }
    fixed_git(repo.root(), &["add", "-A"]);
    fixed_git(
        repo.root(),
        &[
            "update-index",
            "--chmod=+x",
            "fixtures/demo-pkg/scripts/run.sh",
        ],
    );
    fixed_git(repo.root(), &["commit", "-q", "-m", "fixture"]);
    assert_eq!(repo.git(&["rev-parse", "HEAD"]), PYTHON_FIXTURE_HEAD);
    let temp = support::tempdir();
    for (prefix, source, zip, tar) in PYTHON_ARCHIVES {
        // The Python cases ran the builder under 2 caller zones; it sets TZ.
        for zone in ["Australia/Sydney", "Pacific/Auckland"] {
            let base = temp
                .path()
                .join(zone.replace('/', "-"))
                .join(source.replace('/', "-"))
                .join("archive");
            let out = cli_env(
                repo.root(),
                &[
                    "build-release-archives",
                    "--commit",
                    "HEAD",
                    "--prefix",
                    prefix,
                    "--source-directory",
                    source,
                    "--output-base",
                    base.to_str().unwrap(),
                ],
                "",
                &[("TZ", zone)],
            );
            assert_eq!(out.code, 0, "{}", out.stderr);
            let archive = |suffix: &str| PathBuf::from(format!("{}{suffix}", base.display()));
            assert_eq!(zip_record(&archive(".zip")), zip, "{source} {zone}");
            assert_eq!(
                release_policy::common::sha256(&gunzip(&archive(".tar.gz"))),
                tar,
                "{source} {zone}"
            );
            assert_eq!(zip_files(&archive(".zip")), tar_files(&archive(".tar.gz")));
        }
    }
}

/// The builder half of test_nested_publication_scopes_every_local_asset_to_the_component
/// in tests/test_release_archives.py: the output template publish-archives.yml
/// passes puts a nested component's archives in its own dist directory.
#[test]
fn nested_publication_output_template_lands_in_the_component() {
    let workflow =
        std::fs::read_to_string(checkout().join(".github/workflows/publish-archives.yml")).unwrap();
    let template = workflow
        .split("--output-base \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    assert_eq!(
        template,
        "${{ steps.inputs.outputs.source-path }}/dist/$stem-$version"
    );
    let repo = Repo::new();
    repo.write("root.txt", "root\n");
    repo.write("packages/example-toolkit/VERSION", "1.2.3\n");
    repo.commit("fixture");
    let component = repo.path("packages/example-toolkit");
    let output = template
        .replace(
            "${{ steps.inputs.outputs.source-path }}",
            component.to_str().unwrap(),
        )
        .replace("$stem", "example-toolkit")
        .replace("$version", "1.2.3");
    let outputs = build_release_archives(
        repo.root(),
        "HEAD",
        "example-toolkit-1.2.3/",
        Path::new(&output),
        "packages/example-toolkit",
    )
    .unwrap();
    assert_eq!(
        outputs,
        [
            component.join("dist").join("example-toolkit-1.2.3.zip"),
            component.join("dist").join("example-toolkit-1.2.3.tar.gz"),
        ]
    );
    assert!(!repo.path("dist").exists());
}

#[test]
fn component_archive_contains_only_the_selected_tracked_tree() {
    let repo = Repo::new();
    repo.write("root.txt", "root\n");
    repo.write("packages/example-tool/VERSION", "1.2.3\n");
    repo.write("packages/example-tool/source.txt", "component\n");
    repo.commit("fixture");
    let outputs = build_release_archives(
        repo.root(),
        "HEAD",
        "example-tool-1.2.3/",
        &repo.path("dist/example-tool-1.2.3"),
        "packages/example-tool",
    )
    .unwrap();
    let expected = BTreeMap::from([
        ("example-tool-1.2.3/VERSION".to_owned(), b"1.2.3\n".to_vec()),
        (
            "example-tool-1.2.3/source.txt".to_owned(),
            b"component\n".to_vec(),
        ),
    ]);
    assert_eq!(zip_files(&outputs[0]), expected);
    assert_eq!(tar_files(&outputs[1]), expected);
}

#[test]
fn component_archive_rejects_unsafe_untracked_file_and_symlink_paths() {
    let repo = Repo::new();
    repo.write("packages/tracked/source.txt", "tracked\n");
    repo.write("tracked-file.txt", "file\n");
    repo.commit("fixture");
    repo.write("packages/untracked/source.txt", "untracked\n");
    let resolved = std::fs::canonicalize(repo.root())
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let syntax = "source-directory must be a relative POSIX directory";
    for (index, (source, message)) in [
        ("", syntax),
        (resolved.as_str(), syntax),
        ("/abs/escape", syntax),
        ("C:/escape", syntax),
        ("bad\u{1}dir", syntax),
        ("../escape", syntax),
        ("packages\\tracked", syntax),
        ("packages/bad name", syntax),
        ("packages/untracked", "missing at the selected commit"),
        ("tracked-file.txt", "must be a tree at the selected commit"),
    ]
    .into_iter()
    .enumerate()
    {
        let base = repo.path(&format!("dist/unsafe-{index}"));
        refused(
            build_release_archives(repo.root(), "HEAD", "safe/", &base, source),
            message,
        );
    }
    if support::symlink(
        &repo.path("packages/tracked"),
        &repo.path("packages/linked"),
    ) {
        refused(
            build_release_archives(
                repo.root(),
                "HEAD",
                "safe/",
                &repo.path("dist/linked"),
                "packages/linked",
            ),
            "missing at the selected commit",
        );
    }
}

#[test]
fn builder_refuses_unsafe_prefixes_and_existing_outputs() {
    let temp = support::tempdir();
    for prefix in ["absolute", "/absolute/", "../escape/", "safe/../escape/"] {
        assert!(
            build_release_archives(
                checkout(),
                "HEAD",
                prefix,
                &temp.path().join("archive"),
                "."
            )
            .is_err(),
            "{prefix}"
        );
    }
    let existing = temp.path().join("existing.zip");
    std::fs::write(&existing, "keep").unwrap();
    refused(
        build_release_archives(
            checkout(),
            "HEAD",
            "safe/",
            &temp.path().join("existing"),
            ".",
        ),
        "refusing to overwrite existing archive",
    );
    assert_eq!(std::fs::read(&existing).unwrap(), b"keep");
}

#[test]
fn builder_rejects_an_output_directory_symlinked_outside_the_checkout() {
    let consumer = tempfile::tempdir_in(checkout()).unwrap();
    let outside = support::tempdir();
    let link = consumer.path().join("dist");
    if !support::symlink(outside.path(), &link) {
        return; // Symbolic links need a privilege on Windows.
    }
    assert!(build_release_archives(checkout(), "HEAD", "safe/", &link.join("safe"), ".").is_err());
    assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
}

#[test]
fn invalid_revisions_and_relative_traversal_have_no_write_side_effects() {
    let parent = tempfile::tempdir_in(checkout()).unwrap();
    let outside = parent.path().join("escaped");
    for revision in ["--help", "--format=%ct", "missing", "HEAD^{tree}"] {
        assert!(
            build_release_archives(checkout(), revision, "safe/", &outside.join("archive"), ".")
                .is_err(),
            "{revision}"
        );
        assert!(tree(parent.path()).is_empty());
    }
    let name = parent
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let relative = PathBuf::from(&name)
        .join("..")
        .join(&name)
        .join("escaped/archive");
    assert!(build_release_archives(checkout(), "HEAD", "safe/", &relative, ".").is_err());
    assert!(tree(parent.path()).is_empty());
}

#[test]
fn intermediate_and_dangling_parent_links_create_nothing() {
    let temp = support::tempdir();
    let root = temp.path();
    let outside = root.join("outside");
    std::fs::create_dir(&outside).unwrap();
    for target in [outside.clone(), root.join("missing")] {
        let link = root.join("linked");
        if !support::symlink(&target, &link) {
            return; // Symbolic links need a privilege on Windows.
        }
        let before = tree(root);
        assert!(
            build_release_archives(
                checkout(),
                "HEAD",
                "safe/",
                &link.join("nested/archive"),
                "."
            )
            .is_err()
        );
        assert_eq!(tree(root), before);
        assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
        assert!(!root.join("missing").exists());
        let _ = std::fs::remove_file(&link).or_else(|_| std::fs::remove_dir(&link));
    }
}

#[test]
fn existing_and_dangling_archive_links_are_preserved() {
    let temp = support::tempdir();
    let target = temp.path().join("target");
    for suffix in [".zip", ".tar.gz"] {
        let link = temp.path().join(format!("archive{suffix}"));
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(&target, &link).is_ok();
        if !made {
            return; // Symbolic links need a privilege on Windows.
        }
        refused(
            build_release_archives(
                checkout(),
                "HEAD",
                "safe/",
                &temp.path().join("archive"),
                ".",
            ),
            "refusing to overwrite",
        );
        assert!(support_is_link(&link));
        assert!(!target.exists());
        std::fs::remove_file(&link).unwrap();
    }
}

#[test]
fn preflight_rejects_resolved_parent_aliases_without_writing() {
    // A parent whose resolved form differs from its spelling is refused even
    // when no component reports itself as a link, as a Windows junction does not.
    let temp = support::tempdir();
    let root = release_policy::py::resolve(temp.path());
    let outside = root.join("outside");
    std::fs::create_dir(&outside).unwrap();
    let link = root.join("linked");
    #[cfg(windows)]
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&outside)
        .output()
        .is_ok_and(|o| o.status.success());
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&outside, &link).is_ok();
    if !made {
        return;
    }
    let before = tree(&root);
    refused(
        preflight(&link.join("archive"), &root, false),
        "symbolic links",
    );
    assert_eq!(tree(&root), before);
    assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
}

/// The resolved-parent check alone: a parent that is no link anywhere along
/// its spelling, yet resolves to another path. A relative spelling does so on
/// every platform; on Windows an 8.3 short-name temp directory (`RUNNER~1`)
/// does too, when the runner spells TEMP that way.
#[test]
fn preflight_refuses_a_parent_whose_resolved_form_differs_without_a_link() {
    let relative = Path::new("release-policy-no-such-parent").join("archive");
    assert!(!support_is_link(relative.parent().unwrap()));
    refused(preflight(&relative, checkout(), false), "symbolic links");
    let temp = std::env::temp_dir();
    if release_policy::py::resolve(&temp) != temp {
        refused(
            preflight(&temp.join("archive"), checkout(), false),
            "symbolic links",
        );
    }
}

#[test]
fn preflight_refuses_a_relative_destination_outside_the_repository() {
    let temp = support::tempdir();
    let root = release_policy::py::resolve(temp.path());
    let repository = root.join("checkout");
    std::fs::create_dir(&repository).unwrap();
    let before = tree(&root);
    refused(
        preflight(&root.join("outside").join("archive"), &repository, true),
        "inside the repository",
    );
    assert_eq!(tree(&root), before);
}

#[test]
fn component_must_be_a_tree_at_the_selected_historical_commit() {
    let temp = support::tempdir();
    let root = release_policy::py::resolve(temp.path());
    let repo = Repo::new_in(&root);
    repo.write("component", "formerly a file\n");
    let old = repo.commit("blob");
    std::fs::remove_file(repo.path("component")).unwrap();
    repo.write("component/VERSION", "1.2.3\n");
    repo.commit("tree");
    let before = tree(&root);
    refused(
        build_release_archives(
            repo.root(),
            &old,
            "safe/",
            &root.join("outside").join("archive"),
            "component",
        ),
        "tree at the selected commit",
    );
    assert_eq!(tree(&root), before);
}

#[test]
fn failed_archive_generation_removes_only_partial_outputs() {
    let temp = support::tempdir();
    let keep = temp.path().join("keep");
    std::fs::write(&keep, "keep").unwrap();
    let mut real = archives::system_git(checkout());
    let result = build_release_archives_with(
        checkout(),
        "HEAD",
        "safe/",
        &temp.path().join("archive"),
        ".",
        &mut |args, env| {
            if args.iter().any(|a| a == "archive") {
                let output = args
                    .iter()
                    .find_map(|a| a.strip_prefix("--output="))
                    .unwrap();
                std::fs::write(output, "partial").unwrap();
                return Ok((false, String::new()));
            }
            real(args, env)
        },
    );
    assert!(result.is_err());
    assert_eq!(tree(temp.path()), std::slice::from_ref(&keep));
    assert_eq!(std::fs::read(&keep).unwrap(), b"keep");
}

#[test]
fn a_historical_component_is_read_from_its_commit_not_the_checkout() {
    // The archive comes from the selected commit, so a component the checkout
    // has removed since still builds, and one the commit lacks, or reaches
    // through a symlink or gitlink there, is refused whatever the checkout holds.
    let temp = support::tempdir();
    let root = release_policy::py::resolve(temp.path());
    let repo = Repo::new_in(&root);
    repo.write("packages/old/VERSION", "1.0.0\n");
    let old = repo.commit("old component");
    repo.write("link-target", "packages/old");
    let blob = repo.git(&["hash-object", "-w", "link-target"]);
    std::fs::remove_file(repo.path("link-target")).unwrap();
    for entry in [
        format!("120000,{blob},linked"),
        format!("160000,{old},nested"),
    ] {
        repo.git(&["update-index", "--add", "--cacheinfo", &entry]);
    }
    repo.git(&["commit", "-q", "-m", "links"]);
    let links = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["rm", "-q", "-r", "--cached", "linked", "nested"]);
    repo.git(&["rm", "-q", "-r", "packages/old"]);
    for name in ["linked", "nested", "packages/new"] {
        repo.write(&format!("{name}/VERSION"), "2.0.0\n");
    }
    repo.commit("now");
    // Git never commits an empty directory, but a crafted tree can hold one.
    let mktree = |input: &str| {
        let mut child = std::process::Command::new("git")
            .arg("mktree")
            .current_dir(repo.root())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), input.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let empty = mktree("");
    let holder = mktree(&format!("040000 tree {empty}\tempty\n"));
    let hollow = repo.git(&["commit-tree", &holder, "-m", "empty component"]);

    let outputs = build_release_archives(
        repo.root(),
        &old,
        "safe/",
        &root.join("outside").join("old"),
        "packages/old",
    )
    .unwrap();
    let files = zip_files(&outputs[0]);
    assert_eq!(files.keys().collect::<Vec<_>>(), ["safe/VERSION"]);
    assert_eq!(files["safe/VERSION"], b"1.0.0\n");
    for (index, (revision, source, message)) in [
        (links.as_str(), "linked", "symbolic link or gitlink"),
        (links.as_str(), "nested", "symbolic link or gitlink"),
        (links.as_str(), "linked/inner", "symbolic link or gitlink"),
        (
            old.as_str(),
            "packages/old/VERSION/inner",
            "must be a tree at the selected commit",
        ),
        (
            old.as_str(),
            "packages/new",
            "missing at the selected commit",
        ),
        ("HEAD", "packages/old", "missing at the selected commit"),
        (hollow.as_str(), "empty", "must contain tracked Git files"),
    ]
    .into_iter()
    .enumerate()
    {
        let base = root.join("outside").join(format!("case-{index}"));
        refused(
            build_release_archives(repo.root(), revision, "safe/", &base, source),
            message,
        );
    }
}

#[test]
fn failed_tree_and_timestamp_reads_are_unexpected_errors() {
    let temp = support::tempdir();
    let root = release_policy::py::resolve(temp.path());
    let repo = Repo::new_in(&root);
    repo.write("component/VERSION", "1.2.3\n");
    let commit = repo.commit("tree");
    let mut real = archives::system_git(repo.root());
    for (refused_call, qualifier, expected) in [
        (
            "ls-tree",
            "--full-tree",
            format!(
                "unexpected error: Command 'git ls-tree --full-tree -z {commit} -- component' returned non-zero exit status 1."
            ),
        ),
        (
            "ls-tree",
            "-r",
            format!(
                "unexpected error: Command 'git ls-tree -r -z --name-only --full-tree {commit} -- component/' returned non-zero exit status 1."
            ),
        ),
        (
            "show",
            "",
            "unexpected error: Command 'git show' returned non-zero exit status 1.".to_owned(),
        ),
    ] {
        let before = tree(&root);
        let result = build_release_archives_with(
            repo.root(),
            "HEAD",
            "safe/",
            &root.join("outside").join("archive"),
            "component",
            &mut |args, env| {
                if args.first().is_some_and(|a| a == refused_call)
                    && (qualifier.is_empty() || args.get(1).is_some_and(|a| a == qualifier))
                {
                    return Ok((false, String::new()));
                }
                real(args, env)
            },
        );
        assert_eq!(result.unwrap_err(), expected);
        assert_eq!(tree(&root), before);
    }
}

#[test]
fn a_git_that_cannot_start_is_an_os_error() {
    if !support::rerun_without_programs("a_git_that_cannot_start_is_an_os_error") {
        return;
    }
    let mut git = archives::system_git(Path::new("."));
    let error = git(&["status".to_owned()], &[]).unwrap_err();
    assert!(!error.is_empty());
    #[cfg(unix)]
    assert!(error.ends_with(": 'git'"), "{error}");
}
