// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for parameters, assets and summary rendering.

use super::*;
use serde_json::json;
use std::collections::VecDeque;

pub(super) const SHA1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub(super) const SHA2: &str = "cccccccccccccccccccccccccccccccccccccccc";
pub(super) const HEX64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const ARCHIVE_NAMES: &[&str] = &[
    "example-1.2.3.zip",
    "example-1.2.3.tar.gz",
    "example-1.2.3.spdx.json",
    "SHA256SUMS",
    "example-1.2.3.intoto.jsonl",
    "example-1.2.3-example-skill.zip",
    "example-1.2.3-skills.bundle.zip",
];

const BINARY_NAMES: &[&str] = &[
    "example-1.2.3.zip",
    "example-1.2.3.tar.gz",
    "example-1.2.3.spdx.json",
    "example-1.2.3-x86_64-unknown-linux-musl.tar.gz",
    "example-1.2.3-x86_64-unknown-linux-musl.spdx.json",
    "example-1.2.3-aarch64-unknown-linux-musl.tar.gz",
    "example-1.2.3-aarch64-unknown-linux-musl.spdx.json",
    "example-1.2.3-x86_64-apple-darwin.tar.gz",
    "example-1.2.3-x86_64-apple-darwin.spdx.json",
    "example-1.2.3-aarch64-apple-darwin.tar.gz",
    "example-1.2.3-aarch64-apple-darwin.spdx.json",
    "example-1.2.3-x86_64-pc-windows-msvc.zip",
    "example-1.2.3-x86_64-pc-windows-msvc.spdx.json",
    "example-1.2.3-aarch64-pc-windows-msvc.zip",
    "example-1.2.3-aarch64-pc-windows-msvc.spdx.json",
    "SHA256SUMS",
    "example-1.2.3.intoto.jsonl",
];

const PYTHON_NAMES: &[&str] = &[
    "example-1.2.3-py3-none-any.whl",
    "example-1.2.3.tar.gz",
    "example-1.2.3.spdx.json",
    "release-manifest.json",
    "SHA256SUMS",
    "example-1.2.3.intoto.jsonl",
];

pub(super) struct Fixture {
    pub(super) dir: tempfile::TempDir,
}

impl Fixture {
    pub(super) fn new(family: Family) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let consumer = dir.path().join("consumer");
        let dist = consumer.join("dist");
        let scripts = dir.path().join("workspace").join("policy").join("scripts");
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::create_dir_all(&scripts).unwrap();
        std::fs::write(consumer.join("RELEASE_NOTES.md"), b"Release notes.\n").unwrap();
        let names = match family {
            Family::Archives => ARCHIVE_NAMES,
            Family::Binaries => BINARY_NAMES,
            Family::Python => PYTHON_NAMES,
        };
        for name in names {
            std::fs::write(dist.join(name), format!("{name}\n")).unwrap();
        }
        Self { dir }
    }

    pub(super) fn consumer(&self) -> PathBuf {
        self.dir.path().join("consumer")
    }

    pub(super) fn config(&self) -> Config {
        Config {
            delay: DEFAULT_DELAY,
            repository: "example/fixture".into(),
            github_sha: SHA1.into(),
            workspace: Some(self.dir.path().join("workspace")),
            step_summary: Some(self.dir.path().join("summary.md")),
        }
    }

    pub(super) fn assets_json(&self, family: Family) -> Value {
        let assets = collect_assets(family, &self.consumer(), "example", "1.2.3").unwrap();
        Value::Array(
            assets
                .into_iter()
                .map(|a| {
                    let raw = std::fs::read(&a.path).unwrap();
                    json!({"name": a.name, "digest": format!("sha256:{}", sha256(&raw))})
                })
                .collect(),
        )
    }
}

pub(super) fn params_for<'a>(family: Family, source_path: &'a Path) -> Params<'a> {
    Params {
        family,
        tag: "v1.2.3",
        expected_commit: SHA1,
        stem: "example",
        version: "1.2.3",
        source_path,
        source_directory: ".",
        extra_assets: &[],
    }
}

pub(super) struct MockCmd {
    responses: VecDeque<Result<CmdOut>>,
}

impl MockCmd {
    pub(super) fn new(items: Vec<Result<CmdOut>>) -> Self {
        Self {
            responses: items.into(),
        }
    }

    pub(super) fn call(&mut self, _program: &str, _args: &[&str]) -> Result<CmdOut> {
        self.responses.pop_front().expect("unexpected call")
    }
}

thread_local! {
    static NOP_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn nop_cmd(_: &str, _: &[&str]) -> Result<CmdOut> {
    NOP_CALLS.with(|c| c.set(c.get() + 1));
    ok("")
}

pub(super) fn nop_main(_: &str, _: &str, _: &str) -> Result<()> {
    Ok(())
}

pub(super) fn nop_sleep(_: Duration) {}

pub(super) fn ok(stdout: &str) -> Result<CmdOut> {
    Ok(CmdOut {
        code: 0,
        stdout: stdout.to_owned(),
    })
}

pub(super) fn fail_code(code: i32) -> Result<CmdOut> {
    Ok(CmdOut {
        code,
        stdout: String::new(),
    })
}

#[test]
fn rejects_bad_repository_and_tag() {
    assert_eq!(nop_cmd("", &[]).unwrap().code, 0);
    nop_sleep(Duration::ZERO);
    let path = Path::new(".");
    let bad_repo = Config {
        delay: DEFAULT_DELAY,
        repository: "bad/..".into(),
        github_sha: SHA1.into(),
        workspace: None,
        step_summary: None,
    };
    let err = run_with(
        &params_for(Family::Archives, path),
        &bad_repo,
        &mut nop_cmd,
        &mut nop_main,
        &mut nop_sleep,
    )
    .unwrap_err();
    assert!(err.contains("is not owner/name"), "{err}");

    let cfg = Config {
        repository: "example/fixture".into(),
        ..bad_repo
    };
    for bad_tag in [
        "", "-v1", "a..b", "v1\n2", "v1\"2", "v1'2", "v1\\2", "v1?2", "v1#2", "v1%2", "v1 2",
    ] {
        let p = Params {
            tag: bad_tag,
            ..params_for(Family::Archives, path)
        };
        assert!(
            run_with(&p, &cfg, &mut nop_cmd, &mut nop_main, &mut nop_sleep).is_err(),
            "{bad_tag:?}"
        );
    }
}

#[test]
fn rejects_bad_sha_stem_and_source_directory() {
    let path = Path::new(".");
    let cfg = Config {
        delay: DEFAULT_DELAY,
        repository: "example/fixture".into(),
        github_sha: SHA1.into(),
        workspace: None,
        step_summary: None,
    };
    for p in [
        Params {
            expected_commit: "short",
            ..params_for(Family::Archives, path)
        },
        Params {
            stem: "bad/stem",
            ..params_for(Family::Archives, path)
        },
        Params {
            source_directory: "",
            ..params_for(Family::Archives, path)
        },
    ] {
        assert!(run_with(&p, &cfg, &mut nop_cmd, &mut nop_main, &mut nop_sleep).is_err());
    }
}

#[test]
fn collect_assets_checks_directory_names_and_labels() {
    let missing = tempfile::tempdir().unwrap();
    assert!(collect_assets(Family::Archives, missing.path(), "example", "1.2.3").is_err());

    let dist = missing.path().join("dist");
    std::fs::create_dir(&dist).unwrap();
    std::fs::write(dist.join("example-1.2.3-bad skill.zip"), b"x").unwrap();
    let err = collect_assets(Family::Archives, missing.path(), "example", "1.2.3").unwrap_err();
    assert!(err.contains("invalid asset file name"), "{err}");

    let archives = Fixture::new(Family::Archives);
    let fault_err = with_fault("publish::skill_entry", || {
        collect_assets(Family::Archives, &archives.consumer(), "example", "1.2.3")
    })
    .unwrap_err();
    assert!(
        fault_err.contains("injected fault at publish::skill_entry"),
        "{fault_err}"
    );
    let listed =
        collect_assets(Family::Archives, &archives.consumer(), "example", "1.2.3").unwrap();
    assert_eq!(listed.len(), 7);
    assert_eq!(
        listed[5].label.as_deref(),
        Some("Upload%20ZIP%20for%20skill%20example-skill")
    );
    assert_eq!(
        listed[6].label.as_deref(),
        Some("Bundle%20of%20skill%20upload%20ZIPs")
    );

    let binaries = Fixture::new(Family::Binaries);
    assert_eq!(
        collect_assets(Family::Binaries, &binaries.consumer(), "example", "1.2.3")
            .unwrap()
            .len(),
        17
    );
    let python = Fixture::new(Family::Python);
    let py_assets = collect_assets(Family::Python, &python.consumer(), "example", "1.2.3").unwrap();
    assert_eq!(py_assets.len(), 6);
    assert!(py_assets.iter().all(|a| a.label.is_none()));
}

#[test]
fn render_summary_rejects_bad_inputs() {
    let assets = vec!["SHA256SUMS".to_owned()];
    let good = vec![("SHA256SUMS".to_owned(), format!("sha256:{HEX64}"))];
    for (req_assets, req_digests, policy) in [
        (&assets, &good, "bad"),
        (&vec!["other".to_owned()], &good, SHA2),
        (
            &assets,
            &vec![("SHA256SUMS".to_owned(), "noprefix".to_owned())],
            SHA2,
        ),
        (
            &assets,
            &vec![("SHA256SUMS".to_owned(), "sha256:short".to_owned())],
            SHA2,
        ),
    ] {
        assert!(
            render_summary(
                "o/r",
                "publish-archives",
                "v1.2.3",
                SHA1,
                req_assets,
                req_digests,
                policy
            )
            .is_err()
        );
    }
}

#[test]
fn render_summary_formats_valid_markdown() {
    let assets = vec!["SHA256SUMS".to_owned()];
    let good = vec![("SHA256SUMS".to_owned(), format!("sha256:{HEX64}"))];
    let md = render_summary(
        "o/r",
        "publish-archives",
        "v1.2.3",
        SHA1,
        &assets,
        &good,
        SHA2,
    )
    .unwrap();
    assert!(md.contains(&format!("| `SHA256SUMS` | `{HEX64}` |")));
    assert!(md.contains(
        "--signer-workflow ryanduguid/release-policy/.github/workflows/publish-archives.yml"
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_matching_skill_archive_fails_before_post() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let archives = Fixture::new(Family::Archives);
    let bad = OsStr::from_bytes(b"example-1.2.3-bad\xff.zip");
    std::fs::write(archives.consumer().join("dist").join(bad), b"x").unwrap();
    let err =
        collect_assets(Family::Archives, &archives.consumer(), "example", "1.2.3").unwrap_err();
    assert_eq!(err, "non-UTF-8 skill archive filename");

    NOP_CALLS.with(|c| c.set(0));
    let flow_err = run_with(
        &params_for(Family::Archives, &archives.consumer()),
        &archives.config(),
        &mut nop_cmd,
        &mut nop_main,
        &mut nop_sleep,
    )
    .unwrap_err();
    assert_eq!(flow_err, "non-UTF-8 skill archive filename");
    assert_eq!(NOP_CALLS.with(std::cell::Cell::get), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_unrelated_entry_does_not_block_valid_archives() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let archives = Fixture::new(Family::Archives);
    let dist = archives.consumer().join("dist");
    for name in [
        b"unrelated-\xff.zip".as_slice(),
        b"unrelated-\xff.txt".as_slice(),
    ] {
        std::fs::write(dist.join(OsStr::from_bytes(name)), b"x").unwrap();
    }
    let listed =
        collect_assets(Family::Archives, &archives.consumer(), "example", "1.2.3").unwrap();
    assert_eq!(listed.len(), 7);
}

fn extra_fixture() -> (Fixture, PathBuf) {
    let fix = Fixture::new(Family::Binaries);
    let dist = fix.consumer().join("dist");
    std::fs::write(dist.join("example.mcpb"), b"bundle\n").unwrap();
    std::fs::write(dist.join("empty.mcpb"), b"").unwrap();
    std::fs::write(dist.join("unlisted.mcpb"), b"unlisted\n").unwrap();
    std::fs::create_dir(dist.join("dir.mcpb")).unwrap();
    let sums = format!(
        "{}  example.mcpb\n{}  empty.mcpb\n",
        sha256(b"bundle\n"),
        sha256(b"")
    );
    std::fs::write(dist.join("SHA256SUMS"), sums).unwrap();
    (fix, dist)
}

/// Writes `name` into `dist` where the filesystem allows and lists its digest
/// in `SHA256SUMS`, so that only the name rule can refuse it.
fn list_extra(dist: &Path, name: &str) {
    if name.is_empty() || name.contains(['/', '\\']) {
        return;
    }
    let path = dist.join(name);
    if !path.exists() {
        let _ = std::fs::write(&path, b"extra\n");
    }
    if let Ok(bytes) = std::fs::read(&path) {
        let mut sums = std::fs::read_to_string(dist.join("SHA256SUMS")).unwrap();
        sums.push_str(&format!("{}  {name}\n", sha256(&bytes)));
        std::fs::write(dist.join("SHA256SUMS"), sums).unwrap();
    }
}

#[test]
fn extra_assets_follow_the_fixed_assets_only_when_sha256sums_lists_them() {
    let (fix, dist) = extra_fixture();
    let longest = format!("{}.mcpb", "a".repeat(123));
    list_extra(&dist, &longest);
    let fixed = collect_assets(Family::Binaries, &fix.consumer(), "example", "1.2.3").unwrap();
    let mut assets = fixed.clone();
    push_extra_assets(&mut assets, &dist, "1.2.3", &[]).unwrap();
    assert_eq!(assets, fixed);
    push_extra_assets(
        &mut assets,
        &dist,
        "1.2.3",
        &["example.mcpb".to_owned(), longest.clone()],
    )
    .unwrap();
    assert_eq!(assets[..fixed.len()], fixed[..]);
    let extra = &assets[fixed.len()];
    assert_eq!(
        (
            assets.len(),
            extra.name.as_str(),
            extra.media_type,
            extra.label.as_deref(),
            assets[fixed.len() + 1].name.as_str()
        ),
        (
            fixed.len() + 2,
            "example.mcpb",
            "application/octet-stream",
            None,
            longest.as_str()
        )
    );
}

#[test]
fn extra_assets_refuse_names_by_the_name_rule() {
    let too_long = format!("{}.mcpb", "a".repeat(124));
    for names in [
        vec!["SHA256SUMS"],
        vec!["sha256sums"],
        vec!["example-1.2.3.intoto.jsonl"],
        vec!["EXAMPLE-1.2.3.zip"],
        vec!["example.mcpb", "example.mcpb"],
        vec!["example.mcpb", "EXAMPLE.mcpb"],
        vec![""],
        vec!["-example.mcpb"],
        vec![".example.mcpb"],
        vec!["a..mcpb"],
        vec!["dir/example.mcpb"],
        vec!["/example.mcpb"],
        vec!["*.mcpb"],
        vec!["example mcpb"],
        vec!["example;mcpb"],
        vec!["example.mcpb."],
        vec![too_long.as_str()],
        vec!["other-1.2.3-x86_64-unknown-linux-musl.tar.gz"],
        vec!["other-1.2.3-aarch64-pc-windows-msvc.zip"],
    ] {
        let (fix, dist) = extra_fixture();
        let fixed = collect_assets(Family::Binaries, &fix.consumer(), "example", "1.2.3").unwrap();
        for name in &names {
            list_extra(&dist, name);
        }
        let names: Vec<String> = names.into_iter().map(str::to_owned).collect();
        let err = push_extra_assets(&mut fixed.clone(), &dist, "1.2.3", &names).unwrap_err();
        assert!(
            err.contains("invalid or repeated extra asset name"),
            "{names:?}: {err}"
        );
    }
}

#[test]
fn extra_assets_refuse_missing_empty_irregular_or_unlisted_files() {
    let (fix, dist) = extra_fixture();
    let fixed = collect_assets(Family::Binaries, &fix.consumer(), "example", "1.2.3").unwrap();
    for name in ["missing.mcpb", "empty.mcpb", "dir.mcpb", "unlisted.mcpb"] {
        let mut assets = fixed.clone();
        assert!(
            push_extra_assets(&mut assets, &dist, "1.2.3", &[name.to_owned()]).is_err(),
            "{name}"
        );
    }
    // Bytes changed after SHA256SUMS was written are never uploaded.
    std::fs::write(dist.join("example.mcpb"), b"changed\n").unwrap();
    let example = ["example.mcpb".to_owned()];
    let err = push_extra_assets(&mut fixed.clone(), &dist, "1.2.3", &example).unwrap_err();
    assert!(err.contains("does not match its SHA256SUMS line"), "{err}");
    std::fs::remove_file(dist.join("SHA256SUMS")).unwrap();
    assert!(push_extra_assets(&mut fixed.clone(), &dist, "1.2.3", &example).is_err());
}

#[cfg(unix)]
#[test]
fn extra_asset_symlink_is_refused() {
    let (fix, dist) = extra_fixture();
    std::os::unix::fs::symlink(dist.join("example.mcpb"), dist.join("link.mcpb")).unwrap();
    let mut sums = std::fs::read_to_string(dist.join("SHA256SUMS")).unwrap();
    sums.push_str(&format!("{}  link.mcpb\n", sha256(b"bundle\n")));
    std::fs::write(dist.join("SHA256SUMS"), sums).unwrap();
    let mut assets = collect_assets(Family::Binaries, &fix.consumer(), "example", "1.2.3").unwrap();
    let err =
        push_extra_assets(&mut assets, &dist, "1.2.3", &["link.mcpb".to_owned()]).unwrap_err();
    assert!(err.contains("not a non-empty regular file"), "{err}");
}

/// Publishes `extra` through a fake `gh` that answers the tag check, the
/// draft creation and each upload, refusing every later call. Returns the
/// result and each upload's content type and URL.
fn publish_with_extras(fix: &Fixture, extra: &[String]) -> (Result<()>, Vec<String>) {
    let consumer = fix.consumer();
    let created = json!({"id": 7, "tag_name": "v1.2.3", "name": "v1.2.3", "draft": true,
               "prerelease": false, "body": "Release notes.\n"})
    .to_string();
    let mut calls = Vec::new();
    let mut gh = |program: &str, args: &[&str]| {
        calls.push(args.join(" "));
        if program == "git" {
            return ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n"));
        }
        if args
            .iter()
            .any(|a| a.starts_with("https://uploads.github.com/"))
        {
            return ok("");
        }
        if args
            .last()
            .is_some_and(|a| a.ends_with("create-release.json"))
        {
            return ok(&created);
        }
        fail_code(1)
    };
    let params = Params {
        extra_assets: extra,
        ..params_for(Family::Binaries, &consumer)
    };
    let result = run_with(
        &params,
        &fix.config(),
        &mut gh,
        &mut nop_main,
        &mut nop_sleep,
    );
    (result, calls)
}

#[test]
fn publish_binaries_refuses_an_unlisted_extra_asset_before_any_call() {
    let (fix, _dist) = extra_fixture();
    let (result, calls) = publish_with_extras(&fix, &["unlisted.mcpb".to_owned()]);
    let err = result.unwrap_err();
    assert!(err.contains("does not match its SHA256SUMS line"), "{err}");
    assert!(calls.is_empty(), "{calls:?}");
}

#[test]
fn publish_binaries_uploads_extra_assets_after_the_fixed_ones() {
    let (fix, _dist) = extra_fixture();
    let (result, calls) = publish_with_extras(&fix, &["example.mcpb".to_owned()]);
    assert!(result.is_err());
    let uploads: Vec<&String> = calls
        .iter()
        .filter(|c| c.contains("https://uploads.github.com/"))
        .collect();
    assert_eq!(uploads.len(), 18, "{uploads:?}");
    let last = uploads[17];
    assert!(
        last.contains("Content-Type: application/octet-stream "),
        "{last}"
    );
    assert!(last.contains("/assets?name=example.mcpb "), "{last}");
}
