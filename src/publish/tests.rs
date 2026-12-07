// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the release-publishing core and summary rendering.

use super::*;
use std::collections::VecDeque;

const SHA1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA2: &str = "cccccccccccccccccccccccccccccccccccccccc";
const HEX64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new(family: Family) -> Self {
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

    fn consumer(&self) -> PathBuf {
        self.dir.path().join("consumer")
    }

    fn config(&self) -> Config {
        Config {
            delay: DEFAULT_DELAY,
            repository: "example/fixture".into(),
            github_sha: SHA1.into(),
            workspace: Some(self.dir.path().join("workspace")),
            step_summary: Some(self.dir.path().join("summary.md")),
        }
    }

    fn assets_json(&self, family: Family) -> Value {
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

fn params_for<'a>(family: Family, source_path: &'a Path) -> Params<'a> {
    Params {
        family,
        tag: "v1.2.3",
        expected_commit: SHA1,
        stem: "example",
        version: "1.2.3",
        source_path,
        source_directory: ".",
    }
}

struct MockCmd {
    responses: VecDeque<Result<CmdOut>>,
}

impl MockCmd {
    fn new(items: Vec<Result<CmdOut>>) -> Self {
        Self {
            responses: items.into(),
        }
    }

    fn call(&mut self, _program: &str, _args: &[&str]) -> Result<CmdOut> {
        self.responses.pop_front().expect("unexpected call")
    }
}

fn nop_cmd(_: &str, _: &[&str]) -> Result<CmdOut> {
    ok("")
}

fn nop_main(_: &str, _: &str, _: &str) -> Result<()> {
    Ok(())
}

fn nop_sleep(_: Duration) {}

fn ok(stdout: &str) -> Result<CmdOut> {
    Ok(CmdOut {
        code: 0,
        stdout: stdout.to_owned(),
    })
}

fn fail_code(code: i32) -> Result<CmdOut> {
    Ok(CmdOut {
        code,
        stdout: String::new(),
    })
}

fn release_json(id: u64, tag_name: &str, name: &str, draft: bool, body: Option<&str>) -> String {
    let mut obj =
        json!({"id": id, "tag_name": tag_name, "name": name, "draft": draft, "prerelease": false});
    if let Some(text) = body {
        obj["body"] = json!(text);
    }
    obj.to_string()
}

fn push_prefix_calls(seq: &mut Vec<Result<CmdOut>>, created: &str) {
    seq.push(ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")));
    seq.push(ok(created));
    for _ in 0..7 {
        seq.push(ok(""));
    }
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

fn run_arch(consumer: &Path, cfg: &Config, cmd: &mut Cmd, sleep: &mut Sleep) -> Result<()> {
    run_with(
        &params_for(Family::Archives, consumer),
        cfg,
        cmd,
        &mut nop_main,
        sleep,
    )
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

#[test]
fn flow_stops_on_bad_notes_or_missing_release_id() {
    let fix = Fixture::new(Family::Archives);
    let consumer = fix.consumer();
    let cfg = fix.config();
    std::fs::write(consumer.join("RELEASE_NOTES.md"), [0xff]).unwrap();
    assert!(run_arch(&consumer, &cfg, &mut nop_cmd, &mut nop_sleep).is_err());
    std::fs::write(consumer.join("RELEASE_NOTES.md"), b"Release notes.\n").unwrap();

    let mut cmd = MockCmd::new(vec![
        ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
        ok(r#"{"id":"not-num"}"#),
    ]);
    assert!(run_arch(&consumer, &cfg, &mut |p, a| cmd.call(p, a), &mut nop_sleep).is_err());
}

#[test]
fn flow_cleans_up_on_created_identity_mismatch() {
    let fix = Fixture::new(Family::Archives);
    let consumer = fix.consumer();
    let cfg = fix.config();
    let cleanup = release_json(7, "v1.2.3", "v1.2.3", true, None);
    let mut bad_id = MockCmd::new(vec![
        ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
        ok(&release_json(
            7,
            "v1.2.3",
            "wrong",
            true,
            Some("Release notes.\n"),
        )),
        ok(&cleanup),
        fail_code(1),
    ]);
    assert!(
        run_arch(
            &consumer,
            &cfg,
            &mut |p, a| bad_id.call(p, a),
            &mut nop_sleep
        )
        .is_err()
    );
}

#[test]
fn flow_cleans_up_on_created_notes_mismatch() {
    let fix = Fixture::new(Family::Archives);
    let consumer = fix.consumer();
    let cfg = fix.config();
    let cleanup = release_json(7, "v1.2.3", "v1.2.3", true, None);
    let mut bad_notes = MockCmd::new(vec![
        ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
        ok(&release_json(7, "v1.2.3", "v1.2.3", true, Some("bad"))),
        ok(&cleanup),
        ok(""),
    ]);
    let err = run_arch(
        &consumer,
        &cfg,
        &mut |p, a| bad_notes.call(p, a),
        &mut nop_sleep,
    )
    .unwrap_err();
    assert!(err.contains("created-release-notes.md"), "{err}");
}

fn success_retry_responses(assets: &Value) -> Vec<Result<CmdOut>> {
    let body = "Release notes.\n";
    let mut seq = vec![
        ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
        ok(&release_json(7, "untagged-1", "v1.2.3", true, Some(body))),
        ok(&release_json(7, "v1.2.3", "v1.2.3", true, Some(body))),
    ];
    for _ in 0..7 {
        seq.push(ok(""));
    }
    let draft_null = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false,"body":body,"assets":[{"name":"SHA256SUMS","digest":null}]}).to_string();
    let draft_ok = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false,"body":body,"assets":assets}).to_string();
    let pub_mut = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":false,"prerelease":false,"immutable":false,"body":body,"assets":assets}).to_string();
    let pub_ok = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":false,"prerelease":false,"immutable":true,"body":body,"assets":assets}).to_string();
    seq.extend([
        ok(&draft_null),
        ok(&draft_ok),
        ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
        ok("7\n"),
        ok(""),
        ok(&pub_mut),
        ok(&pub_ok),
        ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
        fail_code(1),
        ok(""),
        fail_code(1),
        ok(""),
    ]);
    for _ in 0..6 {
        seq.push(ok(""));
    }
    seq
}

#[test]
fn flow_retries_and_succeeds_without_workspace_summary() {
    assert_eq!(Family::Archives.summary_workflow(), "publish-archives");
    assert_eq!(Family::Binaries.summary_workflow(), "release-binary");
    assert_eq!(Family::Python.summary_workflow(), "release-python");
    let fix = Fixture::new(Family::Archives);
    let consumer = fix.consumer();
    let assets = fix.assets_json(Family::Archives);
    let mut cmd = MockCmd::new(success_retry_responses(&assets));
    let mut sleeps = 0;
    let cfg = Config {
        workspace: None,
        ..fix.config()
    };
    assert!(
        run_arch(&consumer, &cfg, &mut |p, a| cmd.call(p, a), &mut |_| {
            sleeps += 1
        })
        .is_ok()
    );
    assert_eq!(sleeps, 5);
    assert!(!cfg.step_summary.as_ref().unwrap().exists());
}

#[test]
fn flow_cleans_up_on_sha_or_release_list_or_patch_failure() {
    let fix = Fixture::new(Family::Archives);
    let consumer = fix.consumer();
    let assets = fix.assets_json(Family::Archives);
    let created_ok = release_json(7, "v1.2.3", "v1.2.3", true, Some("Release notes.\n"));
    let draft_ok = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false,"body":"Release notes.\n","assets":assets}).to_string();
    let cleanup = release_json(7, "v1.2.3", "v1.2.3", true, None);
    for mode in ["sha", "list", "patch"] {
        let mut seq = Vec::new();
        push_prefix_calls(&mut seq, &created_ok);
        seq.extend([
            ok(&draft_ok),
            ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
        ]);
        if mode == "list" {
            seq.push(ok("7\n99\n"));
        } else if mode == "patch" {
            seq.extend([ok("7\n"), fail_code(1)]);
        }
        seq.extend([ok(&cleanup), ok("")]);
        let mut cmd = MockCmd::new(seq);
        let mut cfg = fix.config();
        if mode == "sha" {
            cfg.github_sha = SHA2.into();
        }
        assert!(run_arch(&consumer, &cfg, &mut |p, a| cmd.call(p, a), &mut nop_sleep).is_err());
    }
}

#[test]
fn flow_keeps_published_release_when_tag_moves() {
    let fix = Fixture::new(Family::Archives);
    let consumer = fix.consumer();
    let cfg = fix.config();
    let assets = fix.assets_json(Family::Archives);
    let created_ok = release_json(7, "v1.2.3", "v1.2.3", true, Some("Release notes.\n"));
    let draft_ok = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false,"body":"Release notes.\n","assets":assets}).to_string();
    let pub_ok = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":false,"prerelease":false,"immutable":true,"body":"Release notes.\n","assets":assets}).to_string();
    let mut seq = Vec::new();
    push_prefix_calls(&mut seq, &created_ok);
    seq.extend([
        ok(&draft_ok),
        ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
        ok("7\n"),
        ok(""),
        ok(&pub_ok),
        ok(&format!("{SHA2}\trefs/tags/v1.2.3^{{}}\n")),
    ]);
    let mut cmd = MockCmd::new(seq);
    assert!(run_arch(&consumer, &cfg, &mut |p, a| cmd.call(p, a), &mut nop_sleep).is_err());
}

#[test]
fn append_summary_rejects_symlink_and_full_device() {
    let fix = Fixture::new(Family::Archives);
    let consumer = fix.consumer();
    let cfg = fix.config();
    #[cfg(unix)]
    {
        let target = fix.dir.path().join("target.md");
        let link = fix.dir.path().join("link.md");
        std::fs::write(&target, "").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = append_summary(
            &link,
            cfg.workspace.as_deref(),
            &params_for(Family::Archives, &consumer),
            "example/fixture",
            &[],
            &[],
            &mut nop_cmd,
        )
        .unwrap_err();
        assert!(err.contains("symbolic link"), "{err}");
    }
    #[cfg(target_os = "linux")]
    {
        let mut sum_cmd = MockCmd::new(vec![ok(&format!("{SHA1}\n"))]);
        let err = append_summary(
            Path::new("/dev/full"),
            cfg.workspace.as_deref(),
            &params_for(Family::Archives, &consumer),
            "example/fixture",
            &["SHA256SUMS".into()],
            &[("SHA256SUMS".into(), format!("sha256:{HEX64}"))],
            &mut |p, a| sum_cmd.call(p, a),
        )
        .unwrap_err();
        assert!(!err.is_empty());
    }
    let _ = (&consumer, &cfg);
}
