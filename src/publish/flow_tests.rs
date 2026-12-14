// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for the release-publishing flow, retries and summary errors.

use super::tests::{
    Fixture, MockCmd, SHA1, SHA2, fail_code, nop_cmd, nop_main, nop_sleep, ok, params_for,
};
use super::*;
use serde_json::json;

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
    let err = run_arch(
        &consumer,
        &cfg,
        &mut |p, a| bad_id.call(p, a),
        &mut nop_sleep,
    )
    .unwrap_err();
    assert_eq!(err, "created release identity mismatch");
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
fn flow_never_undrafts_when_tag_moves_after_build() {
    let created_ok = release_json(7, "v1.2.3", "v1.2.3", true, Some("Release notes.\n"));
    let cleanup = release_json(7, "v1.2.3", "v1.2.3", true, None);
    for (family, recheck_out, expected_commit) in [
        (
            Family::Archives,
            format!("{SHA2}\trefs/tags/v1.2.3^{{}}\n"),
            SHA2,
        ),
        (
            Family::Binaries,
            format!("{SHA2}\trefs/tags/v1.2.3^{{}}\n"),
            SHA2,
        ),
        (Family::Binaries, String::new(), ""),
    ] {
        let fix = Fixture::new(family);
        let consumer = fix.consumer();
        let assets = fix.assets_json(family);
        let draft_ok = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false,"body":"Release notes.\n","assets":assets}).to_string();
        let mut seq = vec![
            ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
            ok(&created_ok),
        ];
        for _ in 0..assets.as_array().unwrap().len() {
            seq.push(ok(""));
        }
        seq.extend([ok(&draft_ok), ok(&recheck_out), ok(&cleanup), ok("")]);
        let mut cmd = MockCmd::new(seq);
        let mut undrafted = false;
        let mut deleted = false;
        let err = run_with(
            &params_for(family, &consumer),
            &fix.config(),
            &mut |p, a| {
                undrafted |= a.contains(&"draft=false");
                deleted |= a.contains(&"DELETE");
                cmd.call(p, a)
            },
            &mut nop_main,
            &mut nop_sleep,
        )
        .unwrap_err();
        assert_eq!(
            err,
            format!("remote tag v1.2.3 resolved to '{expected_commit}', expected {SHA1}")
        );
        assert!(!undrafted);
        assert!(deleted);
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
        use super::tests::HEX64;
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
