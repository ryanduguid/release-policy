// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! End-to-end draft, upload, verification, publish and cleanup flow.

use super::{
    API_VERSION, Asset, Cmd, Config, MainCheck, Params, Sleep, append_summary, check_owner_name,
    cleanup_current_draft, collect_assets, get_release, is_release_identity, notes_match,
    parse_json, push_extra_assets, release_digests, remote_tag_commit, retry, run_checked,
    system_run, validate_params, verify_command,
};
use crate::{Result, common::*, gates_github, py};
use serde_json::Value;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::Duration;

type DigestPairs = Vec<(String, String)>;

struct State {
    release_id: Option<u64>,
    published: bool,
}

fn prepare_create_payload(
    source_path: &Path,
    tag: &str,
) -> Result<(String, tempfile::TempDir, PathBuf)> {
    let notes_path = source_path.join("RELEASE_NOTES.md");
    let notes_bytes = read_bytes(&notes_path)?;
    let notes = py::decode_utf8(&notes_bytes).map_err(|e| e.to_string())?;
    let temp = tempfile::tempdir().map_err(|e| io_error(e, &std::env::temp_dir()))?;
    let create_path = temp.path().join("create-release.json");
    let payload = json!({
        "tag_name": tag,
        "name": tag,
        "body": notes,
        "draft": true,
        "prerelease": false,
    });
    write_bytes(&create_path, payload.to_string().as_bytes())?;
    Ok((notes, temp, create_path))
}

fn settle_draft_tag(
    config: &Config,
    tag: &str,
    release_id: u64,
    mut created: Value,
    cmd: &mut Cmd,
    sleep: &mut Sleep,
) -> Result<Value> {
    let mut first = true;
    retry(
        config.delay,
        sleep,
        || {
            if !first {
                created = get_release(&config.repository, release_id, cmd)?;
            }
            first = false;
            if !is_release_identity(&created, release_id, tag, true, false) {
                return Err("created release identity mismatch".into());
            }
            let tag_name = created["tag_name"].as_str().unwrap_or("");
            if tag_name == tag {
                return Ok(Some(created.clone()));
            }
            if !tag_name.starts_with("untagged-") {
                return Err(format!("unexpected draft tag_name '{tag_name}'"));
            }
            Ok(None)
        },
        "draft release tag did not settle",
    )
}

fn create_and_settle_draft(
    params: &Params,
    config: &Config,
    state: &mut State,
    notes: &str,
    create_path: &Path,
    cmd: &mut Cmd,
    sleep: &mut Sleep,
) -> Result<u64> {
    remote_tag_commit(&config.repository, params.tag, params.expected_commit, cmd)?;
    let releases_endpoint = format!("repos/{}/releases", config.repository);
    let create_str = create_path.to_str().ok_or("non-UTF-8 temp path")?;
    let out = run_checked(
        "gh",
        &[
            "api",
            "--method",
            "POST",
            "-H",
            API_VERSION,
            &releases_endpoint,
            "--input",
            create_str,
        ],
        cmd,
    )?;
    let created = parse_json(&out.stdout, "create release")?;
    let release_id = created["id"]
        .as_u64()
        .ok_or("created release response missing integer id")?;
    state.release_id = Some(release_id);
    let settled = settle_draft_tag(config, params.tag, release_id, created, cmd, sleep)?;
    if !notes_match(notes, &settled) {
        return Err("created-release-notes.md differs from RELEASE_NOTES.md".into());
    }
    Ok(release_id)
}

fn upload_all_assets(
    assets: &[Asset],
    repo: &str,
    release_id: u64,
    cmd: &mut Cmd,
) -> Result<(Vec<String>, DigestPairs)> {
    let upload_base =
        format!("https://uploads.github.com/repos/{repo}/releases/{release_id}/assets");
    for asset in assets {
        let query = match &asset.label {
            Some(label) => format!("name={}&label={label}", asset.name),
            None => format!("name={}", asset.name),
        };
        let url = format!("{upload_base}?{query}");
        let header = format!("Content-Type: {}", asset.media_type);
        let file_str = asset.path.to_str().ok_or("non-UTF-8 asset path")?;
        run_checked(
            "gh",
            &[
                "api", "--method", "POST", "-H", &header, &url, "--input", file_str,
            ],
            cmd,
        )?;
    }
    let mut expected_assets: Vec<String> = assets.iter().map(|a| a.name.clone()).collect();
    expected_assets.sort();
    let mut expected_digests = Vec::with_capacity(assets.len());
    for asset in assets {
        let digest = format!("sha256:{}", sha256(&read_bytes(&asset.path)?));
        expected_digests.push((asset.name.clone(), digest));
    }
    expected_digests.sort();
    Ok((expected_assets, expected_digests))
}

fn wait_for_draft(
    config: &Config,
    tag: &str,
    release_id: u64,
    expected_digests: &[(String, String)],
    notes: &str,
    cmd: &mut Cmd,
    sleep: &mut Sleep,
) -> Result<()> {
    let draft = retry(
        config.delay,
        sleep,
        || {
            let rel = get_release(&config.repository, release_id, cmd)?;
            let matched = is_release_identity(&rel, release_id, tag, true, true)
                && release_digests(&rel, expected_digests.len())
                    .is_some_and(|digests| digests == expected_digests);
            Ok(matched.then_some(rel))
        },
        "draft release assets or digests did not match expected inventory",
    )?;
    if !notes_match(notes, &draft) {
        return Err("draft-release-notes.md differs from RELEASE_NOTES.md".into());
    }
    Ok(())
}

fn verify_sole_release(repo: &str, tag: &str, release_id: u64, cmd: &mut Cmd) -> Result<()> {
    let list_endpoint = format!("repos/{repo}/releases?per_page=100");
    let jq_filter = format!(".[] | select(.tag_name == \"{tag}\") | .id");
    let list_out = run_checked(
        "gh",
        &[
            "api",
            "--paginate",
            "-H",
            API_VERSION,
            &list_endpoint,
            "--jq",
            &jq_filter,
        ],
        cmd,
    )?;
    if list_out.stdout.trim_end_matches(['\r', '\n']) != release_id.to_string() {
        return Err(format!(
            "expected sole release {release_id} for {tag}, got '{}'",
            list_out.stdout.trim()
        ));
    }
    Ok(())
}

fn publish_verified_draft(
    params: &Params,
    config: &Config,
    state: &mut State,
    release_id: u64,
    cmd: &mut Cmd,
    check_main: &mut MainCheck,
) -> Result<()> {
    remote_tag_commit(&config.repository, params.tag, params.expected_commit, cmd)?;
    if config.github_sha != params.expected_commit {
        return Err(format!(
            "GITHUB_SHA '{}' != expected {}",
            config.github_sha, params.expected_commit
        ));
    }
    check_main(
        params.expected_commit,
        &config.repository,
        params.source_directory,
    )?;
    verify_sole_release(&config.repository, params.tag, release_id, cmd)?;
    let release_endpoint = format!("repos/{}/releases/{release_id}", config.repository);
    run_checked(
        "gh",
        &[
            "api",
            "--method",
            "PATCH",
            "-H",
            API_VERSION,
            &release_endpoint,
            "-F",
            "draft=false",
            "-f",
            "make_latest=true",
        ],
        cmd,
    )?;
    state.published = true;
    Ok(())
}

fn verify_release_attestations(
    repo: &str,
    tag: &str,
    assets: &[Asset],
    delay: Duration,
    cmd: &mut Cmd,
    sleep: &mut Sleep,
) -> Result<()> {
    verify_command(
        &["release", "verify", tag, "--repo", repo],
        delay,
        sleep,
        cmd,
        "gh release verify failed",
    )?;
    for asset in assets {
        let file_str = asset.path.to_str().ok_or("non-UTF-8 asset path")?;
        verify_command(
            &["release", "verify-asset", tag, file_str, "--repo", repo],
            delay,
            sleep,
            cmd,
            &format!("gh release verify-asset failed for {}", asset.name),
        )?;
    }
    Ok(())
}

fn verify_published_release(
    params: &Params,
    config: &Config,
    release_id: u64,
    expected_digests: &[(String, String)],
    notes: &str,
    cmd: &mut Cmd,
    sleep: &mut Sleep,
) -> Result<()> {
    let published = retry(
        config.delay,
        sleep,
        || {
            let rel = get_release(&config.repository, release_id, cmd)?;
            let matched = is_release_identity(&rel, release_id, params.tag, false, true)
                && rel["immutable"].as_bool() == Some(true)
                && release_digests(&rel, expected_digests.len())
                    .is_some_and(|digests| digests == expected_digests);
            Ok(matched.then_some(rel))
        },
        "published release did not report immutable matching assets",
    )?;
    remote_tag_commit(&config.repository, params.tag, params.expected_commit, cmd)?;
    if !notes_match(notes, &published) {
        return Err("published-release-notes.md differs from RELEASE_NOTES.md".into());
    }
    Ok(())
}

fn write_summary_or_warn(
    params: &Params,
    config: &Config,
    expected_assets: &[String],
    expected_digests: &[(String, String)],
    cmd: &mut Cmd,
) {
    if let Some(summary_path) = config.step_summary.as_deref()
        && append_summary(
            summary_path,
            config.workspace.as_deref(),
            params,
            &config.repository,
            expected_assets,
            expected_digests,
            cmd,
        )
        .is_err()
    {
        print("could not write the job summary\n", true);
    }
}

fn publish_flow(
    params: &Params,
    config: &Config,
    state: &mut State,
    cmd: &mut Cmd,
    check_main: &mut MainCheck,
    sleep: &mut Sleep,
) -> Result<()> {
    let mut assets = collect_assets(
        params.family,
        params.source_path,
        params.stem,
        params.version,
    )?;
    push_extra_assets(
        &mut assets,
        &params.source_path.join("dist"),
        params.version,
        params.extra_assets,
    )?;
    let (notes, _temp, create_path) = prepare_create_payload(params.source_path, params.tag)?;
    let id = create_and_settle_draft(params, config, state, &notes, &create_path, cmd, sleep)?;
    let (exp_assets, exp_digests) = upload_all_assets(&assets, &config.repository, id, cmd)?;
    wait_for_draft(config, params.tag, id, &exp_digests, &notes, cmd, sleep)?;
    publish_verified_draft(params, config, state, id, cmd, check_main)?;
    verify_published_release(params, config, id, &exp_digests, &notes, cmd, sleep)?;
    verify_release_attestations(
        &config.repository,
        params.tag,
        &assets,
        config.delay,
        cmd,
        sleep,
    )?;
    write_summary_or_warn(params, config, &exp_assets, &exp_digests, cmd);
    Ok(())
}

pub fn run_with(
    params: &Params,
    config: &Config,
    cmd: &mut Cmd,
    check_main: &mut MainCheck,
    sleep: &mut Sleep,
) -> Result<()> {
    check_owner_name(&config.repository)?;
    validate_params(params)?;
    let mut state = State {
        release_id: None,
        published: false,
    };
    let result = publish_flow(params, config, &mut state, cmd, check_main, sleep);
    if result.is_err()
        && let Some(id) = state.release_id
        && !state.published
    {
        cleanup_current_draft(&config.repository, params.tag, id, cmd);
    }
    result
}

pub fn run(params: &Params, delay: Duration) -> Result<()> {
    let config = Config::from_env(delay)?;
    run_with(
        params,
        &config,
        &mut system_run,
        &mut gates_github::main_contains,
        &mut |duration| {
            if !duration.is_zero() {
                std::thread::sleep(duration);
            }
        },
    )
}
