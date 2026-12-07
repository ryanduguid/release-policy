// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Draft creation, asset upload, verification, publication and summary
//! writing for the 3 release families (`scripts/publish_*.sh`).

mod assets;
#[cfg(test)]
mod tests;

use assets::valid_asset_token;
pub use assets::{Asset, collect_assets};

use crate::{Result, common::*, gates_github, py};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const API_VERSION: &str = "X-GitHub-Api-Version: 2026-03-10";
const ATTEMPTS: usize = 5;
pub const DEFAULT_DELAY: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Archives,
    Binaries,
    Python,
}

impl Family {
    pub fn summary_workflow(self) -> &'static str {
        match self {
            Self::Archives => "publish-archives",
            Self::Binaries => "release-binary",
            Self::Python => "release-python",
        }
    }
}

pub struct Params<'a> {
    pub family: Family,
    pub tag: &'a str,
    pub expected_commit: &'a str,
    pub stem: &'a str,
    pub version: &'a str,
    pub source_path: &'a Path,
    pub source_directory: &'a str,
}

pub struct Config {
    pub delay: Duration,
    pub repository: String,
    pub github_sha: String,
    pub workspace: Option<PathBuf>,
    pub step_summary: Option<PathBuf>,
}

impl Config {
    pub fn from_env(delay: Duration) -> Result<Self> {
        let repository = std::env::var("GITHUB_REPOSITORY").unwrap_or_default();
        check_owner_name(&repository)?;
        let github_sha = std::env::var("GITHUB_SHA").unwrap_or_default();
        let non_empty_path = |name: &str| {
            std::env::var_os(name)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        Ok(Self {
            delay,
            repository,
            github_sha,
            workspace: non_empty_path("GITHUB_WORKSPACE"),
            step_summary: non_empty_path("GITHUB_STEP_SUMMARY"),
        })
    }
}

pub struct CmdOut {
    pub code: i32,
    pub stdout: String,
}

pub type Cmd<'a> = dyn FnMut(&str, &[&str]) -> Result<CmdOut> + 'a;
pub type MainCheck<'a> = dyn FnMut(&str, &str, &str) -> Result<()> + 'a;
pub type Sleep<'a> = dyn FnMut(Duration) + 'a;
type DigestPairs = Vec<(String, String)>;

fn check_owner_name(repo: &str) -> Result<()> {
    if !full(REPOSITORY, repo) || repo.split('/').any(|part| part == "." || part == "..") {
        return Err(format!("'{repo}' is not owner/name"));
    }
    Ok(())
}

fn validate_params(params: &Params) -> Result<()> {
    if params.tag.is_empty()
        || params.tag.starts_with('-')
        || params.tag.contains("..")
        || params.tag.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '?' | '#' | '%')
        })
    {
        return Err(format!("invalid release tag '{}'", params.tag));
    }
    if !full(SHA, params.expected_commit) {
        return Err(format!(
            "'{}' is not a full commit SHA",
            params.expected_commit
        ));
    }
    if !valid_asset_token(params.stem) || !valid_asset_token(params.version) {
        return Err("stem and version must match [A-Za-z0-9._-]+".into());
    }
    if params.source_directory.is_empty() {
        return Err("a source directory is required".into());
    }
    Ok(())
}

pub fn system_run(program: &str, args: &[&str]) -> Result<CmdOut> {
    let actual = if program == "gh" {
        std::env::var_os("GH")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "gh".into())
    } else {
        program.into()
    };
    let out = Command::new(&actual)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| py::oserror_str(&e, &actual.to_string_lossy(), py::OsStyle::Native))?;
    if !out.stderr.is_empty() {
        print(&String::from_utf8_lossy(&out.stderr), true);
    }
    let stdout = py::universal_newlines(&py::decode_utf8(&out.stdout).map_err(|e| e.to_string())?);
    Ok(CmdOut {
        code: out.status.code().unwrap_or(1),
        stdout,
    })
}

fn run_checked(program: &str, args: &[&str], cmd: &mut Cmd) -> Result<CmdOut> {
    let out = cmd(program, args)?;
    if out.code != 0 {
        return Err(format!("{program} exited with status {}", out.code));
    }
    Ok(out)
}

fn parse_json(raw: &str, context: &str) -> Result<Value> {
    serde_json::from_str(raw).map_err(|e| format!("invalid JSON from {context}: {e}"))
}

fn remote_tag_commit(repo: &str, tag: &str, expected: &str, cmd: &mut Cmd) -> Result<()> {
    let url = format!("https://github.com/{repo}.git");
    let refspec = format!("refs/tags/{tag}^{{}}");
    let out = run_checked("git", &["ls-remote", &url, &refspec], cmd)?;
    let commit = out
        .stdout
        .trim_end_matches(['\r', '\n'])
        .split('\t')
        .next()
        .unwrap_or("");
    if commit.is_empty() || commit != expected {
        return Err(format!(
            "remote tag {tag} resolved to '{commit}', expected {expected}"
        ));
    }
    Ok(())
}

fn is_release_identity(
    release: &Value,
    release_id: u64,
    tag: &str,
    draft: bool,
    check_tag_name: bool,
) -> bool {
    release["id"].as_u64() == Some(release_id)
        && release["draft"].as_bool() == Some(draft)
        && release["prerelease"].as_bool() == Some(false)
        && (!check_tag_name || release["tag_name"].as_str() == Some(tag))
        && release["name"].as_str() == Some(tag)
}

fn notes_match(expected: &str, release: &Value) -> bool {
    release["body"]
        .as_str()
        .is_some_and(|body| body.replace("\r\n", "\n") == expected.replace("\r\n", "\n"))
}

fn release_digests(release: &Value, count: usize) -> Option<Vec<(String, String)>> {
    let assets = release["assets"].as_array().filter(|a| a.len() == count)?;
    let mut pairs = Vec::with_capacity(count);
    for asset in assets {
        let name = asset["name"].as_str()?;
        let digest = asset["digest"].as_str()?;
        pairs.push((name.to_owned(), digest.to_owned()));
    }
    pairs.sort();
    Some(pairs)
}

fn get_release(repo: &str, release_id: u64, cmd: &mut Cmd) -> Result<Value> {
    let endpoint = format!("repos/{repo}/releases/{release_id}");
    let out = run_checked("gh", &["api", "-H", API_VERSION, &endpoint], cmd)?;
    parse_json(&out.stdout, &endpoint)
}

fn cleanup_current_draft(repo: &str, tag: &str, release_id: u64, cmd: &mut Cmd) {
    let endpoint = format!("repos/{repo}/releases/{release_id}");
    let verified = get_release(repo, release_id, cmd)
        .is_ok_and(|rel| is_release_identity(&rel, release_id, tag, true, true));
    if !verified {
        print(
            "refusing cleanup because the exact current draft identity was not proven\n",
            true,
        );
        return;
    }
    if run_checked(
        "gh",
        &["api", "--method", "DELETE", "-H", API_VERSION, &endpoint],
        cmd,
    )
    .is_err()
    {
        print(
            &format!("failed to delete draft release {release_id}\n"),
            true,
        );
    }
}

fn retry<T>(
    attempts: usize,
    delay: Duration,
    sleep: &mut Sleep,
    mut step: impl FnMut() -> Result<Option<T>>,
    failure: &str,
) -> Result<T> {
    for attempt in 1..=attempts {
        if let Some(value) = step()? {
            return Ok(value);
        }
        if attempt < attempts {
            sleep(delay);
        }
    }
    Err(failure.into())
}

fn verify_command(
    args: &[&str],
    attempts: usize,
    delay: Duration,
    sleep: &mut Sleep,
    cmd: &mut Cmd,
    failure: &str,
) -> Result<()> {
    retry(
        attempts,
        delay,
        sleep,
        || Ok((cmd("gh", args)?.code == 0).then_some(())),
        failure,
    )
}

pub fn render_summary(
    repo: &str,
    workflow: &str,
    tag: &str,
    expected_commit: &str,
    expected_assets: &[String],
    digests: &[(String, String)],
    policy: &str,
) -> Result<String> {
    if !full(SHA, policy) {
        return Err("policy checkout commit is not a 40-hex SHA".into());
    }
    if !digests
        .iter()
        .map(|(name, _)| name.as_str())
        .eq(expected_assets.iter().map(String::as_str))
    {
        return Err("digest asset inventory mismatch".into());
    }
    let mut out = format!("## Release {tag}\n\n| Asset | SHA-256 |\n| --- | --- |\n");
    for (name, digest) in digests {
        let Some(hex) = digest.strip_prefix("sha256:") else {
            return Err("malformed asset digest".into());
        };
        if !full("[0-9a-f]{64}", hex) {
            return Err("malformed asset digest".into());
        }
        out.push_str(&format!("| `{name}` | `{hex}` |\n"));
    }
    out.push_str(&format!(
        "\nVerify a downloaded asset, with `ASSET` set to its path:\n\n```bash\n\
         ASSET=SHA256SUMS\n\
         gh attestation verify \"$ASSET\" --repo {repo} \\\n  \
         --signer-workflow ryanduguid/release-policy/.github/workflows/{workflow}.yml \\\n  \
         --signer-digest {policy} \\\n  \
         --source-ref refs/tags/{tag} --source-digest {expected_commit}\n```\n"
    ));
    Ok(out)
}

fn append_summary(
    summary_path: &Path,
    workspace: Option<&Path>,
    params: &Params,
    repo: &str,
    expected_assets: &[String],
    digests: &[(String, String)],
    cmd: &mut Cmd,
) -> Result<()> {
    if symlink(summary_path) {
        return Err("GITHUB_STEP_SUMMARY is a symbolic link".into());
    }
    let workspace = workspace.ok_or("GITHUB_WORKSPACE is not set")?;
    let scripts_dir = workspace.join("policy").join("scripts");
    let scripts_str = scripts_dir.to_str().ok_or("non-UTF-8 policy path")?;
    let out = run_checked("git", &["-C", scripts_str, "rev-parse", "HEAD"], cmd)?;
    let policy = out.stdout.trim_end_matches(['\r', '\n']);
    let rendered = render_summary(
        repo,
        params.family.summary_workflow(),
        params.tag,
        params.expected_commit,
        expected_assets,
        digests,
        policy,
    )?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(summary_path)
        .map_err(|e| io_error(e, summary_path))?;
    file.write_all(rendered.as_bytes())
        .map_err(|e| io_error(e, summary_path))
}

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
        ATTEMPTS,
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
        ATTEMPTS,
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
        ATTEMPTS,
        delay,
        sleep,
        cmd,
        "gh release verify failed",
    )?;
    for asset in assets {
        let file_str = asset.path.to_str().ok_or("non-UTF-8 asset path")?;
        verify_command(
            &["release", "verify-asset", tag, file_str, "--repo", repo],
            ATTEMPTS,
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
        ATTEMPTS,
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
    let assets = collect_assets(
        params.family,
        params.source_path,
        params.stem,
        params.version,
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
