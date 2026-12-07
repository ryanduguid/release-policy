// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Draft creation, asset upload, verification, publication and summary
//! writing for the 3 release families (`scripts/publish_*.sh`).

use crate::{Result, common::*, gates_github, py};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const API_VERSION: &str = "X-GitHub-Api-Version: 2026-03-10";
const ATTEMPTS: usize = 5;
const ASSET_NAME: &str = "[A-Za-z0-9._-]+";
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub path: PathBuf,
    pub name: String,
    pub media_type: &'static str,
    pub label: Option<String>,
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
    if !full(ASSET_NAME, params.stem) || !full(ASSET_NAME, params.version) {
        return Err("stem and version must match [A-Za-z0-9._-]+".into());
    }
    if params.source_directory.is_empty() {
        return Err("a source directory is required".into());
    }
    Ok(())
}

fn asset_entry(path: PathBuf, media_type: &'static str, label: Option<String>) -> Result<Asset> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| full(ASSET_NAME, n))
        .ok_or_else(|| format!("invalid asset file name: {}", path.display()))?
        .to_owned();
    Ok(Asset {
        path,
        name,
        media_type,
        label,
    })
}

pub fn collect_assets(
    family: Family,
    source_path: &Path,
    stem: &str,
    version: &str,
) -> Result<Vec<Asset>> {
    let base = format!("{stem}-{version}");
    let mut out = Vec::new();
    match family {
        Family::Archives => {
            let dist = source_path.join("dist");
            for (name, media, label) in [
                (
                    format!("{base}.zip"),
                    "application/zip",
                    "Deterministic%20source%20ZIP",
                ),
                (
                    format!("{base}.tar.gz"),
                    "application/gzip",
                    "Deterministic%20source%20tar%20archive",
                ),
                (
                    format!("{base}.spdx.json"),
                    "application/spdx+json",
                    "SPDX%202.3%20SBOM",
                ),
                ("SHA256SUMS".into(), "text/plain", "SHA-256%20checksums"),
                (
                    format!("{base}.intoto.jsonl"),
                    "application/jsonl",
                    "SLSA%20provenance%20bundle",
                ),
            ] {
                out.push(asset_entry(dist.join(name), media, Some(label.into()))?);
            }
            let prefix = format!("{base}-");
            let entries = std::fs::read_dir(&dist).map_err(|e| io_error(e, &dist))?;
            let mut skills = Vec::new();
            for entry in entries.flatten() {
                let file_name = entry.file_name();
                if let Some(name) = file_name.to_str()
                    && name.starts_with(&prefix)
                    && name.ends_with(".zip")
                {
                    skills.push((name.to_owned(), entry.path()));
                }
            }
            skills.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, path) in skills {
                let skill_name = &name[prefix.len()..];
                let label = if skill_name == "skills.bundle.zip" {
                    "Bundle%20of%20skill%20upload%20ZIPs".to_owned()
                } else {
                    format!(
                        "Upload%20ZIP%20for%20skill%20{}",
                        skill_name.strip_suffix(".zip").unwrap()
                    )
                };
                out.push(asset_entry(path, "application/zip", Some(label))?);
            }
        }
        Family::Binaries => {
            let dist = source_path.join("dist");
            let specs = [
                (
                    format!("{base}.zip"),
                    "application/zip",
                    "Deterministic%20source%20ZIP",
                ),
                (
                    format!("{base}.tar.gz"),
                    "application/gzip",
                    "Deterministic%20source%20tar%20archive",
                ),
                (
                    format!("{base}.spdx.json"),
                    "application/spdx+json",
                    "SPDX%202.3%20source%20SBOM",
                ),
                (
                    format!("{base}-x86_64-unknown-linux-musl.tar.gz"),
                    "application/gzip",
                    "Linux%20x86_64%20musl%20executable",
                ),
                (
                    format!("{base}-x86_64-unknown-linux-musl.spdx.json"),
                    "application/spdx+json",
                    "SPDX%202.3%20Linux%20executable%20SBOM",
                ),
                (
                    format!("{base}-aarch64-unknown-linux-musl.tar.gz"),
                    "application/gzip",
                    "Linux%20arm64%20musl%20executable",
                ),
                (
                    format!("{base}-aarch64-unknown-linux-musl.spdx.json"),
                    "application/spdx+json",
                    "SPDX%202.3%20Linux%20arm64%20executable%20SBOM",
                ),
                (
                    format!("{base}-x86_64-apple-darwin.tar.gz"),
                    "application/gzip",
                    "macOS%20x86_64%20executable",
                ),
                (
                    format!("{base}-x86_64-apple-darwin.spdx.json"),
                    "application/spdx+json",
                    "SPDX%202.3%20macOS%20x86_64%20executable%20SBOM",
                ),
                (
                    format!("{base}-aarch64-apple-darwin.tar.gz"),
                    "application/gzip",
                    "macOS%20arm64%20executable",
                ),
                (
                    format!("{base}-aarch64-apple-darwin.spdx.json"),
                    "application/spdx+json",
                    "SPDX%202.3%20macOS%20arm64%20executable%20SBOM",
                ),
                (
                    format!("{base}-x86_64-pc-windows-msvc.zip"),
                    "application/zip",
                    "Windows%20x86_64%20executable",
                ),
                (
                    format!("{base}-x86_64-pc-windows-msvc.spdx.json"),
                    "application/spdx+json",
                    "SPDX%202.3%20Windows%20executable%20SBOM",
                ),
                (
                    format!("{base}-aarch64-pc-windows-msvc.zip"),
                    "application/zip",
                    "Windows%20arm64%20executable",
                ),
                (
                    format!("{base}-aarch64-pc-windows-msvc.spdx.json"),
                    "application/spdx+json",
                    "SPDX%202.3%20Windows%20arm64%20executable%20SBOM",
                ),
                ("SHA256SUMS".into(), "text/plain", "SHA-256%20checksums"),
                (
                    format!("{base}.intoto.jsonl"),
                    "application/jsonl",
                    "SLSA%20provenance%20bundle",
                ),
            ];
            for (name, media, label) in specs {
                out.push(asset_entry(dist.join(name), media, Some(label.into()))?);
            }
        }
        Family::Python => {
            let candidate = Path::new("candidate");
            for (name, media) in [
                (format!("{base}-py3-none-any.whl"), "application/zip"),
                (format!("{base}.tar.gz"), "application/gzip"),
                (format!("{base}.spdx.json"), "application/spdx+json"),
                ("release-manifest.json".into(), "application/json"),
                ("SHA256SUMS".into(), "text/plain"),
                (format!("{base}.intoto.jsonl"), "application/jsonl"),
            ] {
                out.push(asset_entry(candidate.join(name), media, None)?);
            }
        }
    }
    Ok(out)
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
    let notes_path = params.source_path.join("RELEASE_NOTES.md");
    let notes_bytes = read_bytes(&notes_path)?;
    let notes = py::decode_utf8(&notes_bytes).map_err(|e| e.to_string())?;
    let temp = tempfile::tempdir().map_err(|e| io_error(e, &std::env::temp_dir()))?;
    let create_path = temp.path().join("create-release.json");
    let create_json = json!({
        "tag_name": params.tag,
        "name": params.tag,
        "body": notes,
        "draft": true,
        "prerelease": false,
    });
    write_bytes(&create_path, create_json.to_string().as_bytes())?;

    remote_tag_commit(&config.repository, params.tag, params.expected_commit, cmd)?;

    let releases_endpoint = format!("repos/{}/releases", config.repository);
    let create_path_str = create_path.to_str().ok_or("non-UTF-8 temp path")?;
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
            create_path_str,
        ],
        cmd,
    )?;
    let mut created = parse_json(&out.stdout, "create release")?;
    let release_id = created["id"]
        .as_u64()
        .ok_or("created release response missing integer id")?;
    state.release_id = Some(release_id);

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
            if !is_release_identity(&created, release_id, params.tag, true, false) {
                return Err("created release identity mismatch".into());
            }
            let tag_name = created["tag_name"].as_str().unwrap_or("");
            if tag_name == params.tag {
                return Ok(Some(()));
            }
            if !tag_name.starts_with("untagged-") {
                return Err(format!("unexpected draft tag_name '{tag_name}'"));
            }
            Ok(None)
        },
        "draft release tag did not settle",
    )?;
    if !notes_match(&notes, &created) {
        return Err("created-release-notes.md differs from RELEASE_NOTES.md".into());
    }

    let upload_base = format!(
        "https://uploads.github.com/repos/{}/releases/{release_id}/assets",
        config.repository
    );
    for asset in &assets {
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
    for asset in &assets {
        let digest = format!("sha256:{}", sha256(&read_bytes(&asset.path)?));
        expected_digests.push((asset.name.clone(), digest));
    }
    expected_digests.sort();

    let draft = retry(
        ATTEMPTS,
        config.delay,
        sleep,
        || {
            let rel = get_release(&config.repository, release_id, cmd)?;
            let matched = is_release_identity(&rel, release_id, params.tag, true, true)
                && release_digests(&rel, expected_digests.len())
                    .is_some_and(|digests| digests == expected_digests);
            Ok(matched.then_some(rel))
        },
        "draft release assets or digests did not match expected inventory",
    )?;
    if !notes_match(&notes, &draft) {
        return Err("draft-release-notes.md differs from RELEASE_NOTES.md".into());
    }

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

    let list_endpoint = format!("repos/{}/releases?per_page=100", config.repository);
    let jq_filter = format!(".[] | select(.tag_name == \"{}\") | .id", params.tag);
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
            "expected sole release {release_id} for {}, got '{}'",
            params.tag,
            list_out.stdout.trim()
        ));
    }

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
    if !notes_match(&notes, &published) {
        return Err("published-release-notes.md differs from RELEASE_NOTES.md".into());
    }

    verify_command(
        &[
            "release",
            "verify",
            params.tag,
            "--repo",
            &config.repository,
        ],
        ATTEMPTS,
        config.delay,
        sleep,
        cmd,
        "gh release verify failed",
    )?;
    for asset in &assets {
        let file_str = asset.path.to_str().ok_or("non-UTF-8 asset path")?;
        verify_command(
            &[
                "release",
                "verify-asset",
                params.tag,
                file_str,
                "--repo",
                &config.repository,
            ],
            ATTEMPTS,
            config.delay,
            sleep,
            cmd,
            &format!("gh release verify-asset failed for {}", asset.name),
        )?;
    }

    if let Some(summary_path) = config.step_summary.as_deref()
        && append_summary(
            summary_path,
            config.workspace.as_deref(),
            params,
            &config.repository,
            &expected_assets,
            &expected_digests,
            cmd,
        )
        .is_err()
    {
        print("could not write the job summary\n", true);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const SHA1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA2: &str = "cccccccccccccccccccccccccccccccccccccccc";
    const HEX64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new(family: Family) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let consumer = dir.path().join("consumer");
            let dist = consumer.join("dist");
            let workspace = dir.path().join("workspace");
            let scripts = workspace.join("policy").join("scripts");
            std::fs::create_dir_all(&dist).unwrap();
            std::fs::create_dir_all(&scripts).unwrap();
            std::fs::write(consumer.join("RELEASE_NOTES.md"), b"Release notes.\n").unwrap();
            let names: Vec<String> = match family {
                Family::Archives => vec![
                    "example-1.2.3.zip".into(),
                    "example-1.2.3.tar.gz".into(),
                    "example-1.2.3.spdx.json".into(),
                    "SHA256SUMS".into(),
                    "example-1.2.3.intoto.jsonl".into(),
                    "example-1.2.3-example-skill.zip".into(),
                    "example-1.2.3-skills.bundle.zip".into(),
                ],
                Family::Binaries => vec![
                    "example-1.2.3.zip".into(),
                    "example-1.2.3.tar.gz".into(),
                    "example-1.2.3.spdx.json".into(),
                    "example-1.2.3-x86_64-unknown-linux-musl.tar.gz".into(),
                    "example-1.2.3-x86_64-unknown-linux-musl.spdx.json".into(),
                    "example-1.2.3-aarch64-unknown-linux-musl.tar.gz".into(),
                    "example-1.2.3-aarch64-unknown-linux-musl.spdx.json".into(),
                    "example-1.2.3-x86_64-apple-darwin.tar.gz".into(),
                    "example-1.2.3-x86_64-apple-darwin.spdx.json".into(),
                    "example-1.2.3-aarch64-apple-darwin.tar.gz".into(),
                    "example-1.2.3-aarch64-apple-darwin.spdx.json".into(),
                    "example-1.2.3-x86_64-pc-windows-msvc.zip".into(),
                    "example-1.2.3-x86_64-pc-windows-msvc.spdx.json".into(),
                    "example-1.2.3-aarch64-pc-windows-msvc.zip".into(),
                    "example-1.2.3-aarch64-pc-windows-msvc.spdx.json".into(),
                    "SHA256SUMS".into(),
                    "example-1.2.3.intoto.jsonl".into(),
                ],
                Family::Python => vec![
                    "example-1.2.3-py3-none-any.whl".into(),
                    "example-1.2.3.tar.gz".into(),
                    "example-1.2.3.spdx.json".into(),
                    "release-manifest.json".into(),
                    "SHA256SUMS".into(),
                    "example-1.2.3.intoto.jsonl".into(),
                ],
            };
            for name in &names {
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
        calls: Vec<(String, Vec<String>)>,
    }

    impl MockCmd {
        fn new(items: Vec<Result<CmdOut>>) -> Self {
            Self {
                responses: items.into(),
                calls: Vec::new(),
            }
        }

        fn call(&mut self, program: &str, args: &[&str]) -> Result<CmdOut> {
            self.calls.push((
                program.to_owned(),
                args.iter().map(|s| (*s).to_owned()).collect(),
            ));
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

    #[test]
    fn parameter_and_repository_validation_rejects_bad_inputs() {
        let cfg = Config {
            delay: DEFAULT_DELAY,
            repository: "bad/..".into(),
            github_sha: SHA1.into(),
            workspace: None,
            step_summary: None,
        };
        let path = Path::new(".");
        assert_eq!(nop_cmd("", &[]).unwrap().code, 0);
        nop_sleep(Duration::ZERO);
        let err = run_with(
            &params_for(Family::Archives, path),
            &cfg,
            &mut nop_cmd,
            &mut nop_main,
            &mut nop_sleep,
        )
        .unwrap_err();
        assert!(err.contains("is not owner/name"), "{err}");

        let ok_cfg = Config {
            repository: "example/fixture".into(),
            ..cfg
        };
        for bad_tag in [
            "", "-v1", "a..b", "v1\n2", "v1\"2", "v1'2", "v1\\2", "v1?2", "v1#2", "v1%2", "v1 2",
        ] {
            let p = Params {
                tag: bad_tag,
                ..params_for(Family::Archives, path)
            };
            assert!(
                run_with(&p, &ok_cfg, &mut nop_cmd, &mut nop_main, &mut nop_sleep,).is_err(),
                "{bad_tag:?}"
            );
        }
        let bad_sha = Params {
            expected_commit: "short",
            ..params_for(Family::Archives, path)
        };
        assert!(
            run_with(
                &bad_sha,
                &ok_cfg,
                &mut nop_cmd,
                &mut nop_main,
                &mut nop_sleep,
            )
            .is_err()
        );
        let bad_stem = Params {
            stem: "bad/stem",
            ..params_for(Family::Archives, path)
        };
        assert!(
            run_with(
                &bad_stem,
                &ok_cfg,
                &mut nop_cmd,
                &mut nop_main,
                &mut nop_sleep,
            )
            .is_err()
        );
        let empty_src = Params {
            source_directory: "",
            ..params_for(Family::Archives, path)
        };
        assert!(
            run_with(
                &empty_src,
                &ok_cfg,
                &mut nop_cmd,
                &mut nop_main,
                &mut nop_sleep,
            )
            .is_err()
        );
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
        let py_assets =
            collect_assets(Family::Python, &python.consumer(), "example", "1.2.3").unwrap();
        assert_eq!(py_assets.len(), 6);
        assert!(py_assets.iter().all(|a| a.label.is_none()));
    }

    #[test]
    fn render_summary_validates_policy_assets_and_digests() {
        let assets = vec!["SHA256SUMS".to_owned()];
        let good = vec![("SHA256SUMS".to_owned(), format!("sha256:{HEX64}"))];
        assert!(
            render_summary(
                "o/r",
                "publish-archives",
                "v1.2.3",
                SHA1,
                &assets,
                &good,
                "bad"
            )
            .is_err()
        );
        assert!(
            render_summary(
                "o/r",
                "publish-archives",
                "v1.2.3",
                SHA1,
                &["other".into()],
                &good,
                SHA2
            )
            .is_err()
        );
        assert!(
            render_summary(
                "o/r",
                "publish-archives",
                "v1.2.3",
                SHA1,
                &assets,
                &[("SHA256SUMS".into(), "noprefix".into())],
                SHA2
            )
            .is_err()
        );
        assert!(
            render_summary(
                "o/r",
                "publish-archives",
                "v1.2.3",
                SHA1,
                &assets,
                &[("SHA256SUMS".into(), "sha256:short".into())],
                SHA2
            )
            .is_err()
        );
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
    fn release_flow_retries_and_cleanup_cover_every_branch() {
        assert_eq!(Family::Archives.summary_workflow(), "publish-archives");
        assert_eq!(Family::Binaries.summary_workflow(), "release-binary");
        assert_eq!(Family::Python.summary_workflow(), "release-python");

        let fix = Fixture::new(Family::Archives);
        let consumer = fix.consumer();
        let cfg = fix.config();
        let assets = fix.assets_json(Family::Archives);

        // Non-UTF-8 release notes fail before any git/gh call.
        std::fs::write(consumer.join("RELEASE_NOTES.md"), [0xff]).unwrap();
        assert!(
            run_with(
                &params_for(Family::Archives, &consumer),
                &cfg,
                &mut nop_cmd,
                &mut nop_main,
                &mut nop_sleep,
            )
            .is_err()
        );
        std::fs::write(consumer.join("RELEASE_NOTES.md"), b"Release notes.\n").unwrap();

        // Missing integer ID from POST fails without cleanup.
        let mut cmd = MockCmd::new(vec![
            ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
            ok(r#"{"id":"not-num"}"#),
        ]);
        assert!(
            run_with(
                &params_for(Family::Archives, &consumer),
                &cfg,
                &mut |p, a| cmd.call(p, a),
                &mut nop_main,
                &mut nop_sleep,
            )
            .is_err()
        );

        // Created identity mismatch triggers cleanup, and failing DELETE warns safely.
        let mut cmd = MockCmd::new(vec![
            ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
            ok(
                r#"{"id":7,"tag_name":"v1.2.3","name":"wrong","draft":true,"prerelease":false,"body":"Release notes.\n"}"#,
            ),
            ok(r#"{"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false}"#),
            fail_code(1),
        ]);
        assert!(
            run_with(
                &params_for(Family::Archives, &consumer),
                &cfg,
                &mut |p, a| cmd.call(p, a),
                &mut nop_main,
                &mut nop_sleep,
            )
            .is_err()
        );

        // Settle + draft digest retry + published retry + verify retry + verify-asset retry + success + missing workspace summary warning.
        let created_unsettled = json!({"id":7,"tag_name":"untagged-1","name":"v1.2.3","draft":true,"prerelease":false,"body":"Release notes.\n"}).to_string();
        let created_ok = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false,"body":"Release notes.\n"}).to_string();
        let draft_null = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false,"body":"Release notes.\n","assets":[{"name":"SHA256SUMS","digest":null}]}).to_string();
        let draft_ok = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false,"body":"Release notes.\n","assets":assets}).to_string();
        let pub_mutable = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":false,"prerelease":false,"immutable":false,"body":"Release notes.\n","assets":assets}).to_string();
        let pub_ok = json!({"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":false,"prerelease":false,"immutable":true,"body":"Release notes.\n","assets":assets}).to_string();

        let mut seq = vec![
            ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
            ok(&created_unsettled),
            ok(&created_ok),
        ];
        for _ in 0..7 {
            seq.push(ok(""));
        }
        seq.extend([
            ok(&draft_null),
            ok(&draft_ok),
            ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
            ok("7\n"),
            ok(""),
            ok(&pub_mutable),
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
        let mut cmd = MockCmd::new(seq);
        let mut sleeps = 0;
        let cfg_no_ws = Config {
            workspace: None,
            ..fix.config()
        };
        assert!(
            run_with(
                &params_for(Family::Archives, &consumer),
                &cfg_no_ws,
                &mut |p, a| cmd.call(p, a),
                &mut |_, _, _| Ok(()),
                &mut |_| sleeps += 1,
            )
            .is_ok()
        );
        assert_eq!(sleeps, 5);
        assert!(!cfg_no_ws.step_summary.as_ref().unwrap().exists());

        // Created draft notes mismatch triggers DELETE cleanup.
        let mut cmd = MockCmd::new(vec![
            ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
            ok(
                r#"{"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false,"body":"bad"}"#,
            ),
            ok(r#"{"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false}"#),
            ok(""),
        ]);
        let err = run_with(
            &params_for(Family::Archives, &consumer),
            &cfg,
            &mut |p, a| cmd.call(p, a),
            &mut nop_main,
            &mut nop_sleep,
        )
        .unwrap_err();
        assert!(err.contains("created-release-notes.md"), "{err}");

        // GITHUB_SHA mismatch and multiple release IDs trigger cleanup.
        for bad_step in ["sha", "list"] {
            let mut seq = vec![
                ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
                ok(&created_ok),
            ];
            for _ in 0..7 {
                seq.push(ok(""));
            }
            seq.extend([
                ok(&draft_ok),
                ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
            ]);
            if bad_step == "list" {
                seq.push(ok("7\n99\n"));
            }
            seq.extend([
                ok(r#"{"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false}"#),
                ok(""),
            ]);
            let mut cmd = MockCmd::new(seq);
            let mut run_cfg = fix.config();
            if bad_step == "sha" {
                run_cfg.github_sha = SHA2.into();
            }
            assert!(
                run_with(
                    &params_for(Family::Archives, &consumer),
                    &run_cfg,
                    &mut |p, a| cmd.call(p, a),
                    &mut nop_main,
                    &mut nop_sleep,
                )
                .is_err()
            );
        }

        // PATCH failure triggers cleanup; post-publish tag move does not.
        for post in [false, true] {
            let mut seq = vec![
                ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
                ok(&created_ok),
            ];
            for _ in 0..7 {
                seq.push(ok(""));
            }
            seq.extend([
                ok(&draft_ok),
                ok(&format!("{SHA1}\trefs/tags/v1.2.3^{{}}\n")),
                ok("7\n"),
            ]);
            if post {
                seq.extend([
                    ok(""),
                    ok(&pub_ok),
                    ok("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\trefs/tags/v1.2.3^{}\n"),
                ]);
            } else {
                seq.extend([
                    fail_code(1),
                    ok(r#"{"id":7,"tag_name":"v1.2.3","name":"v1.2.3","draft":true,"prerelease":false}"#),
                    ok(""),
                ]);
            }
            let mut cmd = MockCmd::new(seq);
            assert!(
                run_with(
                    &params_for(Family::Archives, &consumer),
                    &cfg,
                    &mut |p, a| cmd.call(p, a),
                    &mut nop_main,
                    &mut nop_sleep,
                )
                .is_err()
            );
        }

        // Symlinked summary path warns without failing append_summary.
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
            let mut cmd = MockCmd::new(vec![ok(&format!("{SHA1}\n"))]);
            let assets = vec!["SHA256SUMS".to_owned()];
            let digests = vec![("SHA256SUMS".to_owned(), format!("sha256:{HEX64}"))];
            let err = append_summary(
                Path::new("/dev/full"),
                cfg.workspace.as_deref(),
                &params_for(Family::Archives, &consumer),
                "example/fixture",
                &assets,
                &digests,
                &mut |p, a| cmd.call(p, a),
            )
            .unwrap_err();
            assert!(!err.is_empty());
        }
    }
}
