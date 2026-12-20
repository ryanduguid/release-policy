// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Draft creation, asset upload, verification, publication and summary
//! writing for the 3 release families (`scripts/publish_*.sh`).

mod assets;
mod flow;
#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod tests;

use assets::push_extra_assets;
use assets::valid_asset_token;
pub use assets::{Asset, collect_assets};
pub use flow::{run, run_with};

use crate::{Result, common::*, py};
use serde_json::Value;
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
    /// Binary releases only: further assets in `dist`, each listed in `SHA256SUMS`.
    pub extra_assets: &'a [String],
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
    delay: Duration,
    sleep: &mut Sleep,
    mut step: impl FnMut() -> Result<Option<T>>,
    failure: &str,
) -> Result<T> {
    for attempt in 1..=ATTEMPTS {
        if let Some(value) = step()? {
            return Ok(value);
        }
        if attempt < ATTEMPTS {
            sleep(delay);
        }
    }
    Err(failure.into())
}

fn verify_command(
    args: &[&str],
    delay: Duration,
    sleep: &mut Sleep,
    cmd: &mut Cmd,
    failure: &str,
) -> Result<()> {
    retry(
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
