// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Scheduled RustSec audit of each binary canary's recorded release.
//!
//! Ports `scripts/audit_binary_canaries.sh`.

use super::{
    AuditError, AuditResult, CommandRunner, Io, SystemRunner, extract, file_sha256, io_fail,
    rustsec::{self, CargoEnv},
    with_stdio,
};
use crate::binary_release::TARGETS;
use crate::common::{REPOSITORY, SEMVER, SHA, full, read_bytes};
use serde_json::Value;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

pub const SIGNER_WORKFLOW: &str = "ryanduguid/release-policy/.github/workflows/release-binary.yml";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Canary {
    pub repository: String,
    pub tag: String,
    pub head_sha: String,
    pub policy_sha: String,
}

fn valid_canary(c: &Canary) -> bool {
    let tag_pattern = format!("v{SEMVER}");
    full(REPOSITORY, &c.repository)
        && !c.repository.split('/').any(|p| p == "." || p == "..")
        && full(&tag_pattern, &c.tag)
        && full(SHA, &c.head_sha)
        && full(SHA, &c.policy_sha)
}

fn parse_canary_entry(entry: &Value) -> Canary {
    Canary {
        repository: entry["repository"].as_str().unwrap_or_default().to_owned(),
        tag: entry["evidence"]["ref"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        head_sha: entry["evidence"]["head_sha"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        policy_sha: entry["evidence"]["policy_sha"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    }
}

pub fn load_binary_canaries(manifest: &Path) -> AuditResult<Vec<Canary>> {
    let raw = read_bytes(manifest).map_err(AuditError::fail)?;
    let doc: Value = serde_json::from_slice(&raw)
        .map_err(|e| AuditError::fail(format!("{}: {e}", manifest.display())))?;
    let families = doc["families"].as_array().ok_or_else(|| {
        AuditError::fail(format!("{} records no binary canary", manifest.display()))
    })?;
    let canaries: Vec<Canary> = families
        .iter()
        .filter(|e| e["family"].as_str() == Some("binary"))
        .map(parse_canary_entry)
        .collect();
    if canaries.is_empty() {
        return Err(AuditError::fail(format!(
            "{} records no binary canary",
            manifest.display()
        )));
    }
    for c in &canaries {
        if !valid_canary(c) {
            return Err(AuditError::fail(format!(
                "{} has a malformed binary canary: repository '{}', tag '{}', \
                 source commit '{}', policy commit '{}'",
                manifest.display(),
                c.repository,
                c.tag,
                c.head_sha,
                c.policy_sha
            )));
        }
    }
    Ok(canaries)
}

pub fn is_safe_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.starts_with('-')
        && !name.contains(['/', '\\', '\0', '*', '?', '[', ']'])
}

fn has_target_suffix(name: &str) -> bool {
    TARGETS
        .iter()
        .any(|t| name.ends_with(&format!("-{}{}", t.triple, t.suffix)))
}

pub fn is_target_archive(name: &str) -> bool {
    is_safe_asset_name(name) && has_target_suffix(name)
}

pub fn parse_sha256sums(text: &str) -> AuditResult<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    for raw_line in text.lines().filter(|line| !line.trim().is_empty()) {
        let parts: Vec<&str> = raw_line.trim_end_matches('\r').split_whitespace().collect();
        if parts.len() != 2 {
            return Err(AuditError::fail(format!(
                "malformed SHA256SUMS line: {raw_line}"
            )));
        }
        pairs.push((parts[0].to_owned(), parts[1].to_owned()));
    }
    Ok(pairs)
}

struct GhCtx<'a, 'b> {
    canary: &'a Canary,
    release_dir: &'a Path,
    runner: &'a mut dyn CommandRunner,
    io: &'a mut Io<'b>,
}

impl GhCtx<'_, '_> {
    fn run_gh_os(&mut self, args: &[&OsStr]) -> AuditResult<String> {
        let out = self.runner.run(self.release_dir, OsStr::new("gh"), args)?;
        if out.code != 0 {
            if !out.stderr.is_empty() {
                self.io.err(&out.stderr);
            }
            let rendered: Vec<String> = args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            return Err(AuditError::fail(format!(
                "gh {} failed with exit status {}",
                rendered.join(" "),
                out.code
            )));
        }
        Ok(out.stdout)
    }

    fn run_gh(&mut self, args: &[&str]) -> AuditResult<String> {
        let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        self.run_gh_os(&os_args)
    }

    fn verify_attestation(&mut self, subject: &str, bundle: &str) -> AuditResult<()> {
        let source_ref = format!("refs/tags/{}", self.canary.tag);
        let args = [
            "attestation",
            "verify",
            subject,
            "--repo",
            &self.canary.repository,
            "--bundle",
            bundle,
            "--source-ref",
            &source_ref,
            "--source-digest",
            &self.canary.head_sha,
            "--signer-workflow",
            SIGNER_WORKFLOW,
            "--signer-digest",
            &self.canary.policy_sha,
            "--deny-self-hosted-runners",
        ];
        let stdout = self.run_gh(&args)?;
        self.io.out(&stdout);
        Ok(())
    }

    fn download(&mut self, patterns: &[&str]) -> AuditResult<()> {
        let mut args: Vec<&OsStr> = vec![
            OsStr::new("release"),
            OsStr::new("download"),
            OsStr::new(&self.canary.tag),
            OsStr::new("--repo"),
            OsStr::new(&self.canary.repository),
            OsStr::new("--dir"),
            self.release_dir.as_os_str(),
        ];
        for pattern in patterns {
            args.push(OsStr::new("--pattern"));
            args.push(OsStr::new(pattern));
        }
        let _ = self.run_gh_os(&args)?;
        Ok(())
    }
}

fn find_provenance_bundle(ctx: &mut GhCtx<'_, '_>) -> AuditResult<String> {
    let tag = ctx.canary.tag.clone();
    let repo = ctx.canary.repository.clone();
    let stdout = ctx.run_gh(&[
        "release",
        "view",
        &tag,
        "--repo",
        &repo,
        "--json",
        "assets",
        "--jq",
        ".assets[].name",
    ])?;
    let bundles: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|name| name.ends_with(".intoto.jsonl"))
        .collect();
    if bundles.len() != 1 {
        return Err(AuditError::fail(format!(
            "{repo} {tag}: expected one provenance bundle, found: {}",
            stdout.trim_end()
        )));
    }
    if !is_safe_asset_name(bundles[0]) {
        return Err(AuditError::fail(format!(
            "{repo} {tag}: unsafe provenance bundle name: {}",
            bundles[0]
        )));
    }
    Ok(bundles[0].to_owned())
}

fn verify_and_extract_archive(
    archive: &str,
    sums: &[(String, String)],
    bundle: &str,
    ctx: &mut GhCtx<'_, '_>,
) -> AuditResult<Vec<PathBuf>> {
    let matches: Vec<&str> = sums
        .iter()
        .filter(|(_, name)| name == archive)
        .map(|(digest, _)| digest.as_str())
        .collect();
    if matches.len() != 1 {
        return Err(AuditError::fail(format!(
            "{} {}: expected one SHA256SUMS line for {archive}, found {}",
            ctx.canary.repository,
            ctx.canary.tag,
            matches.len()
        )));
    }
    let archive_path = ctx.release_dir.join(archive);
    let actual = file_sha256(&archive_path)?;
    if !matches[0].eq_ignore_ascii_case(&actual) {
        return Err(AuditError::fail(format!(
            "{} {}: SHA-256 mismatch for {archive}",
            ctx.canary.repository, ctx.canary.tag
        )));
    }
    ctx.verify_attestation(archive, bundle)?;
    let extracted = ctx.release_dir.join("extracted").join(archive);
    std::fs::create_dir_all(&extracted).map_err(io_fail)?;
    extract::extract_archive(&archive_path, &extracted)?;
    let executables = extract::find_executables(&extracted)?;
    if executables.is_empty() {
        return Err(AuditError::fail(format!(
            "{} {}: no executable in {archive}",
            ctx.canary.repository, ctx.canary.tag
        )));
    }
    Ok(executables)
}

fn collect_canary_executables(
    canary: &Canary,
    work: &Path,
    runner: &mut dyn CommandRunner,
    io: &mut Io<'_>,
) -> AuditResult<Vec<PathBuf>> {
    let release_dir = work.join(canary.repository.replace('/', "-"));
    std::fs::create_dir(&release_dir).map_err(io_fail)?;
    let mut ctx = GhCtx {
        canary,
        release_dir: &release_dir,
        runner,
        io,
    };
    let bundle = find_provenance_bundle(&mut ctx)?;
    ctx.download(&["SHA256SUMS", &bundle])?;
    ctx.verify_attestation("SHA256SUMS", &bundle)?;
    let sums_raw = std::fs::read_to_string(release_dir.join("SHA256SUMS")).map_err(io_fail)?;
    let sums = parse_sha256sums(&sums_raw)?;
    let mut archives = Vec::new();
    for (_, name) in sums.iter().filter(|(_, name)| has_target_suffix(name)) {
        if !is_target_archive(name) {
            return Err(AuditError::fail(format!(
                "{} {}: unsafe target archive name: {name}",
                canary.repository, canary.tag
            )));
        }
        archives.push(name.as_str());
    }
    if archives.is_empty() {
        return Err(AuditError::fail(format!(
            "{} {}: SHA256SUMS lists no executable archive",
            canary.repository, canary.tag
        )));
    }
    ctx.download(&archives)?;
    let mut executables = Vec::new();
    for archive in archives {
        executables.extend(verify_and_extract_archive(
            archive, &sums, &bundle, &mut ctx,
        )?);
    }
    Ok(executables)
}

pub fn audit_binary_canaries_with(
    manifest: &Path,
    work: &Path,
    db: &Path,
    env: &CargoEnv,
    runner: &mut dyn CommandRunner,
    io: &mut Io<'_>,
) -> AuditResult<()> {
    if !work.is_absolute() {
        return Err(AuditError::usage(format!(
            "WORK_DIR must be absolute: {}",
            work.display()
        )));
    }
    std::fs::create_dir(work)
        .map_err(|e| AuditError::fail(format!("cannot create {}: {e}", work.display())))?;
    let canaries = load_binary_canaries(manifest)?;
    let mut executables = Vec::new();
    for canary in &canaries {
        executables.extend(collect_canary_executables(canary, work, runner, io)?);
    }
    rustsec::audit_binaries_with("scheduled", db, &executables, env, runner, io)
}

pub fn audit_binary_canaries(manifest: &Path, work: &Path, db: &Path) -> AuditResult<()> {
    let env = CargoEnv::from_env();
    let mut runner = SystemRunner;
    with_stdio(|io| audit_binary_canaries_with(manifest, work, db, &env, &mut runner, io))
}
