// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! RustSec audit lanes, lockfile audits and binary audits.
//!
//! Ports `scripts/rustsec_lanes.sh`, `scripts/audit_lockfiles.sh` and
//! `scripts/audit_binaries.sh`.

use super::{
    AuditError, AuditResult, CommandRunner, Io, SystemRunner, env_path, home_dir, io_fail,
    starts_with_hyphen, with_stdio,
};
use crate::binary_release::resolve_path;
use regex::Regex;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

static YANKED_SKIP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"couldn't (?:update crates\.io index|check if the package is yanked)").unwrap()
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Change,
    Release,
    Scheduled,
}

impl Lane {
    pub fn parse(lane: &str) -> AuditResult<Self> {
        match lane {
            "change" => Ok(Self::Change),
            "release" => Ok(Self::Release),
            "scheduled" => Ok(Self::Scheduled),
            _ => Err(AuditError::usage(format!(
                "unknown audit lane '{lane}': expected change, release or scheduled"
            ))),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CargoEnv {
    pub cargo_home: Option<PathBuf>,
    pub home: Option<PathBuf>,
}

impl CargoEnv {
    pub fn from_env() -> Self {
        Self {
            cargo_home: env_path("CARGO_HOME"),
            home: home_dir(),
        }
    }
}

pub fn deny_arguments(lane: Lane) -> &'static [&'static str] {
    match lane {
        Lane::Change | Lane::Release => &["--deny", "unsound", "--deny", "yanked"],
        Lane::Scheduled => &["--deny", "warnings"],
    }
}

pub fn deny_arguments_for(lane: &str) -> AuditResult<&'static [&'static str]> {
    Ok(deny_arguments(Lane::parse(lane)?))
}

pub fn refuse_unsafe_setup(db: &Path, env: &CargoEnv) -> AuditResult<()> {
    if db.symlink_metadata().is_ok() {
        return Err(AuditError::fail(format!(
            "the advisory database must be fetched fresh, but {} exists",
            db.display()
        )));
    }
    let config = match &env.cargo_home {
        Some(dir) => dir.join("audit.toml"),
        None => env
            .home
            .as_deref()
            .map(|dir| dir.join(".cargo"))
            .unwrap_or_else(|| PathBuf::from(".cargo"))
            .join("audit.toml"),
    };
    if config.symlink_metadata().is_ok() {
        return Err(AuditError::fail(format!(
            "refusing to audit with {}, which could ignore advisories",
            config.display()
        )));
    }
    Ok(())
}

pub fn require_yanked_check(log: &str) -> AuditResult<()> {
    if YANKED_SKIP_RE.is_match(log) {
        return Err(AuditError::fail(
            "cargo-audit could not check for yanked crates",
        ));
    }
    Ok(())
}

fn validate_db_path(db: &Path) -> AuditResult<PathBuf> {
    if starts_with_hyphen(db) {
        return Err(AuditError::usage(format!(
            "advisory database path must not start with '-': {}",
            db.display()
        )));
    }
    Ok(resolve_path(db))
}

fn canonical_lockfiles(lockfiles: &[PathBuf]) -> AuditResult<Vec<PathBuf>> {
    if lockfiles.is_empty() {
        return Err(AuditError::usage(
            "usage: release-policy audit-lockfiles change|scheduled ABSOLUTE_ADVISORY_DB LOCKFILE...",
        ));
    }
    let mut resolved = Vec::with_capacity(lockfiles.len());
    for lockfile in lockfiles {
        if !lockfile.is_file() {
            return Err(AuditError::usage(format!(
                "no such lockfile: {}",
                lockfile.display()
            )));
        }
        resolved.push(resolve_path(lockfile));
    }
    Ok(resolved)
}

fn audit_one_lockfile(
    work: &Path,
    db_n: &Path,
    deny: &[&str],
    lockfile: &Path,
    runner: &mut dyn CommandRunner,
    io: &mut Io<'_>,
) -> bool {
    let mut args: Vec<&OsStr> = vec![OsStr::new("audit"), OsStr::new("--db"), db_n.as_os_str()];
    args.extend(deny.iter().map(OsStr::new));
    args.push(OsStr::new("--file"));
    args.push(lockfile.as_os_str());
    let output = match runner.run(work, OsStr::new("cargo-audit"), &args) {
        Ok(out) => out,
        Err(err) => {
            io.err(&format!("{}\n", err.message));
            return false;
        }
    };
    io.out(&output.combined);
    let yanked = require_yanked_check(&output.combined);
    if let Err(err) = &yanked {
        io.err(&format!("{}\n", err.message));
    }
    output.code == 0 && yanked.is_ok()
}

pub fn audit_lockfiles_with(
    lane: &str,
    db: &Path,
    lockfiles: &[PathBuf],
    env: &CargoEnv,
    runner: &mut dyn CommandRunner,
    io: &mut Io<'_>,
) -> AuditResult<()> {
    if lane != "change" && lane != "scheduled" {
        return Err(AuditError::usage(format!(
            "audit-lockfiles audits the change or scheduled lane, not '{lane}'"
        )));
    }
    let resolved = canonical_lockfiles(lockfiles)?;
    let abs_db = validate_db_path(db)?;
    let deny = deny_arguments_for(lane)?;
    refuse_unsafe_setup(&abs_db, env)?;
    std::fs::create_dir_all(&abs_db)
        .map_err(|e| AuditError::fail(format!("cannot create {}: {e}", abs_db.display())))?;
    let work = tempfile::tempdir().map_err(io_fail)?;
    let mut failed = Vec::new();
    for (idx, lockfile) in resolved.iter().enumerate() {
        let db_n = abs_db.join((idx + 1).to_string());
        if !audit_one_lockfile(work.path(), &db_n, deny, lockfile, runner, io) {
            failed.push(lockfile.as_path());
        }
    }
    if !failed.is_empty() {
        for item in failed {
            io.err(&format!("RustSec audit failed for {}\n", item.display()));
        }
        return Err(AuditError::silent(1));
    }
    Ok(())
}

pub fn audit_lockfiles(lane: &str, db: &Path, lockfiles: &[PathBuf]) -> AuditResult<()> {
    let env = CargoEnv::from_env();
    let mut runner = SystemRunner;
    with_stdio(|io| audit_lockfiles_with(lane, db, lockfiles, &env, &mut runner, io))
}

fn validate_binaries(binaries: &[PathBuf]) -> AuditResult<()> {
    if binaries.is_empty() {
        return Err(AuditError::usage(
            "usage: release-policy audit-binaries release|scheduled ADVISORY_DB ABSOLUTE_BINARY...",
        ));
    }
    for binary in binaries {
        if !binary.is_absolute() || starts_with_hyphen(binary) {
            return Err(AuditError::usage(format!(
                "binary path must be absolute: {}",
                binary.display()
            )));
        }
    }
    Ok(())
}

fn check_embedded_markers(combined: &str, binaries: &[PathBuf]) -> AuditResult<()> {
    for binary in binaries {
        let disp = binary.to_string_lossy();
        let marker = format!("Found 'cargo auditable' data in {disp} (");
        if !combined.contains(&marker) {
            return Err(AuditError::fail(format!(
                "cargo-audit read no embedded dependency list from {disp}"
            )));
        }
    }
    Ok(())
}

pub fn audit_binaries_with(
    lane: &str,
    db: &Path,
    binaries: &[PathBuf],
    env: &CargoEnv,
    runner: &mut dyn CommandRunner,
    io: &mut Io<'_>,
) -> AuditResult<()> {
    if lane != "release" && lane != "scheduled" {
        return Err(AuditError::usage(format!(
            "audit-binaries audits the release or scheduled lane, not '{lane}'"
        )));
    }
    validate_binaries(binaries)?;
    let abs_db = validate_db_path(db)?;
    let deny = deny_arguments_for(lane)?;
    refuse_unsafe_setup(&abs_db, env)?;
    let work = tempfile::tempdir().map_err(io_fail)?;
    let mut args: Vec<&OsStr> = vec![OsStr::new("audit"), OsStr::new("--db"), abs_db.as_os_str()];
    args.extend(deny.iter().map(OsStr::new));
    args.push(OsStr::new("bin"));
    args.extend(binaries.iter().map(|b| b.as_os_str()));
    let output = runner.run(work.path(), OsStr::new("cargo-audit"), &args)?;
    io.out(&output.combined);
    if output.code != 0 {
        return Err(AuditError::silent(1));
    }
    require_yanked_check(&output.combined)?;
    check_embedded_markers(&output.combined, binaries)
}

pub fn audit_binaries(lane: &str, db: &Path, binaries: &[PathBuf]) -> AuditResult<()> {
    let env = CargoEnv::from_env();
    let mut runner = SystemRunner;
    with_stdio(|io| audit_binaries_with(lane, db, binaries, &env, &mut runner, io))
}
