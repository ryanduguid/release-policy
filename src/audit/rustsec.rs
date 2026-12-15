// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! RustSec audit lanes, lockfile audits and binary audits.
//!
//! Ports `scripts/rustsec_lanes.sh`, `scripts/audit_lockfiles.sh` and
//! `scripts/audit_binaries.sh`.

use super::{
    AuditError, AuditResult, CommandRunner, Io, SystemRunner, env_path, home_dir, io_fail,
    with_stdio,
};
use crate::py;
use regex::Regex;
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

#[derive(Clone, Copy, Debug, Default)]
pub struct CargoEnv<'a> {
    pub cargo_home: Option<&'a Path>,
    pub home: Option<&'a Path>,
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

pub fn refuse_unsafe_setup(db: &Path, env: CargoEnv<'_>) -> AuditResult<()> {
    if db.symlink_metadata().is_ok() {
        return Err(AuditError::fail(format!(
            "the advisory database must be fetched fresh, but {} exists",
            db.display()
        )));
    }
    let config = match env.cargo_home {
        Some(dir) => dir.join("audit.toml"),
        None => env
            .home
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

fn canonical_lockfiles(lockfiles: &[PathBuf]) -> AuditResult<Vec<String>> {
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
        resolved.push(py::resolve(lockfile).to_string_lossy().into_owned());
    }
    Ok(resolved)
}

fn audit_one_lockfile(
    work: &Path,
    db_n: &str,
    deny: &[&str],
    lockfile: &str,
    runner: &mut dyn CommandRunner,
    io: &mut Io<'_>,
) -> bool {
    let mut args = vec!["audit", "--db", db_n];
    args.extend_from_slice(deny);
    args.push("--file");
    args.push(lockfile);
    let output = match runner.run(work, "cargo-audit", &args) {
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
    env: CargoEnv<'_>,
    runner: &mut dyn CommandRunner,
    io: &mut Io<'_>,
) -> AuditResult<()> {
    if lane != "change" && lane != "scheduled" {
        return Err(AuditError::usage(format!(
            "audit-lockfiles audits the change or scheduled lane, not '{lane}'"
        )));
    }
    let resolved = canonical_lockfiles(lockfiles)?;
    let deny = deny_arguments_for(lane)?;
    refuse_unsafe_setup(db, env)?;
    std::fs::create_dir_all(db)
        .map_err(|e| AuditError::fail(format!("cannot create {}: {e}", db.display())))?;
    let abs_db = if db.is_absolute() {
        db.to_path_buf()
    } else {
        py::resolve(db)
    };
    let work = tempfile::tempdir().map_err(io_fail)?;
    let mut failed = Vec::new();
    for (idx, lockfile) in resolved.iter().enumerate() {
        let db_n = abs_db.join((idx + 1).to_string());
        if !audit_one_lockfile(
            work.path(),
            &db_n.to_string_lossy(),
            deny,
            lockfile,
            runner,
            io,
        ) {
            failed.push(lockfile.as_str());
        }
    }
    if !failed.is_empty() {
        for item in failed {
            io.err(&format!("RustSec audit failed for {item}\n"));
        }
        return Err(AuditError::silent(1));
    }
    Ok(())
}

pub fn audit_lockfiles(lane: &str, db: &Path, lockfiles: &[PathBuf]) -> AuditResult<()> {
    let cargo_home = env_path("CARGO_HOME");
    let home = home_dir();
    let env = CargoEnv {
        cargo_home: cargo_home.as_deref(),
        home: home.as_deref(),
    };
    let mut runner = SystemRunner;
    with_stdio(|io| audit_lockfiles_with(lane, db, lockfiles, env, &mut runner, io))
}

fn check_embedded_markers(combined: &str, bin_strs: &[String]) -> AuditResult<()> {
    for binary in bin_strs {
        let marker = format!("Found 'cargo auditable' data in {binary} (");
        if !combined.contains(&marker) {
            return Err(AuditError::fail(format!(
                "cargo-audit read no embedded dependency list from {binary}"
            )));
        }
    }
    Ok(())
}

pub fn audit_binaries_with(
    lane: &str,
    db: &Path,
    binaries: &[PathBuf],
    env: CargoEnv<'_>,
    runner: &mut dyn CommandRunner,
    io: &mut Io<'_>,
) -> AuditResult<()> {
    if lane != "release" && lane != "scheduled" {
        return Err(AuditError::usage(format!(
            "audit-binaries audits the release or scheduled lane, not '{lane}'"
        )));
    }
    if binaries.is_empty() {
        return Err(AuditError::usage(
            "usage: release-policy audit-binaries release|scheduled ADVISORY_DB ABSOLUTE_BINARY...",
        ));
    }
    let deny = deny_arguments_for(lane)?;
    refuse_unsafe_setup(db, env)?;
    let work = tempfile::tempdir().map_err(io_fail)?;
    let db_str = db.to_string_lossy().into_owned();
    let bin_strs: Vec<String> = binaries
        .iter()
        .map(|b| b.to_string_lossy().into_owned())
        .collect();
    let mut args = vec!["audit", "--db", &db_str];
    args.extend_from_slice(deny);
    args.push("bin");
    args.extend(bin_strs.iter().map(String::as_str));
    let output = runner.run(work.path(), "cargo-audit", &args)?;
    io.out(&output.combined);
    if output.code != 0 {
        return Err(AuditError::silent(1));
    }
    require_yanked_check(&output.combined)?;
    check_embedded_markers(&output.combined, &bin_strs)
}

pub fn audit_binaries(lane: &str, db: &Path, binaries: &[PathBuf]) -> AuditResult<()> {
    let cargo_home = env_path("CARGO_HOME");
    let home = home_dir();
    let env = CargoEnv {
        cargo_home: cargo_home.as_deref(),
        home: home.as_deref(),
    };
    let mut runner = SystemRunner;
    with_stdio(|io| audit_binaries_with(lane, db, binaries, env, &mut runner, io))
}
