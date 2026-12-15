// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Fail-closed Python dependency audit wrapper around OSV-Scanner.
//!
//! Ports `scripts/audit_python_deps.sh` (delegating `--resolve-uv-lock` to
//! `super::uv_lock`).

pub use super::uv_lock::{resolve_uv_lock, workspace_glob_match};

use super::{
    AuditError, AuditResult, CommandRunner, Io, SystemRunner, io_fail, run_strs, to_posix,
    with_stdio,
};
use crate::binary_release::resolve_path;
use crate::common;
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

static POSITIVE_INT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[1-9][0-9]*$").unwrap());
static NON_NEG_INT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9]+$").unwrap());
static FOUND_PKG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"found [1-9][0-9]* package").unwrap());

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PythonAuditConfig {
    pub scanner: String,
    pub max_attempts: String,
    pub retry_delay: String,
}

impl PythonAuditConfig {
    pub fn from_env() -> Self {
        let env_or = |key: &str, default: &str| {
            std::env::var(key)
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| default.to_owned())
        };
        Self {
            scanner: env_or("OSV_SCANNER_BIN", "osv-scanner"),
            max_attempts: env_or("OSV_AUDIT_MAX_ATTEMPTS", "3"),
            retry_delay: env_or("OSV_AUDIT_RETRY_DELAY", "2"),
        }
    }
}

fn is_regular_file(path: &Path) -> bool {
    !common::symlink(path) && path.is_file()
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file()
        && path
            .metadata()
            .is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn find_candidate(candidate: &Path) -> Option<PathBuf> {
    if is_executable_file(candidate) {
        return Some(candidate.to_path_buf());
    }
    #[cfg(windows)]
    {
        let base = candidate.as_os_str();
        for ext in [".exe", ".cmd", ".bat"] {
            let mut with_ext = base.to_os_string();
            with_ext.push(ext);
            let p = PathBuf::from(with_ext);
            if is_executable_file(&p) {
                return Some(p);
            }
        }
    }
    None
}

pub fn find_executable(program: &str) -> Option<PathBuf> {
    if program.contains('/') || (cfg!(windows) && program.contains('\\')) {
        return find_candidate(Path::new(program));
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if let Some(found) = find_candidate(&dir.join(program)) {
            return Some(found);
        }
    }
    None
}

fn lockfile_parser(arg: &str) -> Option<&'static str> {
    let base = Path::new(arg).file_name()?.to_str()?;
    if base == "uv.lock" {
        Some("uv.lock")
    } else if base.starts_with("requirements") && base.ends_with(".txt") {
        Some("requirements.txt")
    } else {
        None
    }
}

struct RetryPolicy {
    max_attempts: usize,
    retry_delay: Duration,
}

fn parse_retry_policy(config: &PythonAuditConfig) -> AuditResult<RetryPolicy> {
    let invalid = || {
        AuditError::usage(format!(
            "invalid retry configuration: OSV_AUDIT_MAX_ATTEMPTS={} OSV_AUDIT_RETRY_DELAY={}",
            config.max_attempts, config.retry_delay
        ))
    };
    if !POSITIVE_INT_RE.is_match(&config.max_attempts)
        || !NON_NEG_INT_RE.is_match(&config.retry_delay)
    {
        return Err(invalid());
    }
    let max_attempts = config.max_attempts.parse().map_err(|_| invalid())?;
    let retry_secs = config.retry_delay.parse().map_err(|_| invalid())?;
    Ok(RetryPolicy {
        max_attempts,
        retry_delay: Duration::from_secs(retry_secs),
    })
}

struct ScanJob<'a> {
    work: &'a Path,
    scanner: &'a str,
    config_arg: &'a str,
    policy: &'a RetryPolicy,
}

fn scan_args<'a>(config_arg: &'a str, lock_arg: &'a str) -> [&'a str; 9] {
    [
        "scan",
        "source",
        "--no-resolve",
        "--no-call-analysis=all",
        "--all-vulns",
        "--config",
        config_arg,
        "-L",
        lock_arg,
    ]
}

fn run_scanner_with_retries(
    job: &ScanJob<'_>,
    parser: &str,
    abs_path: &str,
    display: &str,
    runner: &mut dyn CommandRunner,
    sleep: &mut dyn FnMut(Duration),
    io: &mut Io<'_>,
) -> bool {
    let lock_arg = format!("{parser}:{abs_path}");
    let args = scan_args(job.config_arg, &lock_arg);
    let mut rc = 1;
    for attempt in 1..=job.policy.max_attempts {
        let output = match run_strs(runner, job.work, job.scanner, &args) {
            Ok(out) => out,
            Err(err) => {
                io.err(&format!("{}\n", err.message));
                return false;
            }
        };
        io.out(&output.combined);
        rc = output.code;
        if rc == 0 {
            if !FOUND_PKG_RE.is_match(&output.combined) {
                io.err(&format!(
                    "OSV-Scanner extracted zero packages from {display}\n"
                ));
                rc = 1;
            }
            break;
        }
        if rc == 1 || rc == 128 {
            break;
        }
        if attempt < job.policy.max_attempts {
            io.err(&format!(
                "Transient OSV-Scanner error (exit {rc}) auditing {display}; \
                 retrying ({attempt}/{})...\n",
                job.policy.max_attempts
            ));
            sleep(job.policy.retry_delay);
        }
    }
    rc == 0
}

fn collect_lockfiles<'a>(
    lockfiles: &'a [String],
    io: &mut Io<'_>,
) -> (Vec<(&'static str, String, &'a str)>, Vec<&'a str>) {
    let mut valid = Vec::new();
    let mut failed = Vec::new();
    for arg in lockfiles {
        let Some(parser) = lockfile_parser(arg) else {
            io.err(&format!("unsupported Python lockfile format: {arg}\n"));
            failed.push(arg.as_str());
            continue;
        };
        let path = Path::new(arg);
        if !is_regular_file(path) {
            io.err(&format!("missing or non-regular lockfile: {arg}\n"));
            failed.push(arg.as_str());
            continue;
        }
        valid.push((parser, to_posix(&resolve_path(path)), arg.as_str()));
    }
    (valid, failed)
}

pub fn audit_python_deps_with(
    lockfiles: &[String],
    config: &PythonAuditConfig,
    check_scanner: bool,
    runner: &mut dyn CommandRunner,
    sleep: &mut dyn FnMut(Duration),
    io: &mut Io<'_>,
) -> AuditResult<()> {
    if lockfiles.is_empty() {
        return Err(AuditError::usage(
            "usage: release-policy audit-python-deps LOCKFILE...",
        ));
    }
    if check_scanner && find_executable(&config.scanner).is_none() {
        return Err(AuditError::not_found(format!(
            "OSV-Scanner executable not found: {}",
            config.scanner
        )));
    }
    let policy = parse_retry_policy(config)?;
    let work = tempfile::tempdir().map_err(io_fail)?;
    let empty_cfg = work.path().join("empty-osv-config.toml");
    std::fs::write(&empty_cfg, b"").map_err(io_fail)?;
    let cfg_arg = to_posix(&empty_cfg);
    let (valid, mut failed) = collect_lockfiles(lockfiles, io);
    let job = ScanJob {
        work: work.path(),
        scanner: &config.scanner,
        config_arg: &cfg_arg,
        policy: &policy,
    };
    for (parser, abs_path, display) in valid {
        if !run_scanner_with_retries(&job, parser, &abs_path, display, runner, sleep, io) {
            failed.push(display);
        }
    }
    if !failed.is_empty() {
        for item in failed {
            io.err(&format!("Python dependency audit failed for {item}\n"));
        }
        return Err(AuditError::silent(1));
    }
    Ok(())
}

pub fn audit_python_deps(lockfiles: &[String]) -> AuditResult<()> {
    let config = PythonAuditConfig::from_env();
    let mut runner = SystemRunner;
    let mut sleep = std::thread::sleep;
    with_stdio(|io| audit_python_deps_with(lockfiles, &config, true, &mut runner, &mut sleep, io))
}
