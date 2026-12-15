// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Fail-closed uv workspace lockfile resolution and OSV-Scanner orchestration.
//!
//! Ports `scripts/audit_python_deps.sh`.

use super::{
    AuditError, AuditResult, CommandRunner, Io, SystemRunner, io_fail, to_posix, with_stdio,
};
use crate::{common, py};
use regex::Regex;
use std::collections::HashMap;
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

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(usize, bool)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negated = p[i] == '!' || p[i] == '^';
    if negated {
        i += 1;
    }
    let mut matched = false;
    let first = i;
    while i < p.len() {
        if p[i] == ']' && i > first {
            return Some((i + 1, if negated { !matched } else { matched }));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            matched |= ch >= p[i] && ch <= p[i + 2];
            i += 3;
        } else {
            matched |= ch == p[i];
            i += 1;
        }
    }
    None
}

fn segment_glob_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let mut memo: HashMap<(usize, usize), bool> = HashMap::new();
    fn go(
        ti: usize,
        pi: usize,
        t: &[char],
        p: &[char],
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(&ans) = memo.get(&(ti, pi)) {
            return ans;
        }
        let ans = if pi == p.len() {
            ti == t.len()
        } else if p[pi] == '*' {
            go(ti, pi + 1, t, p, memo) || (ti < t.len() && go(ti + 1, pi, t, p, memo))
        } else if ti < t.len() && p[pi] == '?' {
            go(ti + 1, pi + 1, t, p, memo)
        } else if ti < t.len() && p[pi] == '[' {
            match match_char_class(p, pi, t[ti]) {
                Some((next_pi, ok)) => ok && go(ti + 1, next_pi, t, p, memo),
                None => t[ti] == '[' && go(ti + 1, pi + 1, t, p, memo),
            }
        } else {
            ti < t.len() && t[ti] == p[pi] && go(ti + 1, pi + 1, t, p, memo)
        };
        memo.insert((ti, pi), ans);
        ans
    }
    go(0, 0, &t, &p, &mut memo)
}

pub fn workspace_glob_match(rel_posix: &str, pattern: &str) -> bool {
    let clean = pattern.trim_start_matches("./").trim_end_matches('/');
    let path_segs: Vec<&str> = rel_posix.split('/').collect();
    let pat_segs: Vec<&str> = clean.split('/').collect();
    let mut memo: HashMap<(usize, usize), bool> = HashMap::new();
    fn inner(
        pi: usize,
        qi: usize,
        path_segs: &[&str],
        pat_segs: &[&str],
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(&cached) = memo.get(&(pi, qi)) {
            return cached;
        }
        let ans = if qi == pat_segs.len() {
            pi == path_segs.len()
        } else if pat_segs[qi] == "**" {
            inner(pi, qi + 1, path_segs, pat_segs, memo)
                || (pi < path_segs.len() && inner(pi + 1, qi, path_segs, pat_segs, memo))
        } else {
            pi < path_segs.len()
                && segment_glob_match(path_segs[pi], pat_segs[qi])
                && inner(pi + 1, qi + 1, path_segs, pat_segs, memo)
        };
        memo.insert((pi, qi), ans);
        ans
    }
    inner(0, 0, &path_segs, &pat_segs, &mut memo)
}

fn parse_string_list(
    table: &toml::map::Map<String, toml::Value>,
    key: &str,
    pyproject: &Path,
) -> AuditResult<Vec<String>> {
    let Some(value) = table.get(key) else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(AuditError::fail(format!(
            "malformed [tool.uv.workspace] in {}",
            pyproject.display()
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(AuditError::fail(format!(
                "invalid workspace glob pattern in {}",
                pyproject.display()
            )));
        };
        out.push(text.to_owned());
    }
    Ok(out)
}

fn check_ancestor_workspace(
    anc: &Path,
    repo_root: &Path,
    component: &Path,
    source_dir: &str,
) -> AuditResult<bool> {
    let pyproject = anc.join("pyproject.toml");
    if common::symlink(&pyproject) {
        return Err(AuditError::fail(format!(
            "refusing symlinked pyproject.toml: {}",
            pyproject.display()
        )));
    }
    if !pyproject.is_file() {
        return Ok(false);
    }
    let text = std::fs::read_to_string(&pyproject)
        .map_err(|e| AuditError::fail(format!("failed to parse {}: {e}", pyproject.display())))?;
    let data: toml::Value = toml::from_str(&text)
        .map_err(|e| AuditError::fail(format!("failed to parse {}: {e}", pyproject.display())))?;
    let Some(ws) = data
        .get("tool")
        .and_then(|t| t.get("uv"))
        .and_then(|u| u.get("workspace"))
        .and_then(toml::Value::as_table)
    else {
        return Ok(false);
    };
    let members = parse_string_list(ws, "members", &pyproject)?;
    let exclude = parse_string_list(ws, "exclude", &pyproject)?;
    let rel_comp = to_posix(component.strip_prefix(anc).unwrap());
    if exclude.iter().any(|p| workspace_glob_match(&rel_comp, p)) {
        return Ok(false);
    }
    if members.iter().any(|p| workspace_glob_match(&rel_comp, p)) {
        return Ok(true);
    }
    let rel_anc = anc.strip_prefix(repo_root).unwrap();
    let rel_anc_posix = if rel_anc.as_os_str().is_empty() {
        ".".to_owned()
    } else {
        to_posix(rel_anc)
    };
    Err(AuditError::fail(format!(
        "ambiguous uv workspace layout: component '{source_dir}' is under \
         workspace root '{rel_anc_posix}' but is neither listed in members nor exclude"
    )))
}

fn find_workspace_root(
    repo_root: &Path,
    component: &Path,
    source_dir: &str,
) -> AuditResult<Option<PathBuf>> {
    let mut cur = component;
    while cur != repo_root {
        cur = cur.parent().unwrap();
        if check_ancestor_workspace(cur, repo_root, component, source_dir)? {
            return Ok(Some(cur.to_path_buf()));
        }
    }
    Ok(None)
}

pub fn resolve_uv_lock(repo_root_arg: &Path, source_dir: &str) -> AuditResult<String> {
    let repo_root = py::resolve(repo_root_arg);
    let component = if source_dir == "." {
        repo_root.clone()
    } else {
        py::resolve(&repo_root.join(source_dir))
    };
    if component.strip_prefix(&repo_root).is_err() {
        return Err(AuditError::fail(format!(
            "component directory escapes repository root: {source_dir}"
        )));
    }
    if !component.is_dir() {
        return Err(AuditError::fail(format!(
            "component directory does not exist: {source_dir}"
        )));
    }
    let component_pyproject = component.join("pyproject.toml");
    if common::symlink(&component_pyproject) {
        return Err(AuditError::fail(format!(
            "refusing symlinked pyproject.toml: {}",
            component_pyproject.display()
        )));
    }
    let (lock, missing_msg) = match find_workspace_root(&repo_root, &component, source_dir)? {
        Some(ws) => {
            let path = ws.join("uv.lock");
            let msg = format!(
                "missing or non-regular workspace uv.lock: {}",
                path.display()
            );
            (path, msg)
        }
        None => (
            component.join("uv.lock"),
            format!("no regular uv.lock found for component '{source_dir}'"),
        ),
    };
    if !is_regular_file(&lock) {
        return Err(AuditError::fail(missing_msg));
    }
    Ok(to_posix(&lock))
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

pub fn find_executable(program: &str) -> Option<PathBuf> {
    let candidate = Path::new(program);
    if program.contains('/') || (cfg!(windows) && program.contains('\\')) {
        return is_executable_file(candidate).then(|| candidate.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let direct = dir.join(program);
        if is_executable_file(&direct) {
            return Some(direct);
        }
        #[cfg(windows)]
        for ext in [".exe", ".cmd", ".bat"] {
            let with_ext = dir.join(format!("{program}{ext}"));
            if is_executable_file(&with_ext) {
                return Some(with_ext);
            }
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
        let output = match runner.run(job.work, job.scanner, &args) {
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
        valid.push((parser, to_posix(&py::resolve(path)), arg.as_str()));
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
