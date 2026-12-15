// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! CI audit subcommands ported from `scripts/audit_*.sh`,
//! `scripts/admitted_linkage.sh` and `scripts/rustsec_lanes.sh`.

pub mod canaries;
pub mod extract;
pub mod extract_zip;
pub mod linkage;
pub mod python_deps;
pub mod rustsec;
pub mod uv_lock;

use crate::common;
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditError {
    pub code: i32,
    pub message: String,
}

impl AuditError {
    pub fn fail(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: message.into(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            code: 64,
            message: message.into(),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            code: 127,
            message: message.into(),
        }
    }

    pub fn silent(code: i32) -> Self {
        Self {
            code,
            message: String::new(),
        }
    }
}

pub type AuditResult<T> = std::result::Result<T, AuditError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CmdOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub combined: String,
}

impl CmdOutput {
    pub fn from_streams(code: i32, stdout: String, stderr: String) -> Self {
        let mut combined = stdout.clone();
        if !combined.is_empty() && !combined.ends_with('\n') && !stderr.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&stderr);
        Self {
            code,
            stdout,
            stderr,
            combined,
        }
    }
}

pub trait CommandRunner {
    fn run(&mut self, cwd: &Path, program: &OsStr, args: &[&OsStr]) -> AuditResult<CmdOutput>;
}

pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&mut self, cwd: &Path, program: &OsStr, args: &[&OsStr]) -> AuditResult<CmdOutput> {
        let actual = resolve_program(program);
        let out = Command::new(&actual)
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| AuditError::fail(format!("{}: {e}", actual.to_string_lossy())))?;
        let stdout = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
        let stderr = String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n");
        Ok(CmdOutput::from_streams(
            out.status.code().unwrap_or(1),
            stdout,
            stderr,
        ))
    }
}

fn resolve_program(program: &OsStr) -> OsString {
    if program == OsStr::new("gh") {
        std::env::var_os("GH")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| OsString::from("gh"))
    } else {
        program.to_os_string()
    }
}

pub(crate) fn run_strs(
    runner: &mut dyn CommandRunner,
    cwd: &Path,
    program: &str,
    args: &[&str],
) -> AuditResult<CmdOutput> {
    let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    runner.run(cwd, OsStr::new(program), &os_args)
}

pub struct Io<'a> {
    pub out: &'a mut dyn FnMut(&str),
    pub err: &'a mut dyn FnMut(&str),
}

impl<'a> Io<'a> {
    pub fn out(&mut self, text: &str) {
        (self.out)(text);
    }

    pub fn err(&mut self, text: &str) {
        (self.err)(text);
    }
}

pub(crate) fn io_fail(err: impl std::fmt::Display) -> AuditError {
    AuditError::fail(err.to_string())
}

pub(crate) fn with_stdio<T>(f: impl FnOnce(&mut Io<'_>) -> T) -> T {
    let mut out = |s: &str| common::print(s, false);
    let mut err = |s: &str| common::print(s, true);
    let mut io = Io {
        out: &mut out,
        err: &mut err,
    };
    f(&mut io)
}

pub(crate) fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

pub(crate) fn home_dir() -> Option<PathBuf> {
    env_path("HOME").or_else(|| env_path("USERPROFILE"))
}

pub(crate) fn starts_with_hyphen(path: &Path) -> bool {
    path.as_os_str().as_encoded_bytes().starts_with(b"-")
}

pub(crate) fn file_sha256(path: &Path) -> AuditResult<String> {
    let mut file = File::open(path).map_err(io_fail)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(io_fail)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

#[cfg(windows)]
pub(crate) fn to_posix(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[cfg(not(windows))]
pub(crate) fn to_posix(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
