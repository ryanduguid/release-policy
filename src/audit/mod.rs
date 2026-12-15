// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! CI audit subcommands ported from `scripts/audit_*.sh`,
//! `scripts/admitted_linkage.sh` and `scripts/rustsec_lanes.sh`.

pub mod canaries;
pub mod extract;
pub mod linkage;
pub mod python_deps;
pub mod rustsec;

use crate::common;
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
    fn run(&mut self, cwd: &Path, program: &str, args: &[&str]) -> AuditResult<CmdOutput>;
}

pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&mut self, cwd: &Path, program: &str, args: &[&str]) -> AuditResult<CmdOutput> {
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

fn resolve_program(program: &str) -> std::ffi::OsString {
    if program == "gh" {
        std::env::var_os("GH")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "gh".into())
    } else {
        program.into()
    }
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

#[cfg(windows)]
pub(crate) fn to_posix(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[cfg(not(windows))]
pub(crate) fn to_posix(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
