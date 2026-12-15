// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Admitted-binary linkage verification across Linux, macOS and Windows targets.
//!
//! Ports `scripts/admitted_linkage.sh`.

use super::{
    AuditError, AuditResult, CommandRunner, Io, SystemRunner, io_fail, run_strs, with_stdio,
};
use crate::binary_release::{self, resolve_path};
use crate::common;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

pub const DEFAULT_TOOLCHAIN: &str = "1.99.1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetKind {
    LinuxMusl,
    AppleDarwin,
    WindowsMsvc,
}

fn classify_target(target: &str) -> AuditResult<TargetKind> {
    if target.ends_with("-linux-musl") {
        Ok(TargetKind::LinuxMusl)
    } else if target.ends_with("-apple-darwin") {
        Ok(TargetKind::AppleDarwin)
    } else if target.ends_with("-windows-msvc") {
        Ok(TargetKind::WindowsMsvc)
    } else {
        Err(AuditError::usage(format!(
            "admitted-linkage: unsupported target {target}"
        )))
    }
}

fn rustc_query(work: &Path, args: &[&str], runner: &mut dyn CommandRunner) -> AuditResult<String> {
    let out = run_strs(runner, work, "rustc", args)?;
    if out.code != 0 {
        return Err(AuditError::fail(format!(
            "rustc {} failed with exit status {}",
            args.join(" "),
            out.code
        )));
    }
    Ok(out.stdout)
}

fn install_readobj(
    work: &Path,
    toolchain: &str,
    runner: &mut dyn CommandRunner,
    io: &mut Io<'_>,
) -> AuditResult<PathBuf> {
    let install_args = [
        "toolchain",
        "install",
        toolchain,
        "--profile",
        "minimal",
        "--component",
        "llvm-tools",
        "--no-self-update",
    ];
    let install = run_strs(runner, work, "rustup", &install_args)?;
    if !install.combined.is_empty() {
        io.err(&install.combined);
    }
    if install.code != 0 {
        return Err(AuditError::fail(format!(
            "rustup toolchain install {toolchain} failed with exit status {}",
            install.code
        )));
    }
    let plus = format!("+{toolchain}");
    let vv = rustc_query(work, &[&plus, "-vV"], runner)?;
    let host = vv
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| AuditError::fail("rustc -vV did not report a host triple"))?;
    let sysroot_out = rustc_query(work, &[&plus, "--print", "sysroot"], runner)?;
    let sysroot = sysroot_out.trim();
    if sysroot.is_empty() {
        return Err(AuditError::fail(
            "rustc --print sysroot returned empty output",
        ));
    }
    Ok(PathBuf::from(sysroot).join(format!(
        "lib/rustlib/{host}/bin/llvm-readobj{}",
        std::env::consts::EXE_SUFFIX
    )))
}

fn readobj_linkage(
    work: &Path,
    readobj: &Path,
    executable: &Path,
    target: &str,
    kind: TargetKind,
    runner: &mut dyn CommandRunner,
) -> AuditResult<Vec<String>> {
    let mut args: Vec<&OsStr> = vec![OsStr::new("--file-headers"), OsStr::new("--needed-libs")];
    if kind == TargetKind::LinuxMusl {
        args.push(OsStr::new("--program-headers"));
    }
    args.push(executable.as_os_str());
    let out = runner.run(work, readobj.as_os_str(), &args)?;
    if out.code != 0 {
        return Err(AuditError::fail(format!(
            "llvm-readobj failed on {} with exit status {}: {}",
            executable.display(),
            out.code,
            out.stderr.trim()
        )));
    }
    binary_release::linkage(&out.stdout, target).map_err(AuditError::fail)
}

fn check_target_binaries(
    work: &Path,
    extracted: &Path,
    names: &[&str],
    target: (&str, TargetKind),
    readobj: Option<&Path>,
    runner: &mut dyn CommandRunner,
    io: &mut Io<'_>,
) -> AuditResult<()> {
    let (target, kind) = target;
    for name in names {
        let file_name = if kind == TargetKind::WindowsMsvc {
            format!("{name}.exe")
        } else {
            (*name).to_owned()
        };
        let executable = extracted.join(target).join(file_name);
        let libraries = if kind == TargetKind::AppleDarwin {
            let raw = common::read_bytes(&executable).map_err(AuditError::fail)?;
            binary_release::macho_linkage(&raw, target).map_err(AuditError::fail)?
        } else {
            readobj_linkage(work, readobj.unwrap(), &executable, target, kind, runner)?
        };
        io.out(&format!("{}\n", libraries.join("\n")));
    }
    Ok(())
}

pub fn admitted_linkage_with(
    extracted_root: &Path,
    binary: &str,
    targets: &[String],
    toolchain: &str,
    runner: &mut dyn CommandRunner,
    io: &mut Io<'_>,
) -> AuditResult<()> {
    let names: Vec<&str> = binary.split_whitespace().collect();
    if names.is_empty() || targets.is_empty() {
        return Err(AuditError::usage(
            "usage: release-policy admitted-linkage EXTRACTED_ROOT BINARY TARGET...",
        ));
    }
    let classified: Vec<(&str, TargetKind)> = targets
        .iter()
        .map(|t| classify_target(t).map(|k| (t.as_str(), k)))
        .collect::<AuditResult<_>>()?;
    let extracted = resolve_path(extracted_root);
    let work = tempfile::tempdir().map_err(io_fail)?;
    let mut readobj: Option<PathBuf> = None;
    for (target, kind) in classified {
        if kind != TargetKind::AppleDarwin && readobj.is_none() {
            readobj = Some(install_readobj(work.path(), toolchain, runner, io)?);
        }
        check_target_binaries(
            work.path(),
            &extracted,
            &names,
            (target, kind),
            readobj.as_deref(),
            runner,
            io,
        )?;
    }
    Ok(())
}

pub fn admitted_linkage(
    extracted_root: &Path,
    binary: &str,
    targets: &[String],
) -> AuditResult<()> {
    let mut runner = SystemRunner;
    with_stdio(|io| {
        admitted_linkage_with(
            extracted_root,
            binary,
            targets,
            DEFAULT_TOOLCHAIN,
            &mut runner,
            io,
        )
    })
}
