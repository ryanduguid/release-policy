// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use clap::{Args, Subcommand};
use release_policy::audit::{AuditError, AuditResult, canaries, linkage, python_deps, rustsec};
use release_policy::common::print;
use std::path::PathBuf;

#[derive(Args)]
pub(super) struct AuditLockfilesArgs {
    /// Audit lane: change or scheduled
    lane: Option<String>,
    /// Fresh advisory database path
    advisory_db: Option<PathBuf>,
    /// Cargo.lock paths to audit
    #[arg(num_args = 0..)]
    lockfiles: Vec<PathBuf>,
}

#[derive(Args)]
pub(super) struct AuditBinariesArgs {
    /// Audit lane: release or scheduled
    lane: Option<String>,
    /// Fresh advisory database path
    advisory_db: Option<PathBuf>,
    /// Shipped executables to audit
    #[arg(num_args = 0..)]
    binaries: Vec<PathBuf>,
}

#[derive(Args)]
pub(super) struct AuditBinaryCanariesArgs {
    /// CANARIES_JSON WORK_DIR ADVISORY_DB
    #[arg(num_args = 0..)]
    args: Vec<PathBuf>,
}

#[derive(Args)]
pub(super) struct AdmittedLinkageArgs {
    /// Pinned Rust toolchain channel for llvm-readobj (default 1.99.1)
    #[arg(long)]
    toolchain: Option<String>,
    /// Directory holding one subdirectory per target
    extracted_root: Option<PathBuf>,
    /// Space-separated executable names
    binary: Option<String>,
    /// Target triples to check
    #[arg(num_args = 0..)]
    targets: Vec<String>,
}

#[derive(Args)]
pub(super) struct AuditPythonDepsArgs {
    /// Resolve the governing uv.lock for REPO_ROOT SOURCE_DIRECTORY
    #[arg(long)]
    resolve_uv_lock: bool,
    /// Lockfiles to audit, or REPO_ROOT SOURCE_DIRECTORY with --resolve-uv-lock
    #[arg(num_args = 0..)]
    paths: Vec<String>,
}

#[derive(Subcommand)]
pub(super) enum AuditCommand {
    /// Audit Cargo lockfiles against a freshly fetched RustSec advisory database (scripts/audit_lockfiles.sh)
    #[command(name = "audit-lockfiles", alias = "audit_lockfiles")]
    Lockfiles(AuditLockfilesArgs),
    /// Audit shipped executables against a freshly fetched RustSec advisory database (scripts/audit_binaries.sh)
    #[command(name = "audit-binaries", alias = "audit_binaries")]
    Binaries(AuditBinariesArgs),
    /// Audit each binary canary's recorded release executables against RustSec (scripts/audit_binary_canaries.sh)
    #[command(name = "audit-binary-canaries", alias = "audit_binary_canaries")]
    BinaryCanaries(AuditBinaryCanariesArgs),
    /// Check admitted executable linkage across Linux, macOS and Windows targets (scripts/admitted_linkage.sh)
    #[command(name = "admitted-linkage", alias = "admitted_linkage")]
    AdmittedLinkage(AdmittedLinkageArgs),
    /// Audit Python lockfiles with OSV-Scanner or resolve the governing uv.lock (scripts/audit_python_deps.sh)
    #[command(name = "audit-python-deps", alias = "audit_python_deps")]
    PythonDeps(AuditPythonDepsArgs),
}

impl AuditCommand {
    pub(super) fn execute(self) -> i32 {
        match run_audit(self) {
            Ok(()) => 0,
            Err(AuditError { code, message }) => {
                if !message.is_empty() {
                    print(&format!("{message}\n"), true);
                }
                code
            }
        }
    }
}

fn run_python_deps(args: AuditPythonDepsArgs) -> AuditResult<()> {
    if args.resolve_uv_lock {
        if args.paths.len() != 2 {
            return Err(AuditError::usage(
                "usage: release-policy audit-python-deps --resolve-uv-lock REPO_ROOT SOURCE_DIRECTORY",
            ));
        }
        let lock = python_deps::resolve_uv_lock(&PathBuf::from(&args.paths[0]), &args.paths[1])?;
        print(&format!("{lock}\n"), false);
        return Ok(());
    }
    python_deps::audit_python_deps(&args.paths)
}

fn run_audit(command: AuditCommand) -> AuditResult<()> {
    match command {
        AuditCommand::Lockfiles(a) => {
            let (Some(lane), Some(db)) = (a.lane, a.advisory_db) else {
                return Err(AuditError::usage(
                    "usage: release-policy audit-lockfiles change|scheduled ABSOLUTE_ADVISORY_DB LOCKFILE...",
                ));
            };
            rustsec::audit_lockfiles(&lane, &db, &a.lockfiles)
        }
        AuditCommand::Binaries(a) => {
            let (Some(lane), Some(db)) = (a.lane, a.advisory_db) else {
                return Err(AuditError::usage(
                    "usage: release-policy audit-binaries release|scheduled ADVISORY_DB ABSOLUTE_BINARY...",
                ));
            };
            rustsec::audit_binaries(&lane, &db, &a.binaries)
        }
        AuditCommand::BinaryCanaries(a) => {
            if a.args.len() != 3 {
                return Err(AuditError::usage(
                    "usage: release-policy audit-binary-canaries CANARIES_JSON WORK_DIR ADVISORY_DB",
                ));
            }
            canaries::audit_binary_canaries(&a.args[0], &a.args[1], &a.args[2])
        }
        AuditCommand::AdmittedLinkage(a) => {
            let (Some(root), Some(binary)) = (a.extracted_root, a.binary) else {
                return Err(AuditError::usage(
                    "usage: release-policy admitted-linkage EXTRACTED_ROOT BINARY TARGET...",
                ));
            };
            linkage::admitted_linkage(&root, &binary, &a.targets, a.toolchain.as_deref())
        }
        AuditCommand::PythonDeps(a) => run_python_deps(a),
    }
}
