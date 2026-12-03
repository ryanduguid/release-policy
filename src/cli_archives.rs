// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use crate::cli_checks;
use clap::Subcommand;
use release_policy::{Result, common::print};
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub(super) enum ArchiveCommand {
    /// Build deterministic source-release archives from tracked Git content (scripts/build_release_archives.py)
    #[command(name = "build-release-archives", alias = "build_release_archives")]
    BuildReleaseArchives {
        #[arg(long)]
        commit: String,
        #[arg(long)]
        prefix: String,
        #[arg(long, default_value = ".")]
        source_directory: String,
        #[arg(long)]
        output_base: PathBuf,
    },
    /// Bundle skill upload ZIPs into a deterministic release asset (scripts/build_skill_bundle.py)
    #[command(
        name = "build-skill-bundle",
        alias = "build_skill_bundle",
        args_override_self = true
    )]
    BuildSkillBundle {
        /// Entry time, in Unix seconds
        #[arg(long, value_parser = cli_checks::py_int, allow_hyphen_values = true)]
        mtime: num_bigint::BigInt,
        #[arg(long)]
        output: PathBuf,
        #[arg(required = true)]
        archives: Vec<PathBuf>,
    },
}

impl ArchiveCommand {
    pub(super) fn execute(self, cwd: &Path) -> Result<()> {
        match self {
            Self::BuildReleaseArchives {
                commit,
                prefix,
                source_directory,
                output_base,
            } => {
                release_policy::archives::build_release_archives(
                    cwd,
                    &commit,
                    &prefix,
                    &output_base,
                    &source_directory,
                )?;
            }
            Self::BuildSkillBundle {
                mtime,
                output,
                archives,
            } => {
                release_policy::skill_bundle::build_skill_bundle(
                    output,
                    archives,
                    mtime.try_into().map_err(|_| "timestamp out of range")?,
                    |warning| print(&format!("build-skill-bundle: {warning}\n"), true),
                )?;
            }
        }
        Ok(())
    }
}
