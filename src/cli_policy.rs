// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use clap::Subcommand;
use release_policy::{Result, common::print, verify_crate::CratesIndex};
use std::path::PathBuf;

use super::cli_checks::{AttributionArgs, CanariesArgs, EgressArgs, RequiredArgs, ReviewsArgs};

#[derive(Subcommand)]
pub(super) enum CheckCommand {
    /// Bind attribution statuses to one current PR snapshot and completed scan (scripts/attribution_status.py)
    #[command(name = "attribution-status", alias = "attribution_status")]
    AttributionStatus(AttributionArgs),
    /// Refuse AI authorship credit in a commit message: the commit-msg hook's check (.githooks/commit-msg)
    #[command(name = "commit-msg", alias = "commit_msg")]
    CommitMsg {
        /// The message file Git passes to the hook
        message: PathBuf,
    },
    /// Check a consumer's review index, verdict files and known-unknowns register (scripts/check_reviews.py)
    #[command(name = "check-reviews", alias = "check_reviews")]
    CheckReviews(ReviewsArgs),
    /// Validate release-family canary pins and live successful-run evidence (scripts/check_canaries.py)
    #[command(name = "check-canaries", alias = "check_canaries")]
    CheckCanaries(CanariesArgs),
    /// Check a publication candidate for content that must not leave private hands (scripts/check_egress.py)
    #[command(name = "check-egress", alias = "check_egress")]
    CheckEgress(EgressArgs),
    /// Require the consumer's mandatory checks to have succeeded for the exact release commit (scripts/required_checks.py)
    #[command(name = "required-checks", alias = "required_checks")]
    RequiredChecks(RequiredArgs),
    /// Verify a published crate against its approved SHA-256 checksum
    VerifyCrate {
        #[arg(long)]
        name: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        sha256: String,
    },
}

impl CheckCommand {
    pub(super) fn execute(self) -> Result<i32> {
        Ok(match self {
            Self::AttributionStatus(args) => args.execute(),
            Self::CheckReviews(args) => args.execute(),
            Self::CheckCanaries(args) => args.execute(),
            Self::CheckEgress(args) => args.execute(),
            Self::RequiredChecks(args) => args.execute(),
            Self::CommitMsg { message } => release_policy::commit_msg::run(&message, |name| {
                std::env::var_os(name).map(std::ffi::OsString::into_encoded_bytes)
            }),
            Self::VerifyCrate {
                name,
                version,
                sha256,
            } => {
                print(
                    &CratesIndex::crates_io().verify(&name, &version, &sha256)?,
                    false,
                );
                0
            }
        })
    }
}
