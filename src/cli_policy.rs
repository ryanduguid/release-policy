// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use clap::Subcommand;
use release_policy::{Result, common::print, verify_crate::CratesIndex};
use std::path::PathBuf;

use super::cli_checks::{
    AttributionArgs, CanariesArgs, DocsPolicyArgs, EgressArgs, RequiredArgs, ReviewsArgs,
};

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
    /// Check repository documentation compliance against a docs-standard configuration
    #[command(name = "check-docs-policy", alias = "check_docs_policy")]
    CheckDocsPolicy(DocsPolicyArgs),
    /// Check a consumer's review index, verdict files and known-unknowns register
    #[command(name = "check-reviews", alias = "check_reviews")]
    CheckReviews(ReviewsArgs),
    /// Validate release-family canary pins and live successful-run evidence
    #[command(name = "check-canaries", alias = "check_canaries")]
    CheckCanaries(CanariesArgs),
    /// Check a publication candidate for content that must not leave private hands
    #[command(name = "check-egress", alias = "check_egress")]
    CheckEgress(EgressArgs),
    /// Check llms.txt in this checkout: its layout, links and named paths, and optionally pinned facts
    #[command(name = "check-llms")]
    CheckLlms(super::cli_llms::LlmsArgs),
    /// Require the consumer's mandatory checks to have succeeded for the exact release commit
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
        self.execute_with_verifier(|name, version, sha256| {
            CratesIndex::crates_io().verify(name, version, sha256)
        })
    }

    fn execute_with_verifier(
        self,
        verify: impl FnOnce(&str, &str, &str) -> Result<String>,
    ) -> Result<i32> {
        Ok(match self {
            Self::AttributionStatus(args) => args.execute(),
            Self::CheckDocsPolicy(args) => args.execute(),
            Self::CheckReviews(args) => args.execute(),
            Self::CheckCanaries(args) => args.execute(),
            Self::CheckEgress(args) => args.execute(),
            Self::CheckLlms(args) => args.execute(std::path::Path::new(".")),
            Self::RequiredChecks(args) => args.execute(),
            Self::CommitMsg { message } => release_policy::commit_msg::run(&message, |name| {
                std::env::var_os(name).map(std::ffi::OsString::into_encoded_bytes)
            }),
            Self::VerifyCrate {
                name,
                version,
                sha256,
            } => {
                print(&verify(&name, &version, &sha256)?, false);
                0
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_llms_passes_this_repository() {
        use clap::{FromArgMatches, Subcommand};
        let command = CheckCommand::augment_subcommands(clap::Command::new("release-policy"));
        let matches = command.get_matches_from([
            "release-policy",
            "check-llms",
            "--repository",
            "ryanduguid/release-policy",
        ]);
        let status = CheckCommand::from_arg_matches(&matches)
            .unwrap()
            .execute()
            .unwrap();
        assert_eq!(status, 0);
    }

    #[test]
    fn crate_verification_returns_success_after_the_verifier_accepts() {
        let digest = "a".repeat(64);
        let command = CheckCommand::VerifyCrate {
            name: "my-crate".into(),
            version: "1.2.3".into(),
            sha256: digest.clone(),
        };
        let status = command
            .execute_with_verifier(|name, version, sha256| {
                assert_eq!(
                    (name, version, sha256),
                    ("my-crate", "1.2.3", digest.as_str())
                );
                Ok("Verified my-crate 1.2.3 in the crates.io index\n".into())
            })
            .unwrap();
        assert_eq!(status, 0);
    }
}
