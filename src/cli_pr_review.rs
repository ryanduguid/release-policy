// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use clap::{Args, Subcommand};
use release_policy::common::print;
use release_policy::pr_review::measurements::run_measurements;

#[derive(Subcommand)]
pub(super) enum PrReviewCommand {
    /// PR review policy tooling
    #[command(name = "pr-review", alias = "pr_review")]
    PrReview {
        #[command(subcommand)]
        command: PrReviewSubcommand,
    },
}

#[derive(Subcommand)]
pub(super) enum PrReviewSubcommand {
    /// Summarise explicitly selected sanitised receipts without source or model calls
    Measurements(MeasurementsArgs),
}

#[derive(Args)]
pub(super) struct MeasurementsArgs {
    /// One final sanitised receipt per immutable local attempt identity
    #[arg(
        long = "journal",
        action = clap::ArgAction::Append,
        required = true,
        value_name = "ATTEMPT=PATH"
    )]
    journals: Vec<String>,
    /// Output path for the operational receipt summary
    #[arg(long = "output", required = true)]
    output: PathBuf,
}

impl PrReviewCommand {
    pub(super) fn execute(self) -> i32 {
        match self {
            PrReviewCommand::PrReview {
                command: PrReviewSubcommand::Measurements(args),
            } => match run_measurements(&args.journals, &args.output) {
                Ok(()) => {
                    print(
                        "Operational receipt summary saved; human accuracy is unmeasured\n",
                        false,
                    );
                    0
                }
                Err(_) => {
                    print(
                        "Measurement stopped; invalid or conflicting evidence\n",
                        true,
                    );
                    1
                }
            },
        }
    }
}
