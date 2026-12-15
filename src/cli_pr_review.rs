// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};
use release_policy::common::print;
use release_policy::pr_review::capture::{CaptureOptions, run_capture};
use release_policy::pr_review::http::HttpClient;
use release_policy::pr_review::measurements::run_measurements;
use release_policy::pr_review::publish::{PublishOptions, run_fail, run_publish};
use release_policy::pr_review::scan::{SCANNER_TIMEOUT, scan_context, scan_context_with};
use release_policy::pr_review::{DEFAULT_BETTERLEAKS_CONFIG, ReviewError, require};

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
    /// Freeze immutable PR context, scan for secrets and optionally post pending status
    Capture(CaptureArgs),
    /// Validate complete independent reviews and publish advisory commit status
    Publish(PublishArgs),
    /// Publish execution-failure advisory status from captured PR identity
    Fail(FailArgs),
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

#[derive(Args)]
pub(super) struct CommonReviewArgs {
    /// Path to the pinned PR review policy JSON
    #[arg(long = "policy", required = true)]
    policy: PathBuf,
    /// Full 40-hex commit SHA of the policy pin
    #[arg(long = "policy-sha", required = true)]
    policy_sha: String,
    /// Path to the frozen snapshot JSON
    #[arg(long = "snapshot", default_value = "snapshot.json")]
    snapshot: PathBuf,
    /// Path to the validated review report JSON
    #[arg(long = "report", default_value = "review.json")]
    report: PathBuf,
    /// Target repository as OWNER/REPO (defaults to GITHUB_REPOSITORY)
    #[arg(long = "repo")]
    repo: Option<String>,
    /// Loopback API origin override for integration and differential parity tests
    #[arg(long = "api-base-url", hide = true)]
    api_base_url: Option<String>,
}

#[derive(Args)]
pub(super) struct CaptureArgs {
    #[command(flatten)]
    common: CommonReviewArgs,
    /// Explicit pull request number (otherwise resolved from GitHub event payload)
    #[arg(long = "pr", allow_hyphen_values = true)]
    pr: Option<i64>,
    /// Path or executable name of the pinned Betterleaks scanner
    #[arg(long = "betterleaks", default_value = "betterleaks")]
    betterleaks: String,
    /// Path to the pinned Gitleaks 8.30.1 rules TOML
    #[arg(long = "gitleaks-rules", default_value = "gitleaks-8.30.1.toml")]
    gitleaks_rules: PathBuf,
    /// Path to the Betterleaks rules configuration TOML
    #[arg(long = "betterleaks-config", default_value = DEFAULT_BETTERLEAKS_CONFIG)]
    betterleaks_config: PathBuf,
    /// Publish pending advisory status after persisting identity
    #[arg(long = "publish-pending")]
    publish_pending: bool,
    /// Rules SHA-256 override restricted to loopback --api-base-url tests
    #[arg(long = "gitleaks-rules-sha256", hide = true)]
    gitleaks_rules_sha256: Option<String>,
}

#[derive(Args)]
pub(super) struct PublishArgs {
    #[command(flatten)]
    common: CommonReviewArgs,
    /// Confirm upstream capture and review jobs succeeded
    #[arg(long = "jobs-ok")]
    jobs_ok: bool,
}

#[derive(Args)]
pub(super) struct FailArgs {
    #[command(flatten)]
    common: CommonReviewArgs,
}

fn build_client(api_base_url: Option<&str>) -> Result<HttpClient, ReviewError> {
    match api_base_url {
        Some(url) => HttpClient::loopback_github(url, Duration::from_secs(240)),
        None => Ok(HttpClient::production()),
    }
}

fn resolve_repo(flag: Option<String>) -> String {
    flag.unwrap_or_else(|| std::env::var("GITHUB_REPOSITORY").unwrap_or_default())
}

fn finish_core(result: Result<(), ReviewError>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(err) => {
            print(&format!("Independent PR review failed: {err}\n"), true);
            1
        }
    }
}

fn execute_capture(args: CaptureArgs) -> Result<(), ReviewError> {
    require(
        args.gitleaks_rules_sha256.is_none() || args.common.api_base_url.is_some(),
        "untrusted_api_origin",
    )?;
    let client = build_client(args.common.api_base_url.as_deref())?;
    let repo = resolve_repo(args.common.repo);
    let opts = CaptureOptions {
        policy_path: &args.common.policy,
        policy_sha: &args.common.policy_sha,
        snapshot_path: &args.common.snapshot,
        repo: &repo,
        pr: args.pr,
        betterleaks: &args.betterleaks,
        gitleaks_rules: &args.gitleaks_rules,
        betterleaks_config: &args.betterleaks_config,
        publish_pending: args.publish_pending,
    };
    let rules_override = args.gitleaks_rules_sha256.as_deref();
    let mut fetch = |path: &str| client.github(path, None);
    let mut post = |path: &str, payload: &serde_json::Value| client.github(path, Some(payload));
    let mut scan =
        |snap: &serde_json::Value, exe: &str, rules: &std::path::Path, cfg: &std::path::Path| {
            match rules_override {
                Some(sha) => scan_context_with(snap, exe, rules, cfg, sha, SCANNER_TIMEOUT),
                None => scan_context(snap, exe, rules, cfg),
            }
        };
    run_capture(&opts, &mut fetch, &mut post, &mut scan)
}

fn execute_publish(args: PublishArgs) -> Result<(), ReviewError> {
    let client = build_client(args.common.api_base_url.as_deref())?;
    let opts = PublishOptions {
        policy_path: &args.common.policy,
        policy_sha: &args.common.policy_sha,
        snapshot_path: &args.common.snapshot,
        report_path: &args.common.report,
        jobs_ok: args.jobs_ok,
    };
    let mut fetch = |path: &str| client.github(path, None);
    let mut post = |path: &str, payload: &serde_json::Value| client.github(path, Some(payload));
    run_publish(&opts, &mut fetch, &mut post)
}

fn execute_fail(args: FailArgs) -> Result<(), ReviewError> {
    let client = build_client(args.common.api_base_url.as_deref())?;
    let repo = resolve_repo(args.common.repo);
    let mut post = |path: &str, payload: &serde_json::Value| client.github(path, Some(payload));
    run_fail(&args.common.policy, &args.common.snapshot, &repo, &mut post)
}

impl PrReviewCommand {
    pub(super) fn execute(self) -> i32 {
        let PrReviewCommand::PrReview { command } = self;
        match command {
            PrReviewSubcommand::Measurements(args) => {
                match run_measurements(&args.journals, &args.output) {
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
                }
            }
            PrReviewSubcommand::Capture(args) => finish_core(execute_capture(args)),
            PrReviewSubcommand::Publish(args) => finish_core(execute_publish(args)),
            PrReviewSubcommand::Fail(args) => finish_core(execute_fail(args)),
        }
    }
}
