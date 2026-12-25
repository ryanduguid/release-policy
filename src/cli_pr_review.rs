// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use release_policy::common::print;
use release_policy::pr_review::benchmark::{
    BenchmarkHooks, BenchmarkOptions, benchmark_python_on_path, review_snapshot_python,
    run_benchmark_with, save_manifest,
};
use release_policy::pr_review::capture::{CaptureOptions, run_capture_parallel};
use release_policy::pr_review::http::HttpClient;
use release_policy::pr_review::measurements::run_measurements;
use release_policy::pr_review::public::{
    self, PublicCliOptions, PublicCommandKind, anonymous, run_public_parallel,
};
use release_policy::pr_review::publish::{PublishOptions, run_fail, run_publish, write_report};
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
    /// Capture and report Ryan's public PRs without authenticated GitHub requests
    Public {
        #[command(subcommand)]
        command: PublicSubcommand,
    },
    /// Prepare public benchmark snapshots, or run the approved pair for human adjudication
    Benchmark(BenchmarkArgs),
}

#[derive(Subcommand)]
pub(super) enum PublicSubcommand {
    /// Validate owner dispatch, mode, policy and public PR URL before source access
    Gate(PublicArgs),
    /// Capture and scan public PR source without a GitHub token
    Capture(PublicArgs),
    /// Verify live identity and render the public review summary
    Summary(PublicArgs),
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
pub(super) struct ScannerArgs {
    /// Path or executable name of the pinned Betterleaks scanner
    #[arg(long = "betterleaks", default_value = "betterleaks")]
    betterleaks: String,
    /// Path to the pinned Gitleaks 8.30.1 rules TOML
    #[arg(long = "gitleaks-rules", default_value = "gitleaks-8.30.1.toml")]
    gitleaks_rules: PathBuf,
    /// Path to the Betterleaks rules configuration TOML
    #[arg(long = "betterleaks-config", default_value = DEFAULT_BETTERLEAKS_CONFIG)]
    betterleaks_config: PathBuf,
    /// Rules SHA-256 override restricted to loopback --api-base-url tests
    #[arg(long = "gitleaks-rules-sha256", hide = true)]
    gitleaks_rules_sha256: Option<String>,
}

#[derive(Args)]
pub(super) struct CaptureArgs {
    #[command(flatten)]
    common: CommonReviewArgs,
    /// Explicit pull request number (otherwise resolved from GitHub event payload)
    #[arg(long = "pr", allow_hyphen_values = true)]
    pr: Option<i64>,
    #[command(flatten)]
    scanner: ScannerArgs,
    /// Publish pending advisory status after persisting identity
    #[arg(long = "publish-pending")]
    publish_pending: bool,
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

#[derive(Args)]
pub(super) struct PublicArgs {
    /// Central public review mode identifier
    #[arg(long = "mode", default_value = public::MODE)]
    mode: String,
    /// Public github.com pull request URL
    #[arg(long = "url", default_value = "")]
    url: String,
    /// Path to the pinned PR review policy JSON
    #[arg(long = "policy", required = true)]
    policy: PathBuf,
    /// Full 40-hex commit SHA of the policy pin
    #[arg(long = "policy-sha", required = true)]
    policy_sha: String,
    /// Path to the frozen snapshot JSON
    #[arg(long = "snapshot", default_value = "evidence/snapshot.json")]
    snapshot: PathBuf,
    /// Path to the validated review report JSON
    #[arg(long = "report", default_value = "evidence/review.json")]
    report: PathBuf,
    #[command(flatten)]
    scanner: ScannerArgs,
    /// Loopback API origin override for integration and differential parity tests
    #[arg(long = "api-base-url", hide = true)]
    api_base_url: Option<String>,
}

#[derive(Args)]
pub(super) struct BenchmarkArgs {
    /// Path to the benchmark cases JSON manifest
    #[arg(long = "cases", required = true)]
    cases: PathBuf,
    /// Path to the pinned PR review policy JSON
    #[arg(long = "policy", required = true)]
    policy: PathBuf,
    /// Full 40-hex commit SHA of the policy pin
    #[arg(long = "policy-sha", required = true)]
    policy_sha: String,
    /// Output directory for benchmark manifest, snapshots and optional reports
    #[arg(long = "output", required = true)]
    output: PathBuf,
    /// Maximum number of cases to process from --offset
    #[arg(long = "limit", default_value_t = 10, allow_hyphen_values = true)]
    limit: i64,
    /// Zero-based starting offset into the cases manifest
    #[arg(long = "offset", default_value_t = 0, allow_hyphen_values = true)]
    offset: i64,
    #[command(flatten)]
    scanner: ScannerArgs,
    /// Directory containing pr_review_runtime.py, pr_review_agent.py and pr_review_receipts.py
    #[arg(long = "scripts-dir", default_value = "scripts")]
    scripts_dir: PathBuf,
    /// Make paid calls under the trusted spending policy
    #[arg(long = "run")]
    run: bool,
    /// Loopback API origin override for integration and differential parity tests
    #[arg(long = "api-base-url", hide = true)]
    api_base_url: Option<String>,
}

fn build_client(api_base_url: Option<&str>) -> Result<HttpClient, ReviewError> {
    match api_base_url {
        Some(url) => HttpClient::loopback_github(url, Duration::from_secs(240)),
        None => Ok(HttpClient::production()),
    }
}

fn check_rules_override(
    rules_sha256: Option<&str>,
    api_base_url: Option<&str>,
) -> Result<(), ReviewError> {
    require(
        rules_sha256.is_none() || api_base_url.is_some(),
        "untrusted_api_origin",
    )
}

fn run_scan(
    rules_override: Option<&str>,
    snap: &serde_json::Value,
    exe: &str,
    rules: &Path,
    cfg: &Path,
) -> Result<(), ReviewError> {
    match rules_override {
        Some(sha) => scan_context_with(snap, exe, rules, cfg, sha, SCANNER_TIMEOUT),
        None => scan_context(snap, exe, rules, cfg),
    }
}

fn resolve_repo(flag: Option<String>) -> String {
    flag.unwrap_or_else(|| std::env::var("GITHUB_REPOSITORY").unwrap_or_default())
}

fn finish_with_prefix(prefix: &str, result: Result<(), ReviewError>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(err) => {
            print(&format!("{prefix}: {err}\n"), true);
            1
        }
    }
}

fn finish_benchmark(result: Result<usize, ReviewError>) -> i32 {
    match result {
        Ok(count) => {
            print(
                &format!("Prepared {count} cases; human adjudication pending\n"),
                false,
            );
            0
        }
        Err(_) => {
            print(
                "Benchmark stopped; incomplete cases cannot count as passed\n",
                true,
            );
            1
        }
    }
}

fn execute_capture(args: CaptureArgs) -> Result<(), ReviewError> {
    check_rules_override(
        args.scanner.gitleaks_rules_sha256.as_deref(),
        args.common.api_base_url.as_deref(),
    )?;
    let client = build_client(args.common.api_base_url.as_deref())?;
    let repo = resolve_repo(args.common.repo);
    let opts = CaptureOptions {
        policy_path: &args.common.policy,
        policy_sha: &args.common.policy_sha,
        snapshot_path: &args.common.snapshot,
        repo: &repo,
        pr: args.pr,
        betterleaks: &args.scanner.betterleaks,
        gitleaks_rules: &args.scanner.gitleaks_rules,
        betterleaks_config: &args.scanner.betterleaks_config,
        publish_pending: args.publish_pending,
    };
    let rules_override = args.scanner.gitleaks_rules_sha256.as_deref();
    let fetch = |path: &str| client.github(path, None);
    let mut post = |path: &str, payload: &serde_json::Value| client.github(path, Some(payload));
    let mut scan = |snap: &serde_json::Value, exe: &str, rules: &Path, cfg: &Path| {
        run_scan(rules_override, snap, exe, rules, cfg)
    };
    run_capture_parallel(&opts, &fetch, &mut post, &mut scan)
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

fn execute_public(command: PublicSubcommand) -> Result<(), ReviewError> {
    let (kind, args) = match command {
        PublicSubcommand::Gate(a) => (PublicCommandKind::Gate, a),
        PublicSubcommand::Capture(a) => (PublicCommandKind::Capture, a),
        PublicSubcommand::Summary(a) => (PublicCommandKind::Summary, a),
    };
    check_rules_override(
        args.scanner.gitleaks_rules_sha256.as_deref(),
        args.api_base_url.as_deref(),
    )?;
    let client = build_client(args.api_base_url.as_deref())?;
    let opts = PublicCliOptions {
        command: kind,
        mode: &args.mode,
        url: &args.url,
        policy_path: &args.policy,
        policy_sha: &args.policy_sha,
        snapshot_path: &args.snapshot,
        report_path: &args.report,
        betterleaks: &args.scanner.betterleaks,
        gitleaks_rules: &args.scanner.gitleaks_rules,
        betterleaks_config: &args.scanner.betterleaks_config,
    };
    let rules_override = args.scanner.gitleaks_rules_sha256.as_deref();
    let fetch = |path: &str| anonymous(&client, path);
    let mut scan = |snap: &serde_json::Value, exe: &str, rules: &Path, cfg: &Path| {
        run_scan(rules_override, snap, exe, rules, cfg)
    };
    run_public_parallel(&opts, &fetch, &mut scan)
}

fn execute_benchmark(args: BenchmarkArgs) -> Result<usize, ReviewError> {
    check_rules_override(
        args.scanner.gitleaks_rules_sha256.as_deref(),
        args.api_base_url.as_deref(),
    )?;
    let client = build_client(args.api_base_url.as_deref())?;
    let python = benchmark_python_on_path();
    let opts = BenchmarkOptions {
        cases_path: &args.cases,
        policy_path: &args.policy,
        policy_sha: &args.policy_sha,
        output: &args.output,
        limit: args.limit,
        offset: args.offset,
        betterleaks: &args.scanner.betterleaks,
        gitleaks_rules: &args.scanner.gitleaks_rules,
        betterleaks_config: &args.scanner.betterleaks_config,
        scripts_dir: &args.scripts_dir,
        run: args.run,
    };
    let rules_override = args.scanner.gitleaks_rules_sha256.as_deref();
    let mut fetch = |path: &str| client.github(path, None);
    let mut scan = |snap: &serde_json::Value, exe: &str, rules: &Path, cfg: &Path| {
        run_scan(rules_override, snap, exe, rules, cfg)
    };
    let mut review = |snap: &serde_json::Value, policy: &serde_json::Value, receipt: &Path| {
        review_snapshot_python(&python, &args.scripts_dir, snap, policy, receipt)
    };
    let mut write_rep = write_report;
    let mut save = save_manifest;
    let mut hooks = BenchmarkHooks {
        fetch: &mut fetch,
        scan: &mut scan,
        review: &mut review,
        write_report: &mut write_rep,
        save_manifest: &mut save,
    };
    run_benchmark_with(&opts, &mut hooks)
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
            PrReviewSubcommand::Capture(a) => {
                finish_with_prefix("Independent PR review failed", execute_capture(a))
            }
            PrReviewSubcommand::Publish(a) => {
                finish_with_prefix("Independent PR review failed", execute_publish(a))
            }
            PrReviewSubcommand::Fail(a) => {
                finish_with_prefix("Independent PR review failed", execute_fail(a))
            }
            PrReviewSubcommand::Public { command } => {
                finish_with_prefix("Public PR review failed", execute_public(command))
            }
            PrReviewSubcommand::Benchmark(a) => finish_benchmark(execute_benchmark(a)),
        }
    }
}
