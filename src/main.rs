// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use clap::{Args, Parser, Subcommand};
use release_policy::binary_release::confined_path;
use release_policy::{
    Result, binary_release, check_gates, common::*, pin_families, release::*, repin_issue,
    verify_pypi, verify_skills,
};
use std::path::PathBuf;
mod cli_checks;

#[derive(Parser)]
#[command(version, about = "Release and review policy tooling")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Bind attribution statuses to one current PR snapshot and completed scan (scripts/attribution_status.py)
    #[command(name = "attribution-status", alias = "attribution_status")]
    AttributionStatus(cli_checks::AttributionArgs),
    /// Refuse AI authorship credit in a commit message: the commit-msg hook's check (.githooks/commit-msg)
    #[command(name = "commit-msg", alias = "commit_msg")]
    CommitMsg {
        /// The message file Git passes to the hook
        message: PathBuf,
    },
    /// Check a consumer's review index, verdict files and known-unknowns register (scripts/check_reviews.py)
    #[command(name = "check-reviews", alias = "check_reviews")]
    CheckReviews(cli_checks::ReviewsArgs),
    /// Validate release-family canary pins and live successful-run evidence (scripts/check_canaries.py)
    #[command(name = "check-canaries", alias = "check_canaries")]
    CheckCanaries(cli_checks::CanariesArgs),
    /// Check a publication candidate for content that must not leave private hands (scripts/check_egress.py)
    #[command(name = "check-egress", alias = "check_egress")]
    CheckEgress(cli_checks::EgressArgs),
    /// Require the consumer's mandatory checks to have succeeded for the exact release commit (scripts/required_checks.py)
    #[command(name = "required-checks", alias = "required_checks")]
    RequiredChecks(cli_checks::RequiredArgs),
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
    /// Closed metadata parsing and exact candidate inventory for Python releases (scripts/python_release.py)
    #[command(name = "python-release", alias = "python_release")]
    PythonRelease {
        #[command(subcommand)]
        command: Release,
    },
    /// Guard and verify skill releases (scripts/verify_skills.py)
    #[command(name = "verify-skills", alias = "verify_skills")]
    VerifySkills {
        #[command(subcommand)]
        command: Skills,
    },
    /// Name the pin families a release-policy change moves, so consumers re-pin only those (scripts/pin_families.py)
    #[command(
        name = "pin-families",
        alias = "pin_families",
        disable_help_flag = true
    )]
    PinFamilies {
        #[arg(num_args=0.., allow_hyphen_values=true)]
        revisions: Vec<String>,
    },
    /// Write .github/workflows/release.yml for this repository, pinned to a released policy commit
    Init {
        /// The release family; detected from pyproject.toml, Cargo.toml or VERSION when left out
        #[arg(long, value_parser=["python","binary","archive"])]
        family: Option<String>,
        /// A check that must pass on main before a release, as "<workflow path>: <job name>"; repeat for each
        #[arg(long = "required-check", required = true)]
        required_checks: Vec<String>,
        /// The release assets' stem (binary and archive families)
        #[arg(long)]
        artifact_stem: Option<String>,
        /// The Python file holding `__version__`, for a dynamic version
        #[arg(long)]
        version_file: Option<String>,
        /// Replace an existing release.yml
        #[arg(long)]
        force: bool,
    },
    /// File or update an issue to repin the attribution action when main moves on (scripts/repin_issue.py)
    #[command(name = "repin-issue", alias = "repin_issue")]
    RepinIssue {
        #[command(subcommand)]
        command: RepinIssueCommand,
    },
    /// Package, check and validate the per-target archives of a Rust binary release (scripts/binary_release.py)
    #[command(name = "binary-release", alias = "binary_release")]
    BinaryRelease {
        #[command(subcommand)]
        command: BinaryReleaseCommand,
    },
    /// Read a publication back from PyPI and compare it with the files that were built (scripts/verify_pypi.py)
    #[command(name = "verify-pypi", alias = "verify_pypi")]
    VerifyPypi(VerifyPypiArgs),
    /// Check an aggregate gate job's needs, their results and removed jobs (.github/ci/check_gates.py)
    #[command(name = "check-gates", alias = "check_gates", disable_help_flag = true)]
    CheckGates {
        /// WORKFLOW GATE [--exempt JOB ...] [--no-results], read as the script read them
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Args)]
struct VerifyPypiArgs {
    #[arg(long)]
    project: String,
    #[arg(long)]
    version: String,
    #[arg(long)]
    repository: String,
    #[arg(long)]
    commit: String,
    #[arg(long)]
    workflow: String,
    #[arg(long = "file", action = clap::ArgAction::Append, required = true)]
    files: Vec<String>,
    #[arg(long, hide = true)]
    base_url: Option<String>,
    #[arg(long, hide = true)]
    attempts: Option<usize>,
    #[arg(long, hide = true)]
    delay_ms: Option<u64>,
    #[arg(long, hide = true)]
    ca_cert: Option<PathBuf>,
}

#[derive(Args)]
struct BinaryPackageArgs {
    #[arg(long)]
    binary: String,
    #[arg(long)]
    target: String,
    #[arg(long)]
    stem: String,
    #[arg(long)]
    version: String,
    #[arg(long, allow_hyphen_values = true)]
    epoch: String,
    #[arg(long)]
    executables: String,
    #[arg(long)]
    source: String,
    #[arg(long)]
    root: String,
    #[arg(long)]
    output_dir: String,
    #[arg(long, default_value = "")]
    data_files: String,
}

#[derive(Args)]
struct BinaryReceiveArgs {
    #[arg(long)]
    stem: String,
    #[arg(long)]
    version: String,
    #[arg(long)]
    binary: String,
    #[arg(long)]
    target: String,
    #[arg(long)]
    incoming: String,
    #[arg(long)]
    dist: String,
    #[arg(long)]
    extract_dir: String,
    #[arg(long)]
    source: String,
    #[arg(long)]
    root: String,
    #[arg(long, default_value = "")]
    data_files: String,
}

#[derive(Args)]
struct BinaryCargoPackageArgs {
    #[arg(long)]
    version: String,
    #[arg(long)]
    binary: String,
    #[arg(long)]
    manifest: String,
}

#[derive(Args)]
struct BinaryToolchainArgs {
    #[arg(long)]
    source: String,
    #[arg(long)]
    root: String,
}

#[derive(Args)]
struct BinaryVerifyArgs {
    #[arg(long)]
    binary: String,
    #[arg(long)]
    target: String,
    #[arg(long)]
    archive: String,
    #[arg(long)]
    extract_dir: Option<String>,
    #[arg(long, default_value = "")]
    data_files: String,
}

#[derive(Args)]
struct BinarySmokeArgs {
    #[arg(long)]
    version: String,
    #[arg(long)]
    executable: String,
}

#[derive(Args)]
struct BinaryLinkageArgs {
    #[arg(long)]
    target: String,
    #[arg(long)]
    readobj_output: String,
}

#[derive(Args)]
struct BinaryMachoLinkageArgs {
    #[arg(long)]
    target: String,
    #[arg(long)]
    executable: String,
}

#[derive(Args)]
struct BinarySbomListsArgs {
    #[arg(long)]
    package: String,
    #[arg(long)]
    sbom: String,
}

#[derive(Args)]
struct BinaryDigestsArgs {
    #[arg(long)]
    stem: String,
    #[arg(long)]
    version: String,
    #[arg(long)]
    dist: String,
}

#[derive(Args)]
struct BinaryAssetsArgs {
    #[arg(long)]
    stem: String,
    #[arg(long)]
    version: String,
}

#[derive(Args)]
struct BinaryAcceptArgs {
    #[arg(long)]
    stem: String,
    #[arg(long)]
    version: String,
    #[arg(long)]
    incoming: String,
    #[arg(long)]
    dist: String,
    #[arg(long = "digest", action = clap::ArgAction::Append, required = true)]
    digest: Vec<String>,
}

#[derive(Subcommand)]
enum BinaryReleaseCommand {
    CargoPackage(BinaryCargoPackageArgs),
    Toolchain(BinaryToolchainArgs),
    Package(BinaryPackageArgs),
    Verify(BinaryVerifyArgs),
    Receive(BinaryReceiveArgs),
    Smoke(BinarySmokeArgs),
    Linkage(BinaryLinkageArgs),
    MachoLinkage(BinaryMachoLinkageArgs),
    SbomLists(BinarySbomListsArgs),
    Digests(BinaryDigestsArgs),
    Assets(BinaryAssetsArgs),
    Accept(BinaryAcceptArgs),
}

#[derive(Subcommand)]
enum RepinIssueCommand {
    Prepare {
        #[arg(long)]
        target: String,
        #[arg(long)]
        patch: PathBuf,
    },
    Publish {
        #[arg(long)]
        repository: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        patch: PathBuf,
        #[arg(long)]
        current: String,
    },
}

#[derive(Subcommand)]
enum Release {
    Tag {
        #[arg(long, allow_hyphen_values = true)]
        tag: String,
        #[arg(long)]
        tag_prefix: String,
        #[arg(long, default_value="json", value_parser=["json","lines"])]
        format: String,
    },
    ValidateInputs {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        source_directory: String,
        #[arg(long)]
        tag_prefix: String,
        #[arg(long, default_value="json", value_parser=["json","lines"])]
        format: String,
    },
    Metadata {
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long, value_parser=["pyproject","python-literal"])]
        version_parser: String,
        #[arg(long)]
        version_file: String,
        #[arg(long, default_value="json", value_parser=["json","lines"])]
        format: String,
    },
    CreateCandidate(CandidateArgs),
    VerifyCandidate(CandidateArgs),
}

#[derive(Args)]
struct CandidateArgs {
    #[arg(long)]
    directory: PathBuf,
    #[arg(long)]
    stem: String,
    #[arg(long)]
    version: String,
    #[arg(long)]
    tag: String,
    #[arg(long)]
    repository: String,
    #[arg(long)]
    commit: String,
    #[arg(long)]
    policy_sha: String,
    #[arg(long, value_parser = cli_checks::py_int, allow_hyphen_values = true)]
    run_id: num_bigint::BigInt,
    #[arg(long, value_parser = cli_checks::py_int, allow_hyphen_values = true)]
    run_attempt: num_bigint::BigInt,
}
impl CandidateArgs {
    fn context(&self) -> CandidateContext {
        CandidateContext {
            stem: self.stem.clone(),
            version: self.version.clone(),
            tag: self.tag.clone(),
            repository: self.repository.clone(),
            commit: self.commit.clone(),
            policy_sha: self.policy_sha.clone(),
            run_id: self.run_id.clone(),
            run_attempt: self.run_attempt.clone(),
        }
    }
}

#[derive(Subcommand)]
enum Skills {
    GuardRelease {
        #[arg(long)]
        mode: String,
        #[arg(long)]
        tag: String,
    },
    Verify {
        #[arg(long)]
        mode: String,
        #[arg(long, default_value = "VERSION")]
        version_file: String,
    },
}

fn output(value: &serde_json::Value, lines: &[&str], format: &str) {
    let text = if format == "lines" {
        lines.join("\n")
    } else {
        dumps(value, false, true, true, false)
    };
    print(&format!("{text}\n"), false);
}

fn execute(cli: Cli) -> Result<i32> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    match cli.command {
        Command::AttributionStatus(args) => return Ok(args.execute()),
        Command::CheckReviews(args) => return Ok(args.execute()),
        Command::CheckCanaries(args) => return Ok(args.execute()),
        Command::CheckEgress(args) => return Ok(args.execute()),
        Command::RequiredChecks(args) => return Ok(args.execute()),
        Command::BuildReleaseArchives {
            commit,
            prefix,
            source_directory,
            output_base,
        } => {
            release_policy::archives::build_release_archives(
                &cwd,
                &commit,
                &prefix,
                &output_base,
                &source_directory,
            )?;
        }
        Command::PythonRelease { command } => run_python_release(command)?,
        Command::VerifySkills { command } => return Ok(run_verify_skills(&cwd, command)),
        Command::Init {
            family,
            required_checks,
            artifact_stem,
            version_file,
            force,
        } => print(
            &release_policy::init::init(
                &cwd,
                &release_policy::init::Options {
                    family,
                    required_checks,
                    artifact_stem,
                    version_file,
                    force,
                },
            )?,
            false,
        ),
        Command::PinFamilies { revisions } => return Ok(run_pin_families(&cwd, &revisions)),
        Command::RepinIssue { command } => return run_repin_issue(&cwd, command),
        Command::BinaryRelease { command } => return Ok(exec_binary_release(command)),
        Command::VerifyPypi(args) => return Ok(run_verify_pypi(args)),
        Command::CommitMsg { message } => {
            return Ok(release_policy::commit_msg::run(&message, |name| {
                std::env::var_os(name).map(std::ffi::OsString::into_encoded_bytes)
            }));
        }
        Command::CheckGates { args } => return Ok(run_check_gates(&args)),
    }
    Ok(0)
}

fn run_python_release(command: Release) -> Result<()> {
    match command {
        Release::Tag {
            tag,
            tag_prefix,
            format,
        } => {
            let t = parse_release_tag(&tag, &tag_prefix)?;
            output(
                &serde_json::json!({"artifact_tag":t.artifact_tag,"full_tag":t.full_tag,"tag_prefix":t.tag_prefix,"version":t.version,"version_tag":t.version_tag}),
                &[&t.version, &t.version_tag, &t.full_tag, &t.artifact_tag],
                &format,
            );
        }
        Release::ValidateInputs {
            root,
            source_directory,
            tag_prefix,
            format,
        } => {
            let directory = validate_source_directory(&root, &source_directory)?;
            validate_tag_prefix(&tag_prefix)?;
            output(
                &serde_json::json!({"source_directory":directory,"tag_prefix":tag_prefix}),
                &[&directory, &tag_prefix],
                &format,
            );
        }
        Release::Metadata {
            root,
            version_parser,
            version_file,
            format,
        } => {
            let v = derive_metadata(&root, &version_parser, &version_file)?;
            output(
                &v,
                &[v["stem"].as_str().unwrap(), v["version"].as_str().unwrap()],
                &format,
            );
        }
        Release::CreateCandidate(a) => {
            write_candidate_inventory(&a.directory, &a.context())?;
        }
        Release::VerifyCandidate(a) => {
            verify_candidate_inventory(&a.directory, &a.context())?;
        }
    }
    Ok(())
}

fn run_verify_skills(cwd: &std::path::Path, command: Skills) -> i32 {
    let result = match command {
        Skills::GuardRelease { mode, tag } => verify_skills::guard_skill_release(&mode, &tag),
        Skills::Verify { mode, version_file } => verify_skills::verify_with(
            cwd,
            &mode,
            &version_file,
            &verify_skills::python_on_path(),
            |args, root| {
                let status = std::process::Command::new(&args[0])
                    .args(&args[1..])
                    .current_dir(root)
                    .status()
                    .map_err(|e| e.to_string())?;
                if !status.success() {
                    let command = args
                        .iter()
                        .map(|a| release_policy::py::repr_str(a))
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(format!(
                        "Command '({command})' returned non-zero exit status {}.",
                        status.code().unwrap_or(1)
                    ));
                }
                Ok(())
            },
        ),
    };
    if let Err(e) = result {
        print(&format!("verify_skills: {e}\n"), true);
        return 1;
    }
    0
}

fn run_pin_families(cwd: &std::path::Path, revisions: &[String]) -> i32 {
    if revisions.len() != 2 {
        print(&format!("{}\n", pin_families::USAGE), true);
        return 2;
    }
    match pin_families::changed(&revisions[0], &revisions[1], cwd) {
        Ok(families) => {
            print(&pin_families::report(&families), false);
            0
        }
        Err(e) => {
            print(&format!("pin_families: {e}\n"), true);
            1
        }
    }
}

fn run_repin_issue(cwd: &std::path::Path, command: RepinIssueCommand) -> Result<i32> {
    match command {
        RepinIssueCommand::Prepare { target, patch } => {
            match repin_issue::prepare(cwd, &target, &patch)? {
                None => print("attribution pin is current\n", false),
                Some(stale) => {
                    let disp = release_policy::py::PyPath::new(&patch.to_string_lossy());
                    print(
                        &format!("attribution pin {stale} is stale; wrote {disp}\n"),
                        false,
                    );
                }
            }
        }
        RepinIssueCommand::Publish {
            repository,
            target,
            patch,
            current,
        } => {
            if !repin_issue::unchanged_since(cwd, &target, &current)? {
                print(
                    &format!(
                        "main no longer descends from {target} with the same action and workflow; rerun this workflow to repin to main\n"
                    ),
                    true,
                );
                return Ok(1);
            }
            let patch_bytes = read_bytes(&patch)?;
            let patch_text =
                release_policy::py::decode_utf8(&patch_bytes).map_err(|e| e.to_string())?;
            let summary = repin_issue::publish(
                &repository,
                &target,
                &patch_text,
                &mut repin_issue::system_gh,
            )?;
            print(&format!("{summary}\n"), false);
        }
    }
    Ok(0)
}

fn build_verify_pypi_config(args: &VerifyPypiArgs) -> Result<verify_pypi::Config> {
    let mut config = verify_pypi::Config::default();
    if let Some(url) = &args.base_url {
        if !full(r"https?://127\.0\.0\.1:[0-9]{1,5}", url) {
            return Err("--base-url is restricted to loopback addresses".into());
        }
        config.base_url = url.clone();
    }
    if let Some(n) = args.attempts {
        config.attempts = n;
    }
    if let Some(ms) = args.delay_ms {
        config.delay = std::time::Duration::from_millis(ms);
    }
    if let Some(cert_path) = &args.ca_cert {
        if !config.base_url.starts_with("https://127.0.0.1:") {
            return Err("--ca-cert requires a loopback https://127.0.0.1:<port> --base-url".into());
        }
        config.root_ca_pem = Some(read_bytes(cert_path)?);
    }
    Ok(config)
}

fn run_verify_pypi(args: VerifyPypiArgs) -> i32 {
    let result = (|| -> Result<String> {
        let config = build_verify_pypi_config(&args)?;
        let py_files: Vec<release_policy::py::PyPath> = args
            .files
            .iter()
            .map(|s| release_policy::py::PyPath::new(s))
            .collect();
        verify_pypi::verify_publication(
            &args.project,
            &args.version,
            &py_files,
            &args.repository,
            &args.commit,
            &args.workflow,
            &config,
        )
    })();
    match result {
        Ok(line) => {
            print(&format!("{line}\n"), false);
            0
        }
        Err(e) => {
            print(&format!("verify_pypi: {e}\n"), true);
            1
        }
    }
}

fn exec_binary_release(command: BinaryReleaseCommand) -> i32 {
    match run_binary_release(command) {
        Ok(out) => {
            print(&format!("{out}\n"), false);
            0
        }
        Err(e) => {
            print(&format!("binary_release: {e}\n"), true);
            1
        }
    }
}

fn run_binary_package(a: BinaryPackageArgs) -> Result<String> {
    if a.epoch.is_empty() || !a.epoch.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "epoch is not a Unix time: {}",
            release_policy::py::repr_str(&a.epoch)
        ));
    }
    let epoch: u64 = a.epoch.parse().map_err(|_| {
        format!(
            "epoch is not a Unix time: {}",
            release_policy::py::repr_str(&a.epoch)
        )
    })?;
    let path = binary_release::package(
        &confined_path(&a.executables)?,
        &a.binary,
        &a.target,
        &a.stem,
        &a.version,
        &confined_path(&a.source)?,
        &confined_path(&a.root)?,
        epoch,
        &confined_path(&a.output_dir)?,
        &a.data_files,
    )?;
    Ok(path.to_string_lossy().into_owned())
}

fn run_binary_receive(a: BinaryReceiveArgs) -> Result<String> {
    let path = binary_release::receive(
        &confined_path(&a.incoming)?,
        &a.stem,
        &a.version,
        &a.binary,
        &a.target,
        &confined_path(&a.dist)?,
        &confined_path(&a.extract_dir)?,
        &confined_path(&a.source)?,
        &confined_path(&a.root)?,
        &a.data_files,
    )?;
    Ok(path.to_string_lossy().into_owned())
}

fn run_binary_release(command: BinaryReleaseCommand) -> Result<String> {
    use BinaryReleaseCommand as C;
    match command {
        C::CargoPackage(a) => run_binary_cargo_package(a),
        C::Toolchain(a) => run_binary_toolchain(a),
        C::Package(a) => run_binary_package(a),
        C::Verify(a) => run_binary_verify(a),
        C::Receive(a) => run_binary_receive(a),
        C::Smoke(a) => run_binary_smoke(a),
        C::Linkage(a) => run_binary_linkage(a),
        C::MachoLinkage(a) => run_binary_macho_linkage(a),
        C::SbomLists(a) => run_binary_sbom_lists(a),
        C::Digests(a) => run_binary_digests(a),
        C::Assets(a) => run_binary_assets(a),
        C::Accept(a) => run_binary_accept(a),
    }
}

fn run_binary_cargo_package(a: BinaryCargoPackageArgs) -> Result<String> {
    binary_release::cargo_package(&confined_path(&a.manifest)?, &a.version, &a.binary)
}

fn run_binary_toolchain(a: BinaryToolchainArgs) -> Result<String> {
    binary_release::toolchain(&confined_path(&a.source)?, &confined_path(&a.root)?)
}

fn run_binary_verify(a: BinaryVerifyArgs) -> Result<String> {
    let extract = a.extract_dir.as_deref().map(confined_path).transpose()?;
    let archive = confined_path(&a.archive)?;
    let lines = binary_release::verify(
        &archive,
        &a.binary,
        &a.target,
        extract.as_deref(),
        &a.data_files,
    )?;
    Ok(lines.join("\n"))
}

fn run_binary_smoke(a: BinarySmokeArgs) -> Result<String> {
    binary_release::smoke(&confined_path(&a.executable)?, &a.version)
}

fn run_binary_linkage(a: BinaryLinkageArgs) -> Result<String> {
    let raw = read_bytes(&confined_path(&a.readobj_output)?)?;
    let text = release_policy::py::decode_utf8(&raw).map_err(|e| e.to_string())?;
    Ok(binary_release::linkage(&text, &a.target)?.join("\n"))
}

fn run_binary_macho_linkage(a: BinaryMachoLinkageArgs) -> Result<String> {
    let raw = read_bytes(&confined_path(&a.executable)?)?;
    Ok(binary_release::macho_linkage(&raw, &a.target)?.join("\n"))
}

fn run_binary_sbom_lists(a: BinarySbomListsArgs) -> Result<String> {
    let py_sbom = release_policy::py::PyPath::new(&a.sbom);
    if !binary_release::sbom_lists(&confined_path(&a.sbom)?, &a.package)? {
        return Err(format!("{py_sbom} does not list the package {}", a.package));
    }
    Ok(format!("{} lists {}", py_sbom.name(), a.package))
}

fn run_binary_digests(a: BinaryDigestsArgs) -> Result<String> {
    Ok(binary_release::digests(&confined_path(&a.dist)?, &a.stem, &a.version)?.join("\n"))
}

fn run_binary_assets(a: BinaryAssetsArgs) -> Result<String> {
    let names = binary_release::handoff_names(&a.stem, &a.version)?;
    Ok(names
        .into_iter()
        .map(|(_, name)| name)
        .collect::<Vec<_>>()
        .join("\n"))
}

fn run_binary_accept(a: BinaryAcceptArgs) -> Result<String> {
    let (incoming, dist) = (confined_path(&a.incoming)?, confined_path(&a.dist)?);
    let kept = binary_release::accept(&incoming, &dist, &a.stem, &a.version, &a.digest)?;
    let names = kept.iter().filter_map(|p| p.file_name());
    Ok(names
        .map(|n| n.to_string_lossy())
        .collect::<Vec<_>>()
        .join("\n"))
}

fn run_check_gates(args: &[String]) -> i32 {
    // clap consumes a leading `--`, which the script read as WORKFLOW: put it back.
    // Element 0, the executable path the rule warns of, is never read, and clap
    // parses this same vector.
    // nosemgrep: rust.lang.security.args-os.args-os
    let dashed = std::env::args_os().nth(2).is_some_and(|word| word == "--");
    let args = [&vec!["--".to_string(); usize::from(dashed)][..], args].concat();
    // Lossy conversion could merge distinct keys, so a non-Unicode RESULTS fails.
    let results = match std::env::var_os("RESULTS").map(std::ffi::OsString::into_string) {
        Some(Err(_)) => {
            print("release-policy: RESULTS is not valid Unicode\n", true);
            return 1;
        }
        Some(Ok(text)) => Some(text),
        None => None,
    };
    let event = std::env::var_os("GITHUB_EVENT_NAME").map(|v| v.to_string_lossy().into_owned());
    let mut out = String::new();
    let outcome = check_gates::run(
        &args,
        results.as_deref(),
        event.as_deref(),
        &check_gates::SystemGit,
        &mut out,
    );
    print(&out, false);
    match outcome {
        Ok(()) => 0,
        Err(line) => {
            print(&format!("{line}\n"), true);
            1
        }
    }
}

fn main() -> std::process::ExitCode {
    // The compatibility readers can accept nested Python-sized data. Execute and
    // destroy it on the same explicitly sized stack on Windows and Linux.
    let result = std::thread::Builder::new()
        .stack_size(32 * 1024 * 1024)
        .spawn(|| match Cli::try_parse() {
            Ok(cli) => execute(cli),
            Err(usage) => Ok(print_clap(&usage)),
        })
        .unwrap()
        .join();
    let code = match result.unwrap_or(Ok(1)) {
        Ok(code) => code,
        Err(error) => {
            print(&format!("release-policy: {error}\n"), true);
            1
        }
    };
    std::process::ExitCode::from(shutdown(code) as u8)
}

/// Help, version or a usage error, written as argparse wrote its messages:
/// through the buffered streams, ignoring write errors. A terminal keeps
/// clap's colours, and a write clap fails there stays pending as argparse's did.
fn print_clap(usage: &clap::Error) -> i32 {
    use std::io::IsTerminal;
    let terminal = if usage.use_stderr() {
        std::io::stderr().is_terminal()
    } else {
        std::io::stdout().is_terminal()
    };
    if terminal {
        if let Err(error) = usage.print() {
            usage_failed(error, usage.use_stderr());
        }
    } else {
        print_usage(&usage.render().to_string(), usage.use_stderr());
    }
    usage.exit_code()
}
