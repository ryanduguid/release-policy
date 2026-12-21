// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use clap::{Args, Subcommand};
use release_policy::binary_release::confined_path;
use release_policy::{Result, binary_release, common::*};

#[derive(Args)]
pub(super) struct BinaryArgs {
    #[command(subcommand)]
    command: BinaryReleaseCommand,
}

impl BinaryArgs {
    pub(super) fn execute(self) -> i32 {
        exec_binary_release(self.command)
    }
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
    /// Registry declared by the crate manifest.
    #[arg(long, default_value = "none", value_parser = ["none", "crates-io"])]
    crate_registry: String,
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
struct BinaryCheckPathsArgs {
    #[arg(long)]
    executable: String,
    #[arg(long = "forbid", action = clap::ArgAction::Append, required = true)]
    forbid: Vec<String>,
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
    CheckPaths(BinaryCheckPathsArgs),
    SbomLists(BinarySbomListsArgs),
    Digests(BinaryDigestsArgs),
    Assets(BinaryAssetsArgs),
    Accept(BinaryAcceptArgs),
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
    let invalid = || {
        format!(
            "epoch is not a Unix time: {}",
            release_policy::py::repr_str(&a.epoch)
        )
    };
    if a.epoch.is_empty() || !a.epoch.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let epoch: u64 = a.epoch.parse().map_err(|_| invalid())?;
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
        C::CheckPaths(a) => run_binary_check_paths(a),
        C::SbomLists(a) => run_binary_sbom_lists(a),
        C::Digests(a) => run_binary_digests(a),
        C::Assets(a) => run_binary_assets(a),
        C::Accept(a) => run_binary_accept(a),
    }
}

fn run_binary_cargo_package(a: BinaryCargoPackageArgs) -> Result<String> {
    binary_release::cargo_package_with_registry(
        &confined_path(&a.manifest)?,
        &a.version,
        &a.binary,
        a.crate_registry == "crates-io",
    )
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

fn run_binary_check_paths(a: BinaryCheckPathsArgs) -> Result<String> {
    let path = confined_path(&a.executable)?;
    let raw = read_bytes(&path)?;
    let forbidden: Vec<&str> = a.forbid.iter().map(String::as_str).collect();
    binary_release::check_no_build_paths(&raw, &forbidden)?;
    Ok(format!(
        "{} contains no forbidden build paths",
        path.display()
    ))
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
