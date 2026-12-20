// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use clap::{Args, Subcommand};
use release_policy::publish::{self, DEFAULT_DELAY, Family, Params};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Args)]
pub(super) struct PublishArgs {
    tag: String,
    expected_commit: String,
    stem: String,
    version: String,
    source_path: PathBuf,
    source_directory: String,
    #[arg(long, hide = true)]
    delay_ms: Option<u64>,
}

#[derive(Args)]
pub(super) struct BinariesArgs {
    #[command(flatten)]
    publish: PublishArgs,
    /// A further asset in SOURCE_PATH/dist, uploaded only if SHA256SUMS lists its digest
    #[arg(long = "extra-asset", value_name = "NAME")]
    extra_assets: Vec<String>,
}

#[derive(Subcommand)]
pub(super) enum PublishCommand {
    /// Publish one already-gated source-archive release (scripts/publish_archives.sh)
    #[command(name = "publish-archives", alias = "publish_archives")]
    Archives(PublishArgs),
    /// Publish one already-gated Rust binary release (scripts/publish_binaries.sh)
    #[command(name = "publish-binaries", alias = "publish_binaries")]
    Binaries(BinariesArgs),
    /// Publish one already-gated Python candidate release (scripts/publish_python.sh)
    #[command(name = "publish-python", alias = "publish_python")]
    Python(PublishArgs),
}

impl PublishCommand {
    pub(super) fn execute(self) -> release_policy::Result<()> {
        let (family, args, extra_assets) = match self {
            Self::Archives(args) => (Family::Archives, args, Vec::new()),
            Self::Binaries(args) => (Family::Binaries, args.publish, args.extra_assets),
            Self::Python(args) => (Family::Python, args, Vec::new()),
        };
        let delay = args.delay_ms.map_or(DEFAULT_DELAY, Duration::from_millis);
        publish::run(
            &Params {
                family,
                tag: &args.tag,
                expected_commit: &args.expected_commit,
                stem: &args.stem,
                version: &args.version,
                source_path: &args.source_path,
                source_directory: &args.source_directory,
                extra_assets: &extra_assets,
            },
            delay,
        )
    }
}
