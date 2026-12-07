// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Asset inventory and GitHub upload metadata for the 3 release families.

use super::Family;
use crate::{Result, common::*};
use std::path::{Path, PathBuf};

const ASSET_NAME: &str = "[A-Za-z0-9._-]+";

const ARCHIVE_SPECS: &[(bool, &str, &str, &str)] = &[
    (
        true,
        ".zip",
        "application/zip",
        "Deterministic%20source%20ZIP",
    ),
    (
        true,
        ".tar.gz",
        "application/gzip",
        "Deterministic%20source%20tar%20archive",
    ),
    (
        true,
        ".spdx.json",
        "application/spdx+json",
        "SPDX%202.3%20SBOM",
    ),
    (false, "SHA256SUMS", "text/plain", "SHA-256%20checksums"),
    (
        true,
        ".intoto.jsonl",
        "application/jsonl",
        "SLSA%20provenance%20bundle",
    ),
];

const BINARY_SPECS: &[(bool, &str, &str, &str)] = &[
    (
        true,
        ".zip",
        "application/zip",
        "Deterministic%20source%20ZIP",
    ),
    (
        true,
        ".tar.gz",
        "application/gzip",
        "Deterministic%20source%20tar%20archive",
    ),
    (
        true,
        ".spdx.json",
        "application/spdx+json",
        "SPDX%202.3%20source%20SBOM",
    ),
    (
        true,
        "-x86_64-unknown-linux-musl.tar.gz",
        "application/gzip",
        "Linux%20x86_64%20musl%20executable",
    ),
    (
        true,
        "-x86_64-unknown-linux-musl.spdx.json",
        "application/spdx+json",
        "SPDX%202.3%20Linux%20executable%20SBOM",
    ),
    (
        true,
        "-aarch64-unknown-linux-musl.tar.gz",
        "application/gzip",
        "Linux%20arm64%20musl%20executable",
    ),
    (
        true,
        "-aarch64-unknown-linux-musl.spdx.json",
        "application/spdx+json",
        "SPDX%202.3%20Linux%20arm64%20executable%20SBOM",
    ),
    (
        true,
        "-x86_64-apple-darwin.tar.gz",
        "application/gzip",
        "macOS%20x86_64%20executable",
    ),
    (
        true,
        "-x86_64-apple-darwin.spdx.json",
        "application/spdx+json",
        "SPDX%202.3%20macOS%20x86_64%20executable%20SBOM",
    ),
    (
        true,
        "-aarch64-apple-darwin.tar.gz",
        "application/gzip",
        "macOS%20arm64%20executable",
    ),
    (
        true,
        "-aarch64-apple-darwin.spdx.json",
        "application/spdx+json",
        "SPDX%202.3%20macOS%20arm64%20executable%20SBOM",
    ),
    (
        true,
        "-x86_64-pc-windows-msvc.zip",
        "application/zip",
        "Windows%20x86_64%20executable",
    ),
    (
        true,
        "-x86_64-pc-windows-msvc.spdx.json",
        "application/spdx+json",
        "SPDX%202.3%20Windows%20executable%20SBOM",
    ),
    (
        true,
        "-aarch64-pc-windows-msvc.zip",
        "application/zip",
        "Windows%20arm64%20executable",
    ),
    (
        true,
        "-aarch64-pc-windows-msvc.spdx.json",
        "application/spdx+json",
        "SPDX%202.3%20Windows%20arm64%20executable%20SBOM",
    ),
    (false, "SHA256SUMS", "text/plain", "SHA-256%20checksums"),
    (
        true,
        ".intoto.jsonl",
        "application/jsonl",
        "SLSA%20provenance%20bundle",
    ),
];

const PYTHON_SPECS: &[(bool, &str, &str)] = &[
    (true, "-py3-none-any.whl", "application/zip"),
    (true, ".tar.gz", "application/gzip"),
    (true, ".spdx.json", "application/spdx+json"),
    (false, "release-manifest.json", "application/json"),
    (false, "SHA256SUMS", "text/plain"),
    (true, ".intoto.jsonl", "application/jsonl"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub path: PathBuf,
    pub name: String,
    pub media_type: &'static str,
    pub label: Option<String>,
}

pub(super) fn valid_asset_token(value: &str) -> bool {
    full(ASSET_NAME, value)
}

fn spec_name(prefixed: bool, tail: &str, base: &str) -> String {
    if prefixed {
        format!("{base}{tail}")
    } else {
        tail.to_owned()
    }
}

fn asset_entry(path: PathBuf, media_type: &'static str, label: Option<String>) -> Result<Asset> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| valid_asset_token(n))
        .ok_or_else(|| format!("invalid asset file name: {}", path.display()))?
        .to_owned();
    Ok(Asset {
        path,
        name,
        media_type,
        label,
    })
}

fn push_labelled(
    out: &mut Vec<Asset>,
    dir: &Path,
    base: &str,
    specs: &[(bool, &str, &'static str, &str)],
) -> Result<()> {
    for &(prefixed, tail, media, label) in specs {
        let name = spec_name(prefixed, tail, base);
        out.push(asset_entry(dir.join(name), media, Some(label.into()))?);
    }
    Ok(())
}

fn push_skill_archives(out: &mut Vec<Asset>, dist: &Path, base: &str) -> Result<()> {
    let prefix = format!("{base}-");
    let entries = std::fs::read_dir(dist).map_err(|e| io_error(e, dist))?;
    let mut skills = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        if let Some(name) = file_name.to_str()
            && name.starts_with(&prefix)
            && name.ends_with(".zip")
        {
            skills.push((name.to_owned(), entry.path()));
        }
    }
    skills.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, path) in skills {
        let skill_name = &name[prefix.len()..];
        let label = if skill_name == "skills.bundle.zip" {
            "Bundle%20of%20skill%20upload%20ZIPs".to_owned()
        } else {
            format!(
                "Upload%20ZIP%20for%20skill%20{}",
                skill_name.strip_suffix(".zip").unwrap()
            )
        };
        out.push(asset_entry(path, "application/zip", Some(label))?);
    }
    Ok(())
}

pub fn collect_assets(
    family: Family,
    source_path: &Path,
    stem: &str,
    version: &str,
) -> Result<Vec<Asset>> {
    let base = format!("{stem}-{version}");
    let mut out = Vec::new();
    match family {
        Family::Archives => {
            let dist = source_path.join("dist");
            push_labelled(&mut out, &dist, &base, ARCHIVE_SPECS)?;
            push_skill_archives(&mut out, &dist, &base)?;
        }
        Family::Binaries => {
            let dist = source_path.join("dist");
            push_labelled(&mut out, &dist, &base, BINARY_SPECS)?;
        }
        Family::Python => {
            let candidate = Path::new("candidate");
            for &(prefixed, tail, media) in PYTHON_SPECS {
                let name = spec_name(prefixed, tail, &base);
                out.push(asset_entry(candidate.join(name), media, None)?);
            }
        }
    }
    Ok(out)
}
