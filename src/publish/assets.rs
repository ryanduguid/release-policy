// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Asset inventory and GitHub upload metadata for the 3 release families.

use super::Family;
use crate::{Result, common::*};
use std::path::{Path, PathBuf};

const ASSET_NAME: &str = "[A-Za-z0-9._-]+";

const BINARY_TARGETS: &[(&str, bool, &str, &str)] = &[
    (
        "x86_64-unknown-linux-musl",
        false,
        "Linux%20x86_64%20musl%20executable",
        "Linux",
    ),
    (
        "aarch64-unknown-linux-musl",
        false,
        "Linux%20arm64%20musl%20executable",
        "Linux%20arm64",
    ),
    (
        "x86_64-apple-darwin",
        false,
        "macOS%20x86_64%20executable",
        "macOS%20x86_64",
    ),
    (
        "aarch64-apple-darwin",
        false,
        "macOS%20arm64%20executable",
        "macOS%20arm64",
    ),
    (
        "x86_64-pc-windows-msvc",
        true,
        "Windows%20x86_64%20executable",
        "Windows",
    ),
    (
        "aarch64-pc-windows-msvc",
        true,
        "Windows%20arm64%20executable",
        "Windows%20arm64",
    ),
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

fn push_source_specs(
    out: &mut Vec<Asset>,
    dist: &Path,
    base: &str,
    sbom_label: &str,
) -> Result<()> {
    for (ext, media, label) in [
        (".zip", "application/zip", "Deterministic%20source%20ZIP"),
        (
            ".tar.gz",
            "application/gzip",
            "Deterministic%20source%20tar%20archive",
        ),
        (".spdx.json", "application/spdx+json", sbom_label),
    ] {
        let path = dist.join(format!("{base}{ext}"));
        out.push(asset_entry(path, media, Some(label.to_owned()))?);
    }
    Ok(())
}

fn push_checksum_and_provenance(out: &mut Vec<Asset>, dist: &Path, base: &str) -> Result<()> {
    out.push(asset_entry(
        dist.join("SHA256SUMS"),
        "text/plain",
        Some("SHA-256%20checksums".into()),
    )?);
    out.push(asset_entry(
        dist.join(format!("{base}.intoto.jsonl")),
        "application/jsonl",
        Some("SLSA%20provenance%20bundle".into()),
    )?);
    Ok(())
}

fn push_binary_targets(out: &mut Vec<Asset>, dist: &Path, base: &str) -> Result<()> {
    for &(triple, is_zip, exec_label, sbom_os) in BINARY_TARGETS {
        let (ext, media) = if is_zip {
            ("zip", "application/zip")
        } else {
            ("tar.gz", "application/gzip")
        };
        let bin_path = dist.join(format!("{base}-{triple}.{ext}"));
        out.push(asset_entry(bin_path, media, Some(exec_label.into()))?);
        let sbom_path = dist.join(format!("{base}-{triple}.spdx.json"));
        let sbom_label = format!("SPDX%202.3%20{sbom_os}%20executable%20SBOM");
        out.push(asset_entry(
            sbom_path,
            "application/spdx+json",
            Some(sbom_label),
        )?);
    }
    Ok(())
}

fn push_skill_archives(out: &mut Vec<Asset>, dist: &Path, base: &str) -> Result<()> {
    let prefix = format!("{base}-");
    let entries = std::fs::read_dir(dist).map_err(|e| io_error(e, dist))?;
    let mut skills = Vec::new();
    for entry in entries {
        let entry = fault_point("publish::skill_entry", entry).map_err(|e| io_error(e, dist))?;
        let file_name = entry.file_name();
        if let Some(stem_bytes) = file_name
            .as_encoded_bytes()
            .strip_prefix(prefix.as_bytes())
            .and_then(|rest| rest.strip_suffix(b".zip"))
        {
            let stem =
                std::str::from_utf8(stem_bytes).map_err(|_| "non-UTF-8 skill archive filename")?;
            let name = format!("{prefix}{stem}.zip");
            skills.push((name, stem.to_owned(), entry.path()));
        }
    }
    skills.sort_by(|a, b| a.0.cmp(&b.0));
    for (_name, stem, path) in skills {
        let label = if stem == "skills.bundle" {
            "Bundle%20of%20skill%20upload%20ZIPs".to_owned()
        } else {
            format!("Upload%20ZIP%20for%20skill%20{stem}")
        };
        out.push(asset_entry(path, "application/zip", Some(label))?);
    }
    Ok(())
}

fn collect_python_assets(out: &mut Vec<Asset>, base: &str) -> Result<()> {
    let candidate = Path::new("candidate");
    for (name, media) in [
        (format!("{base}-py3-none-any.whl"), "application/zip"),
        (format!("{base}.tar.gz"), "application/gzip"),
        (format!("{base}.spdx.json"), "application/spdx+json"),
        ("release-manifest.json".to_owned(), "application/json"),
        ("SHA256SUMS".to_owned(), "text/plain"),
        (format!("{base}.intoto.jsonl"), "application/jsonl"),
    ] {
        out.push(asset_entry(candidate.join(name), media, None)?);
    }
    Ok(())
}

/// Appends the caller's extra assets after the fixed ones. Each must be a
/// plain file name of at most 128 bytes, not ending in a dot, that repeats no
/// asset, ignoring case, and does not end like a target archive
/// (`-VERSION-TARGET.tar.gz` or `.zip`), the ending by which the installers
/// find it. Each must also be a non-empty regular file whose digest
/// `SHA256SUMS` lists, so nothing is uploaded that was not hashed and attested
/// with the fixed assets.
pub(super) fn push_extra_assets(
    out: &mut Vec<Asset>,
    dist: &Path,
    version: &str,
    names: &[String],
) -> Result<()> {
    if names.is_empty() {
        return Ok(());
    }
    // A line holding a byte that is not UTF-8 matches no expected line.
    let sums = String::from_utf8_lossy(&read_bytes(&dist.join("SHA256SUMS"))?).into_owned();
    for name in names {
        if !valid_asset_token(name)
            || !name.starts_with(|c: char| c.is_ascii_alphanumeric())
            || name.contains("..")
            || name.ends_with('.')
            || name.len() > 128
            || out.iter().any(|a| a.name.eq_ignore_ascii_case(name))
            || BINARY_TARGETS.iter().any(|&(target, is_zip, ..)| {
                let ext = if is_zip { "zip" } else { "tar.gz" };
                name.ends_with(&format!("-{version}-{target}.{ext}"))
            })
        {
            return Err(format!("invalid or repeated extra asset name '{name}'"));
        }
        let path = dist.join(name);
        let meta = std::fs::symlink_metadata(&path).map_err(|e| io_error(e, &path))?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(format!(
                "extra asset {name} is not a non-empty regular file"
            ));
        }
        let line = format!("{}  {name}", sha256(&read_bytes(&path)?));
        if !sums.lines().any(|l| l == line) {
            return Err(format!(
                "extra asset {name} does not match its SHA256SUMS line"
            ));
        }
        out.push(asset_entry(path, "application/octet-stream", None)?);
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
    let dist = source_path.join("dist");
    let mut out = Vec::new();
    match family {
        Family::Archives => {
            push_source_specs(&mut out, &dist, &base, "SPDX%202.3%20SBOM")?;
            push_checksum_and_provenance(&mut out, &dist, &base)?;
            push_skill_archives(&mut out, &dist, &base)?;
        }
        Family::Binaries => {
            push_source_specs(&mut out, &dist, &base, "SPDX%202.3%20source%20SBOM")?;
            push_binary_targets(&mut out, &dist, &base)?;
            push_checksum_and_provenance(&mut out, &dist, &base)?;
        }
        Family::Python => collect_python_assets(&mut out, &base)?,
    }
    Ok(out)
}
