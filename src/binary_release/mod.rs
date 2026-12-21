// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Package, check and validate the per-target archives of a Rust binary release.

mod linkage;
mod paths;
mod receive;
mod verify;
mod write;
mod zip_read;

pub use self::linkage::*;
pub use self::paths::*;
pub use self::receive::*;
pub use self::verify::*;
pub use self::write::*;
use self::zip_read::*;
pub(crate) use self::zip_read::{check_zip_cd_header, check_zip_extra, check_zip_flags};

use crate::py::{self, OsStyle, PyPath};
use crate::pyjson::{self, Json};
use crate::{Result, common::*};
use fancy_regex::Regex as FancyRegex;
use flate2::read::MultiGzDecoder;
use flate2::write::DeflateEncoder;
use flate2::{Compression, Decompress, FlushDecompress, GzBuilder, Status};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::Duration;

pub const MAX_MEMBERS: usize = 12;
pub const MAX_MEMBER_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_ARCHIVE_BYTES: usize = MAX_MEMBER_BYTES;
pub const MAX_DECOMPRESSED_BYTES: usize = MAX_MEMBER_BYTES + 64 * 1024;
const MAX_DIGEST_BYTES: u64 = 1024;
const ZIP_END: &[u8; 4] = b"PK\x05\x06";
const ZIP64_LOCATOR: &[u8; 4] = b"PK\x06\x07";
const ZIP_END_SEARCH: usize = 22 + 0xFFFF;
const MAX_ZIP_DIRECTORY_BYTES: usize = 64 * 1024;

pub const DOCUMENTS: [&str; 3] = ["LICENSE", "NOTICE", "README.md"];
pub const REQUIRED_DOCUMENTS: [&str; 2] = ["LICENSE", "README.md"];

pub const WINDOWS_SYSTEM_DLLS: [&str; 22] = [
    "advapi32.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "crypt32.dll",
    "dbghelp.dll",
    "iphlpapi.dll",
    "kernel32.dll",
    "mswsock.dll",
    "ncrypt.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "psapi.dll",
    "rpcrt4.dll",
    "secur32.dll",
    "shell32.dll",
    "shlwapi.dll",
    "user32.dll",
    "userenv.dll",
    "version.dll",
    "winhttp.dll",
    "ws2_32.dll",
];

pub const WINDOWS_HARDENING_FLAGS: [&str; 4] = [
    "IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE",
    "IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA",
    "IMAGE_DLL_CHARACTERISTICS_NX_COMPAT",
    "IMAGE_DLL_CHARACTERISTICS_GUARD_CF",
];

const MACHO_MAGIC_64: &[u8; 4] = b"\xcf\xfa\xed\xfe";
const MACHO_EXECUTE: u32 = 0x2;
const MACHO_LOAD_DYLINKER: u32 = 0xE;
const MACHO_MALFORMED: &str = "malformed Mach-O load commands";
const RUNNER_DIRECTORIES: [&str; 3] = ["GITHUB_WORKSPACE", "RUNNER_TEMP", "CARGO_TARGET_DIR"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub triple: &'static str,
    pub suffix: &'static str,
    pub executable_suffix: &'static str,
    pub object_format: &'static str,
    pub arch: &'static str,
    pub role: &'static str,
}

pub const TARGETS: [Target; 6] = [
    Target {
        triple: "x86_64-unknown-linux-musl",
        suffix: ".tar.gz",
        executable_suffix: "",
        object_format: "elf64-x86-64",
        arch: "x86_64",
        role: "linux",
    },
    Target {
        triple: "aarch64-unknown-linux-musl",
        suffix: ".tar.gz",
        executable_suffix: "",
        object_format: "elf64-littleaarch64",
        arch: "aarch64",
        role: "linux-arm64",
    },
    Target {
        triple: "x86_64-apple-darwin",
        suffix: ".tar.gz",
        executable_suffix: "",
        object_format: "Mach-O 64-bit x86-64",
        arch: "x86_64",
        role: "macos",
    },
    Target {
        triple: "aarch64-apple-darwin",
        suffix: ".tar.gz",
        executable_suffix: "",
        object_format: "Mach-O arm64",
        arch: "aarch64",
        role: "macos-arm64",
    },
    Target {
        triple: "x86_64-pc-windows-msvc",
        suffix: ".zip",
        executable_suffix: ".exe",
        object_format: "COFF-x86-64",
        arch: "x86_64",
        role: "windows",
    },
    Target {
        triple: "aarch64-pc-windows-msvc",
        suffix: ".zip",
        executable_suffix: ".exe",
        object_format: "COFF-ARM64",
        arch: "aarch64",
        role: "windows-arm64",
    },
];

pub fn handoff_spec() -> Vec<(String, String)> {
    let mut out = vec![
        ("source-zip".into(), ".zip".into()),
        ("source-tar".into(), ".tar.gz".into()),
    ];
    for t in TARGETS {
        out.push((
            format!("{}-archive", t.role),
            format!("-{}{}", t.triple, t.suffix),
        ));
    }
    out.push(("source-sbom".into(), ".spdx.json".into()));
    for t in TARGETS {
        out.push((
            format!("{}-sbom", t.role),
            format!("-{}.spdx.json", t.triple),
        ));
    }
    out
}

static STEM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[a-z0-9]+(?:-[a-z0-9]+)*\z").unwrap());
static BINARY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[a-z0-9]+(?:[-_][a-z0-9]+)*\z").unwrap());
static VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\z").unwrap()
});
static DATA_FILE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*\z").unwrap()
});
static TOOLCHAIN_CHANNEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[1-9][0-9]*\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\z").unwrap());
static DIGEST_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A(?P<digest>[0-9a-f]{64}) [ *](?P<name>[^\r\n]+)\r?\n\z").unwrap()
});
static SHA256_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[0-9a-f]{64}\z").unwrap());
static WINDOWS_RUNTIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\A(?:vcruntime|msvcp|msvcr|ucrtbase|api-ms-win-crt-).*\z").unwrap()
});
static DLL_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\A[A-Za-z0-9][A-Za-z0-9_.-]*\.dll\z").unwrap());
static API_SET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\A(?:api|ext)-ms-win-[a-z0-9-]+\.dll\z").unwrap());
static MACOS_SYSTEM_LIBRARY_RE: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(
        r"\A(?:/usr/lib/[A-Za-z0-9_+-][A-Za-z0-9_.+-]*\.dylib|/System/Library/Frameworks/([A-Za-z0-9_]+)\.framework/Versions/[A-Z0-9]+/\1)\z",
    )
    .unwrap()
});
static NEEDED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"NeededLibraries \[\n(?P<names>(?:[^\]\n]*\n)*?)\]").unwrap());

fn target_for(triple: &str) -> Result<Target> {
    TARGETS
        .iter()
        .find(|t| t.triple == triple)
        .copied()
        .ok_or_else(|| format!("unsupported target: {triple}"))
}

fn checked<'a>(pattern: &Regex, value: &'a str, label: &str) -> Result<&'a str> {
    if !pattern.is_match(value) {
        return Err(format!("{label} is not valid: {}", py::repr_str(value)));
    }
    Ok(value)
}

pub fn asset_name(stem: &str, version: &str, triple: &str) -> Result<String> {
    checked(&STEM_RE, stem, "artifact-stem")?;
    checked(&VERSION_RE, version, "version")?;
    let target = target_for(triple)?;
    Ok(format!("{stem}-{version}-{triple}{}", target.suffix))
}

pub fn binaries(binary: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    for part in binary.split_whitespace() {
        let name = checked(&BINARY_RE, part, "binary")?.to_owned();
        if !seen.insert(name.clone()) {
            return Err(format!(
                "binary must name one or more distinct targets: {}",
                py::repr_str(binary)
            ));
        }
        names.push(name);
    }
    if names.is_empty() {
        return Err(format!(
            "binary must name one or more distinct targets: {}",
            py::repr_str(binary)
        ));
    }
    Ok(names)
}

pub fn data_names(data_files: &str) -> Result<Vec<(String, String)>> {
    let mut ordered = Vec::new();
    let mut seen: HashSet<String> = DOCUMENTS.iter().map(|s| (*s).to_owned()).collect();
    for line in py::splitlines(data_files) {
        let entry = py::strip(line);
        if entry.is_empty() {
            continue;
        }
        let valid = checked(&DATA_FILE_RE, entry, "data file")?;
        let name = valid.rsplit('/').next().unwrap_or(valid).to_owned();
        if !seen.insert(name.clone()) {
            return Err(format!(
                "data file {entry} would ship as {name}, a name already taken"
            ));
        }
        ordered.push((name, entry.to_owned()));
    }
    Ok(ordered)
}

pub fn member_names(
    binary: &str,
    triple: &str,
    documents: &[&str],
    data: &[&str],
) -> Result<Vec<String>> {
    let suffix = target_for(triple)?.executable_suffix;
    let mut names: Vec<String> = binaries(binary)?
        .into_iter()
        .map(|b| format!("{b}{suffix}"))
        .collect();
    let mut extras: Vec<String> = data
        .iter()
        .chain(documents.iter())
        .map(|s| (*s).to_owned())
        .collect();
    extras.sort();
    names.extend(extras);
    // Distinct ignoring case, as admit requires of an archive's members.
    let unique: HashSet<String> = names.iter().map(|n| n.to_lowercase()).collect();
    if unique.len() != names.len() || names.len() > MAX_MEMBERS {
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        return Err(format!(
            "the archive cannot hold {}: at most {MAX_MEMBERS} distinct members",
            repr_list(refs)
        ));
    }
    Ok(names)
}

fn read_toml(path: &Path, label: &str) -> Result<toml::Value> {
    let raw = read_bytes(path)?;
    let text = py::decode_utf8(&raw).map_err(|e| format!("{label}: {e}"))?;
    toml::from_str::<toml::Value>(&text).map_err(|e| format!("{label}: {e}"))
}

fn package_meta<'a>(
    document: &'a toml::Value,
    mdisp: &str,
    crates_io: bool,
) -> Result<(&'a str, &'a str)> {
    let Some(package) = document.get("package").and_then(toml::Value::as_table) else {
        return Err(format!("{mdisp} has no [package] table"));
    };
    let literal = |key: &str| package.get(key).and_then(toml::Value::as_str);
    let (Some(name), Some(version)) = (literal("name"), literal("version")) else {
        return Err(format!(
            "{mdisp} must state a literal package name and version; workspace inheritance is not supported"
        ));
    };
    let publish = package.get("publish");
    if crates_io {
        let registries = publish.and_then(toml::Value::as_array).map(Vec::as_slice);
        if !matches!(registries, Some([name]) if name.as_str() == Some("crates-io")) {
            return Err(format!(
                "{mdisp} must set publish = [\"crates-io\"] for crate-registry crates-io"
            ));
        }
    } else if publish.and_then(toml::Value::as_bool) != Some(false) {
        return Err(format!(
            "{mdisp} must set publish = false: binaries ship on GitHub Releases only"
        ));
    }
    Ok((name, version))
}

fn declared_bins<'a>(document: &'a toml::Value, name: &'a str) -> HashSet<&'a str> {
    let mut declared = HashSet::from([name]);
    if let Some(bins) = document.get("bin").and_then(toml::Value::as_array) {
        for item in bins {
            if let Some(bin_name) = item
                .as_table()
                .and_then(|t| t.get("name"))
                .and_then(toml::Value::as_str)
            {
                declared.insert(bin_name);
            }
        }
    }
    declared
}

pub fn cargo_package(manifest: &Path, release_version: &str, binary: &str) -> Result<String> {
    cargo_package_with_registry(manifest, release_version, binary, false)
}

pub fn cargo_package_with_registry(
    manifest: &Path,
    release_version: &str,
    binary: &str,
    crates_io: bool,
) -> Result<String> {
    let mdisp = manifest.display();
    if symlink(manifest) {
        return Err(format!("{mdisp} must not be a symbolic link"));
    }
    let document = read_toml(
        manifest,
        &format!("{mdisp} is not a readable Cargo manifest"),
    )?;
    let (name, version) = package_meta(&document, &mdisp.to_string(), crates_io)?;
    checked(&VERSION_RE, version, &format!("{mdisp} package version"))?;
    if version != release_version {
        return Err(format!(
            "Cargo.toml version {version} != release version {release_version}"
        ));
    }
    let declared = declared_bins(&document, name);
    for each in binaries(binary)? {
        if !declared.contains(each.as_str()) {
            return Err(format!(
                "{each} is neither the package {name} nor a declared [[bin]]"
            ));
        }
    }
    Ok(name.to_owned())
}

pub fn find_documents(source: &Path, root: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let mut found = BTreeMap::new();
    for name in DOCUMENTS {
        for directory in [source, root] {
            let candidate = directory.join(name);
            if candidate.is_file() && !symlink(&candidate) {
                found.insert(name.to_owned(), candidate);
                break;
            }
        }
    }
    let missing: Vec<&str> = REQUIRED_DOCUMENTS
        .iter()
        .copied()
        .filter(|d| !found.contains_key(*d))
        .collect();
    if !missing.is_empty() {
        return Err(format!("missing release documents: {}", missing.join(", ")));
    }
    Ok(found)
}
