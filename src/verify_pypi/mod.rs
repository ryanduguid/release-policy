// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Read a publication back from PyPI and compare it with the files that were built.

mod fetch;

pub use self::fetch::*;

use crate::py::{self, PyPath};
use crate::pyjson::{self, Json};
use crate::verify_skills::python_on_path;
use crate::{Result, common::*};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use ureq::Agent;
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem};

pub const PYPI: &str = "https://pypi.org";
pub const INTEGRITY_ACCEPT: &str = "application/vnd.pypi.integrity.v1+json";
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
// A release PyPI does not list yet is read up to 21 times, 15 seconds apart: 5 minutes.
pub const ATTEMPTS: usize = 21;
pub const DELAY: Duration = Duration::from_secs(15);

// Fulcio's Source Repository Digest extension, 1.3.6.1.4.1.57264.1.13.
const SOURCE_DIGEST_OID: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbf, 0x30, 0x01, 0x0d];
const MAX_REDIRECTS: usize = 10;

static PROJECT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\z").unwrap());
static VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9][A-Za-z0-9.!_-]*\z").unwrap());
static FILENAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9][A-Za-z0-9._+!-]*\z").unwrap());
static REPOSITORY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\z").unwrap());
static FULL_SHA_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[0-9a-f]{40}\z").unwrap());
static SHA256_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[0-9a-f]{64}\z").unwrap());
static WORKFLOW_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9_.-]+\.ya?ml\z").unwrap());
static NORMALISE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[-_.]+").unwrap());

#[derive(Clone, Debug)]
pub struct Config {
    pub base_url: String,
    pub attempts: usize,
    pub delay: Duration,
    pub root_ca_pem: Option<Vec<u8>>,
    pub allowed_origin: (String, String),
}

impl Default for Config {
    fn default() -> Self {
        Self {
            base_url: PYPI.to_owned(),
            attempts: ATTEMPTS,
            delay: DELAY,
            root_ca_pem: None,
            allowed_origin: ("https".into(), "pypi.org".into()),
        }
    }
}

fn served_files(raw: &[u8], label: &str) -> Result<BTreeMap<String, String>> {
    let document =
        pyjson::loads_bytes(raw).map_err(|_| format!("PyPI's JSON for {label} is not JSON"))?;
    let Some(urls) = document.get("urls").and_then(Json::as_array) else {
        return Err(format!("PyPI's JSON for {label} has no file list"));
    };
    let mut served = BTreeMap::new();
    for entry in urls {
        let Some(name) = entry.get("filename").and_then(Json::as_str) else {
            return Err(format!(
                "PyPI's JSON for {label} has an unreadable file entry"
            ));
        };
        let Some(digest) = entry
            .get("digests")
            .and_then(|d| d.get("sha256"))
            .and_then(Json::as_str)
            .filter(|d| SHA256_RE.is_match(d))
        else {
            return Err(format!(
                "PyPI's JSON for {label} has an unreadable file entry"
            ));
        };
        if served.contains_key(name) {
            return Err(format!("PyPI's JSON for {label} lists {name} twice"));
        }
        served.insert(name.to_owned(), digest.to_owned());
    }
    Ok(served)
}

fn publisher_repr(publisher: Option<&Json>) -> String {
    let Some(obj @ Json::Object(_)) = publisher else {
        return "None".into();
    };
    let items: Vec<String> = ["kind", "repository", "workflow"]
        .into_iter()
        .map(|key| {
            let value = obj.get(key).map_or_else(|| "None".into(), Json::repr);
            format!("{}: {value}", py::repr_str(key))
        })
        .collect();
    format!("{{{}}}", items.join(", "))
}

fn check_bundle_publisher(
    bundle: &Json,
    name: &str,
    repository: &str,
    workflow: &str,
    expected: &str,
) -> Result<()> {
    let publisher = bundle
        .get("publisher")
        .filter(|p| matches!(p, Json::Object(_)));
    let actual_matches = publisher.is_some_and(|p| {
        p.get("kind").and_then(Json::as_str) == Some("GitHub")
            && p.get("repository").and_then(Json::as_str) == Some(repository)
            && p.get("workflow").and_then(Json::as_str) == Some(workflow)
    });
    if !actual_matches {
        return Err(format!(
            "provenance for {name} names publisher {}, expected {expected}",
            publisher_repr(publisher)
        ));
    }
    Ok(())
}

fn check_bundle_attestations(bundle: &Json, name: &str, commit: &str) -> Result<()> {
    let Some(attestations) = bundle
        .get("attestations")
        .and_then(Json::as_array)
        .filter(|a| !a.is_empty())
    else {
        return Err(format!(
            "provenance for {name} has a bundle with no attestations"
        ));
    };
    for attestation in attestations {
        let Some(cert_b64) = attestation
            .get("verification_material")
            .and_then(|vm| vm.get("certificate"))
            .and_then(Json::as_str)
        else {
            return Err(format!("provenance for {name} has no readable certificate"));
        };
        let Some(der) = decode_base64_strict(cert_b64) else {
            return Err(format!("provenance for {name} has no readable certificate"));
        };
        let signed_at = certificate_commit(&der)?;
        if signed_at.as_deref() != Some(commit) {
            return Err(format!(
                "provenance for {name} was signed at commit {}, expected {commit}",
                signed_at.as_deref().unwrap_or("None")
            ));
        }
    }
    Ok(())
}

fn check_provenance(
    raw: &[u8],
    name: &str,
    repository: &str,
    commit: &str,
    workflow: &str,
) -> Result<()> {
    let document =
        pyjson::loads_bytes(raw).map_err(|_| format!("provenance for {name} is not JSON"))?;
    let version_ok = matches!(document.get("version"), Some(Json::Int(n)) if n == &1.into());
    if !matches!(document, Json::Object(_)) || !version_ok {
        return Err(format!(
            "provenance for {name} is not a version 1 provenance object"
        ));
    }
    let Some(bundles) = document
        .get("attestation_bundles")
        .and_then(Json::as_array)
        .filter(|b| !b.is_empty())
    else {
        return Err(format!(
            "provenance for {name} holds no attestation bundles"
        ));
    };
    let expected = format!(
        "{{'kind': 'GitHub', 'repository': {}, 'workflow': {}}}",
        py::repr_str(repository),
        py::repr_str(workflow)
    );
    for bundle in bundles {
        check_bundle_publisher(bundle, name, repository, workflow, &expected)?;
        check_bundle_attestations(bundle, name, commit)?;
    }
    Ok(())
}

fn check_names(
    project: &str,
    version: &str,
    repository: &str,
    commit: &str,
    workflow: &str,
) -> Result<()> {
    for (pattern, value, kind) in [
        (&*PROJECT_RE, project, "a valid project name"),
        (&*VERSION_RE, version, "a valid version"),
        (&*REPOSITORY_RE, repository, "an OWNER/REPO repository"),
        (&*FULL_SHA_RE, commit, "a full commit SHA"),
        (&*WORKFLOW_RE, workflow, "a workflow file name"),
    ] {
        if !pattern.is_match(value) {
            return Err(format!("'{value}' is not {kind}"));
        }
    }
    Ok(())
}

fn built_files(files: &[PyPath]) -> Result<BTreeMap<String, PathBuf>> {
    let mut built = BTreeMap::new();
    for path in files {
        let name = path.name();
        let fs = path.fs();
        if !FILENAME_RE.is_match(name) || !fs.is_file() || symlink(&fs) {
            return Err(format!("{path} is not a regular distribution file"));
        }
        if built.contains_key(name) {
            return Err(format!("{name} is named twice"));
        }
        built.insert(name.to_owned(), fs);
    }
    if built.is_empty() {
        return Err("no files to compare".into());
    }
    Ok(built)
}

fn compare_served(
    served: &BTreeMap<String, String>,
    digests: &BTreeMap<String, String>,
    label: &str,
) -> Result<()> {
    let extra: Vec<&str> = served
        .keys()
        .filter(|k| !digests.contains_key(k.as_str()))
        .map(String::as_str)
        .collect();
    if !extra.is_empty() {
        return Err(format!(
            "PyPI serves files for {label} that were not built: {}",
            repr_list(extra)
        ));
    }
    let missing: Vec<&str> = digests
        .keys()
        .filter(|k| !served.contains_key(k.as_str()))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "PyPI does not serve these files for {label}: {}",
            repr_list(missing)
        ));
    }
    for (name, built_digest) in digests {
        if &served[name] != built_digest {
            return Err(format!(
                "PyPI serves {name} with SHA-256 {}, built {built_digest}",
                served[name]
            ));
        }
    }
    Ok(())
}

pub type FetchFn<'a> = dyn FnMut(&str, &str) -> Result<Option<Vec<u8>>> + 'a;
pub type VerifyFn<'a> = dyn FnMut(&Path, &Path, &str) -> Result<()> + 'a;
pub type SleepFn<'a> = dyn FnMut(Duration) + 'a;

fn built_digests(built: &BTreeMap<String, PathBuf>) -> Result<BTreeMap<String, String>> {
    let mut digests = BTreeMap::new();
    for (name, path) in built {
        let bytes = read_bytes(path)?;
        let hex: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        digests.insert(name.clone(), hex);
    }
    Ok(digests)
}

fn poll_release_files(
    release_url: &str,
    label: &str,
    built_keys: &BTreeSet<&str>,
    config: &Config,
    get: &mut FetchFn<'_>,
    sleep: &mut SleepFn<'_>,
) -> Result<BTreeMap<String, String>> {
    let mut served = None;
    for attempt in 0..config.attempts {
        let raw = get(release_url, "application/json")?;
        served = match raw {
            None => None,
            Some(bytes) => Some(served_files(&bytes, label)?),
        };
        if let Some(ref map) = served {
            let served_keys: BTreeSet<&str> = map.keys().map(String::as_str).collect();
            if !served_keys.is_subset(built_keys) || built_keys.is_subset(&served_keys) {
                break;
            }
        }
        if attempt + 1 < config.attempts {
            sleep(config.delay);
        }
    }
    served.ok_or_else(|| format!("PyPI does not serve {label}"))
}

struct ProvenanceExpectation<'a> {
    base_url: &'a str,
    normalised: &'a str,
    version: &'a str,
    repository: &'a str,
    commit: &'a str,
    workflow: &'a str,
}

fn verify_all_provenances(
    built: &BTreeMap<String, PathBuf>,
    expect: &ProvenanceExpectation<'_>,
    get: &mut FetchFn<'_>,
    verify: &mut VerifyFn<'_>,
) -> Result<()> {
    let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
    for (name, file_path) in built {
        let url = format!(
            "{}/integrity/{}/{}/{}/provenance",
            expect.base_url, expect.normalised, expect.version, name
        );
        let Some(raw) = get(&url, INTEGRITY_ACCEPT)? else {
            return Err(format!("PyPI serves no provenance for {name}"));
        };
        check_provenance(
            &raw,
            name,
            expect.repository,
            expect.commit,
            expect.workflow,
        )?;
        let prov_path = scratch.path().join(format!("{name}.provenance"));
        write_bytes(&prov_path, &raw)?;
        verify(file_path, &prov_path, expect.repository)?;
    }
    Ok(())
}

/// The release a publication check expects PyPI to serve.
#[derive(Clone, Copy, Debug)]
pub struct Release<'a> {
    pub project: &'a str,
    pub version: &'a str,
    pub repository: &'a str,
    pub commit: &'a str,
    pub workflow: &'a str,
}

pub fn verify_publication_with(
    release: Release<'_>,
    files: &[PyPath],
    config: &Config,
    get: &mut FetchFn<'_>,
    verify: &mut VerifyFn<'_>,
    sleep: &mut SleepFn<'_>,
) -> Result<String> {
    let Release {
        project,
        version,
        repository,
        commit,
        workflow,
    } = release;
    check_names(project, version, repository, commit, workflow)?;
    let built = built_files(files)?;
    let digests = built_digests(&built)?;
    let normalised = NORMALISE_RE.replace_all(project, "-").to_ascii_lowercase();
    let label = format!("{normalised} {version}");
    let built_keys: BTreeSet<&str> = built.keys().map(String::as_str).collect();
    let release_url = format!("{}/pypi/{normalised}/{version}/json", config.base_url);
    let served_map = poll_release_files(&release_url, &label, &built_keys, config, get, sleep)?;
    compare_served(&served_map, &digests, &label)?;
    let expect = ProvenanceExpectation {
        base_url: &config.base_url,
        normalised: &normalised,
        version,
        repository,
        commit,
        workflow,
    };
    verify_all_provenances(&built, &expect, get, verify)?;
    let names_joined = built.keys().cloned().collect::<Vec<_>>().join(", ");
    Ok(format!(
        "verify_pypi: PyPI serves {label} as built, with provenance from {repository} at {commit}: {names_joined}"
    ))
}

pub fn verify_publication(
    project: &str,
    version: &str,
    files: &[PyPath],
    repository: &str,
    commit: &str,
    workflow: &str,
    config: &Config,
) -> Result<String> {
    verify_publication_with(
        Release {
            project,
            version,
            repository,
            commit,
            workflow,
        },
        files,
        config,
        &mut |url, accept| fetch_with_config(url, accept, config),
        &mut verify_attestations,
        &mut |d| std::thread::sleep(d),
    )
}
