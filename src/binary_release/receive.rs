// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Receive, digest and accept built release archives.

use super::*;

pub(super) fn read_dir_regular_entries(
    dir: &Path,
    expected_names: &[&str],
) -> Result<BTreeMap<String, PathBuf>> {
    let expected: BTreeSet<&str> = expected_names.iter().copied().collect();
    let mut entries = BTreeMap::new();
    let read_dir = std::fs::read_dir(dir)
        .map_err(|e| py::oserror_str(&e, &dir.to_string_lossy(), OsStyle::Native))?;
    for entry_res in read_dir {
        let entry = entry_res.map_err(|e| e.to_string())?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        entries.insert(fname, entry.path());
    }
    let actual: BTreeSet<&str> = entries.keys().map(String::as_str).collect();
    if actual != expected {
        return Err(format!(
            "artefact holds {}, expected {}",
            repr_list(actual.iter().copied()),
            repr_list(expected.iter().copied())
        ));
    }
    for (entry_name, entry_path) in &entries {
        if symlink(entry_path) || !entry_path.is_file() {
            return Err(format!("{entry_name} is not a regular file"));
        }
    }
    Ok(entries)
}

pub(super) fn read_incoming_digest(
    digest_file: &Path,
    archive: &Path,
    name: &str,
) -> Result<String> {
    if fault_point("receive::digest_size", std::fs::metadata(digest_file))
        .map_err(|e| e.to_string())?
        .len()
        > MAX_DIGEST_BYTES
    {
        return Err(format!(
            "{name}.sha256 is not one sha256sum line for {name}"
        ));
    }
    if std::fs::metadata(archive).map_err(|e| e.to_string())?.len() > MAX_ARCHIVE_BYTES as u64 {
        return Err(format!("{name} exceeds the archive size limit"));
    }
    let line_bytes = read_bytes(digest_file)?;
    let line = String::from_utf8_lossy(&line_bytes);
    let Some(caps) = DIGEST_LINE_RE
        .captures(&line)
        .filter(|c| &c["name"] == name)
    else {
        return Err(format!(
            "{name}.sha256 is not one sha256sum line for {name}"
        ));
    };
    Ok(caps["digest"].to_owned())
}

pub(super) struct ReceivedSpec<'a> {
    name: &'a str,
    expected_digest: &'a str,
    binary: &'a str,
    triple: &'a str,
    extract_dir: &'a Path,
    data_files: &'a str,
    tagged: &'a BTreeMap<String, PathBuf>,
}

pub(super) fn verify_admitted_archive(
    archive: &Path,
    admitted: &Path,
    dst: File,
    spec: &ReceivedSpec<'_>,
) -> Result<()> {
    let mut dst = dst;
    let mut src = File::open(archive)
        .map_err(|e| py::oserror_str(&e, &archive.to_string_lossy(), OsStyle::Native))?;
    io::copy(&mut src, &mut dst).map_err(|e| e.to_string())?;
    drop(dst);

    if file_sha256(admitted)? != spec.expected_digest {
        return Err(format!("{} does not match its recorded digest", spec.name));
    }
    let names = verify(
        admitted,
        spec.binary,
        spec.triple,
        Some(spec.extract_dir),
        spec.data_files,
    )?;
    let exec_count = binaries(spec.binary)?.len();
    let shipped: BTreeSet<&str> = names[exec_count..].iter().map(String::as_str).collect();
    let tagged_names: BTreeSet<&str> = spec.tagged.keys().map(String::as_str).collect();
    if shipped != tagged_names {
        return Err(format!(
            "{} ships {}, the tag has {}",
            spec.name,
            repr_list(shipped.iter().copied()),
            repr_list(tagged_names.iter().copied())
        ));
    }
    for document in shipped {
        if read_bytes(&spec.extract_dir.join(document))? != read_bytes(&spec.tagged[document])? {
            return Err(format!(
                "{}'s {document} differs from the tagged {document}",
                spec.name
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn receive(
    incoming: &Path,
    stem: &str,
    version: &str,
    binary: &str,
    triple: &str,
    dist: &Path,
    extract_dir: &Path,
    source: &Path,
    root: &Path,
    data_files: &str,
) -> Result<PathBuf> {
    let name = asset_name(stem, version, triple)?;
    let digest_name = format!("{name}.sha256");
    let entries = read_dir_regular_entries(incoming, &[&name, &digest_name])?;
    let archive = &entries[&name];
    let expected_digest = read_incoming_digest(&entries[&digest_name], archive, &name)?;

    let mut tagged = find_documents(source, root)?;
    for (k, v) in find_data_files(source, data_files)? {
        tagged.insert(k, v);
    }
    std::fs::create_dir_all(dist)
        .map_err(|e| py::oserror_str(&e, &dist.to_string_lossy(), OsStyle::Native))?;
    let admitted = dist.join(&name);
    let dst = create_exclusive(&admitted)?;
    let spec = ReceivedSpec {
        name: &name,
        expected_digest: &expected_digest,
        binary,
        triple,
        extract_dir,
        data_files,
        tagged: &tagged,
    };
    if let Err(err) = verify_admitted_archive(archive, &admitted, dst, &spec) {
        let _ = std::fs::remove_file(&admitted);
        return Err(err);
    }
    Ok(admitted)
}

pub fn sbom_lists(sbom: &Path, package_name: &str) -> Result<bool> {
    let raw = read_bytes(sbom)?;
    let document = pyjson::loads_bytes(&raw).map_err(|e| e.0)?;
    let Some(packages) = document.get("packages").and_then(Json::as_array) else {
        return Ok(false);
    };
    Ok(packages
        .iter()
        .any(|item| item.get("name").and_then(Json::as_str) == Some(package_name)))
}

pub fn handoff_names(stem: &str, version: &str) -> Result<Vec<(String, String)>> {
    let stem = checked(&STEM_RE, stem, "artifact-stem")?;
    let version = checked(&VERSION_RE, version, "version")?;
    let base = format!("{stem}-{version}");
    Ok(handoff_spec()
        .into_iter()
        .map(|(role, suffix)| (role, format!("{base}{suffix}")))
        .collect())
}

pub(super) fn file_sha256(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path)
        .map_err(|e| py::oserror_str(&e, &path.to_string_lossy(), OsStyle::Native))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

pub fn digests(dist: &Path, stem: &str, version: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for (role, name) in handoff_names(stem, version)? {
        let hex = file_sha256(&dist.join(&name))?;
        checked(&SHA256_RE, &hex, &format!("{name} digest"))?;
        out.push(format!("{role}={hex}"));
    }
    Ok(out)
}

pub(super) fn parse_expected_digests(
    digest_outputs: &[String],
    names: &[(String, String)],
) -> Result<HashMap<String, String>> {
    let mut expected = HashMap::new();
    for item in digest_outputs {
        let (role, digest) = item.split_once('=').unwrap_or((item.as_str(), ""));
        if expected.contains_key(role) {
            return Err(format!("the {role} digest output is repeated"));
        }
        checked(&SHA256_RE, digest, &format!("{role} digest"))?;
        expected.insert(role.to_owned(), digest.to_owned());
    }
    let expected_keys: BTreeSet<&str> = expected.keys().map(String::as_str).collect();
    let required_roles: BTreeSet<&str> = names.iter().map(|(r, _)| r.as_str()).collect();
    if expected_keys != required_roles {
        return Err(format!(
            "digest outputs are {}, expected {}",
            repr_list(expected_keys.iter().copied()),
            repr_list(required_roles.iter().copied())
        ));
    }
    Ok(expected)
}

pub fn accept(
    incoming: &Path,
    dist: &Path,
    stem: &str,
    version: &str,
    digest_outputs: &[String],
) -> Result<Vec<PathBuf>> {
    let names = handoff_names(stem, version)?;
    let expected = parse_expected_digests(digest_outputs, &names)?;
    let expected_names: Vec<&str> = names.iter().map(|(_, n)| n.as_str()).collect();
    let entries = read_dir_regular_entries(incoming, &expected_names)?;

    let mut kept = Vec::with_capacity(names.len());
    for (role, name) in &names {
        let own = dist.join(name);
        let received = &entries[name];
        let want = &expected[role];
        let check_path = if role.ends_with("-sbom") {
            let mut src = File::open(received)
                .map_err(|e| py::oserror_str(&e, &received.to_string_lossy(), OsStyle::Native))?;
            let mut dst = create_exclusive(&own)?;
            io::copy(&mut src, &mut dst).map_err(|e| e.to_string())?;
            &own
        } else {
            if file_sha256(&own)? != *want {
                return Err(format!(
                    "{name} from the admit job differs from this job's own"
                ));
            }
            received
        };
        if file_sha256(check_path)? != *want {
            return Err(format!("{name} does not match the admit job's digest"));
        }
        kept.push(own);
    }
    Ok(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_file_whose_size_cannot_be_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let digest = dir.path().join("a.tar.gz.sha256");
        std::fs::write(&digest, b"").unwrap();
        let read = with_fault("receive::digest_size", || {
            read_incoming_digest(&digest, &digest, "a.tar.gz")
        });
        assert_eq!(read.unwrap_err(), "injected fault at receive::digest_size");
    }
}
