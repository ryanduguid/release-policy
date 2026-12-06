// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Fetch from PyPI, run the attestation verifier and read certificate fields.

use super::*;

const REQUEST_LIMIT: Duration = Duration::from_secs(60);
const VERIFY_LIMIT: Duration = Duration::from_secs(600);

pub(super) fn build_agent(config: &Config) -> Result<Agent> {
    let mut builder = Agent::config_builder()
        .http_status_as_error(false)
        .https_only(config.base_url == PYPI)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .user_agent(ureq::config::AutoHeaderValue::None)
        .timeout_global(Some(REQUEST_LIMIT));

    if let Some(pem) = &config.root_ca_pem {
        let mut certs: Vec<Certificate<'static>> = Vec::new();
        for item in parse_pem(pem) {
            match item.map_err(|e| format!("invalid CA certificate: {e}"))? {
                PemItem::Certificate(cert) => certs.push(cert),
                _ => return Err("CA file must contain certificates".into()),
            }
        }
        if certs.is_empty() {
            return Err("CA file contained no certificates".into());
        }
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&certs))
            .build();
        builder = builder.tls_config(tls);
    }

    Ok(builder.build().new_agent())
}

pub(super) fn scheme_and_authority(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(&['/', '?', '#'][..]).next().unwrap_or("");
    Some((scheme.to_ascii_lowercase(), authority.to_ascii_lowercase()))
}

pub(super) fn resolve_redirect(base: &str, location: &str) -> String {
    if let Some(colon) = location.find(':') {
        let prefix = &location[..colon];
        if !prefix.is_empty()
            && prefix.as_bytes()[0].is_ascii_alphabetic()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return location.to_owned();
        }
    }
    let Some((scheme, rest)) = base.split_once("://") else {
        return location.to_owned();
    };
    if location.starts_with("//") {
        return format!("{scheme}:{location}");
    }
    let (authority, base_path_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if location.is_empty() {
        return base.to_owned();
    }
    if location.starts_with('/') {
        return format!("{scheme}://{authority}{location}");
    }
    let base_path = base_path_query.split(&['?', '#'][..]).next().unwrap_or("/");
    if location.starts_with('?') {
        return format!("{scheme}://{authority}{base_path}{location}");
    }
    if location.starts_with('#') {
        let no_frag = base.split('#').next().unwrap_or(base);
        return format!("{no_frag}{location}");
    }
    // base_path starts with '/', so its directory ends at its last '/'.
    let dir = base_path.rsplit_once('/').map_or("", |(dir, _)| dir);
    format!("{scheme}://{authority}{dir}/{location}")
}

pub(super) fn check_redirect(
    current: &str,
    status: u16,
    response: &ureq::http::Response<ureq::Body>,
    config: &Config,
) -> Result<Option<String>> {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Ok(None);
    }
    let Some(loc_val) = response.headers().get("location") else {
        return Ok(None);
    };
    let Ok(loc_str) = loc_val.to_str() else {
        return Ok(None);
    };
    let next = resolve_redirect(current, loc_str);
    let allowed = Some((
        config.allowed_origin.0.clone(),
        config.allowed_origin.1.clone(),
    ));
    if scheme_and_authority(&next) != allowed {
        return Err(format!(
            "{current} redirected to {next}, outside https://pypi.org"
        ));
    }
    Ok(Some(next))
}

pub(super) fn read_limited_body(
    current: &str,
    response: ureq::http::Response<ureq::Body>,
) -> Result<Vec<u8>> {
    let body = response
        .into_body()
        .into_with_config()
        .limit(MAX_RESPONSE_BYTES as u64)
        .read_to_vec()
        .map_err(|e| match e {
            ureq::Error::BodyExceedsLimit(_) => format!("{current} answered more than 16 MiB"),
            other => format!("{current} could not be read: {other}"),
        })?;
    Ok(body)
}

pub fn fetch_with_config(url: &str, accept: &str, config: &Config) -> Result<Option<Vec<u8>>> {
    let agent = build_agent(config)?;
    let mut current = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let response = agent
            .get(&current)
            .header("Accept", accept)
            .call()
            .map_err(|e| format!("{current} could not be read: {e}"))?;
        let status = response.status().as_u16();
        if let Some(next) = check_redirect(&current, status, &response, config)? {
            current = next;
            continue;
        }
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(format!("{current} answered HTTP {status}"));
        }
        return Ok(Some(read_limited_body(&current, response)?));
    }
    Err(format!("{url} could not be read: too many redirects"))
}

pub fn fetch(url: &str, accept: &str) -> Result<Option<Vec<u8>>> {
    fetch_with_config(url, accept, &Config::default())
}

pub fn verify_attestations(file: &Path, provenance: &Path, repository: &str) -> Result<()> {
    verify_attestations_within(
        &python_on_path(),
        file,
        provenance,
        repository,
        VERIFY_LIMIT,
    )
}

fn verify_attestations_within(
    python: &str,
    file: &Path,
    provenance: &Path,
    repository: &str,
    limit: Duration,
) -> Result<()> {
    let repo_url = format!("https://github.com/{repository}");
    let child = Command::new(python)
        .args(["-m", "pypi_attestations", "verify", "pypi", "--repository"])
        .arg(&repo_url)
        .arg("--provenance-file")
        .arg(provenance)
        .arg(file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("pypi-attestations could not be run: {e}"))?;
    let fname = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let expired = format!("pypi-attestations did not finish verifying {fname}");
    let (status, _, stderr) = output_within(child, limit, expired)?;
    let stderr = String::from_utf8(stderr).map_err(|e| e.to_string())?;
    if !status.success() {
        let reason = py::splitlines(py::strip(&stderr))
            .last()
            .copied()
            .unwrap_or("no message");
        return Err(format!("provenance for {fname} does not verify: {reason}"));
    }
    Ok(())
}

pub(super) fn element(data: &[u8], mut offset: usize) -> Result<(u8, &[u8], usize)> {
    if offset + 2 > data.len() {
        return Err("truncated DER element".into());
    }
    let tag = data[offset];
    let len_byte = data[offset + 1];
    offset += 2;
    let length = if len_byte & 0x80 != 0 {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 || offset + count > data.len() {
            return Err("unsupported DER length".into());
        }
        let mut val = 0usize;
        for &b in &data[offset..offset + count] {
            val = (val << 8) | usize::from(b);
        }
        offset += count;
        val
    } else {
        usize::from(len_byte)
    };
    if length > data.len() - offset {
        return Err("truncated DER element".into());
    }
    let end = offset + length;
    Ok((tag, &data[offset..end], end))
}

pub(super) fn elements(data: &[u8]) -> Result<Vec<(u8, &[u8])>> {
    let mut items = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        let (tag, contents, next) = element(data, offset)?;
        items.push((tag, contents));
        offset = next;
    }
    Ok(items)
}

pub(super) fn parse_commit_inner(der: &[u8]) -> Result<Vec<String>> {
    let top = elements(der)?;
    let [(_, certificate)] = top.as_slice() else {
        return Err("expected one top-level DER element".into());
    };
    let cert_items = elements(certificate)?;
    let (_, tbs) = cert_items
        .first()
        .ok_or_else(|| "empty certificate sequence".to_owned())?;
    let mut commits = Vec::new();
    for (tag, block) in elements(tbs)? {
        if tag != 0xA3 {
            continue;
        }
        let wrapped = elements(block)?;
        let [(_, extensions)] = wrapped.as_slice() else {
            return Err("malformed extensions block".into());
        };
        for (_, extension) in elements(extensions)? {
            let parts = elements(extension)?;
            if parts.first() == Some(&(0x06, &SOURCE_DIGEST_OID[..])) {
                // `parts` has a first element here, so it has a last.
                let ext_val = parts.last().map_or(&[][..], |part| part.1);
                let inner = elements(ext_val)?;
                let [(text_tag, text)] = inner.as_slice() else {
                    return Err("malformed extension payload".into());
                };
                if *text_tag != 0x0C {
                    return Err("source commit is not a UTF8String".into());
                }
                let decoded = std::str::from_utf8(text).map_err(|e| e.to_string())?;
                commits.push(decoded.to_owned());
            }
        }
    }
    Ok(commits)
}

pub fn certificate_commit(der: &[u8]) -> Result<Option<String>> {
    let commits = parse_commit_inner(der)
        .map_err(|err| format!("signing certificate is not readable: {err}"))?;
    if commits.len() > 1 {
        return Err("signing certificate names its source commit more than once".into());
    }
    Ok(commits.into_iter().next())
}

pub(super) fn decode_base64_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') if is_last => {
                out.push((a << 2) | (b >> 4));
            }
            (c3, b'=') if is_last => {
                let c = val(c3)?;
                out.push((a << 2) | (b >> 4));
                out.push(((b & 0x0F) << 4) | (c >> 2));
            }
            (c3, c4) => {
                let c = val(c3)?;
                let d = val(c4)?;
                out.push((a << 2) | (b >> 4));
                out.push(((b & 0x0F) << 4) | (c >> 2));
                out.push(((c & 0x03) << 6) | d);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, u8::try_from(contents.len()).unwrap()];
        out.extend_from_slice(contents);
        out
    }

    /// A certificate whose TBS sequence holds one `[3]` extensions block.
    fn certificate_with(extensions_block: &[u8]) -> Vec<u8> {
        let tbs = der(0x30, &der(0xA3, extensions_block));
        der(0x30, &tbs)
    }

    #[test]
    fn redirects_resolve_like_urljoin() {
        for (base, location, expected) in [
            ("https://h/a/b", "https://x/y", "https://x/y"),
            ("https://h/a/b", "1abc:x", "https://h/a/1abc:x"),
            ("no-scheme", "/x", "/x"),
            ("https://h/a", "//other/p", "https://other/p"),
            ("https://h", "", "https://h"),
            ("https://h", "p", "https://h/p"),
            ("https://h/a/b?q", "/p", "https://h/p"),
            ("https://h/a/b?q", "?z", "https://h/a/b?z"),
            ("https://h/a/b#f", "#g", "https://h/a/b#g"),
            ("https://h/a/b?q#f", "c", "https://h/a/c"),
        ] {
            assert_eq!(
                resolve_redirect(base, location),
                expected,
                "{base} + {location}"
            );
        }
    }

    #[test]
    fn requests_and_the_verifier_have_the_python_time_limits() {
        let agent = build_agent(&Config::default()).unwrap();
        assert_eq!(
            agent.config().timeouts().global,
            Some(Duration::from_secs(60))
        );
        assert_eq!(VERIFY_LIMIT, Duration::from_secs(600));
    }

    #[cfg(unix)]
    #[test]
    fn a_stalled_verifier_is_killed_and_refused_by_name() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let python = dir.path().join("python");
        std::fs::write(
            &python,
            "#!/bin/sh
exec sleep 30
",
        )
        .unwrap();
        std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755)).unwrap();
        let started = std::time::Instant::now();
        let error = verify_attestations_within(
            python.to_str().unwrap(),
            Path::new("pkg-1.0-py3-none-any.whl"),
            Path::new("provenance.json"),
            "owner/repo",
            Duration::from_millis(500),
        )
        .unwrap_err();
        assert_eq!(
            error,
            "pypi-attestations did not finish verifying pkg-1.0-py3-none-any.whl"
        );
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn ca_files_must_hold_only_certificates() {
        let config = |pem: &str| Config {
            root_ca_pem: Some(pem.as_bytes().to_vec()),
            ..Config::default()
        };
        let cert = "-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
";
        // A key block, labelled at run time so secret scanners see no key literal.
        let key = cert.replace("CERTIFICATE", "PRIVATE KEY");
        assert!(build_agent(&config(cert)).is_ok());
        assert_eq!(
            build_agent(&config(&format!("{cert}{key}"))).err().unwrap(),
            "CA file must contain certificates"
        );
        assert_eq!(
            build_agent(&config("")).err().unwrap(),
            "CA file contained no certificates"
        );
        let broken = "-----BEGIN CERTIFICATE-----
AAAA
";
        assert!(
            build_agent(&config(broken))
                .err()
                .unwrap()
                .starts_with("invalid CA certificate: ")
        );
    }

    #[test]
    fn base64_is_strict_about_alphabet_and_padding() {
        assert_eq!(decode_base64_strict(""), Some(Vec::new()));
        assert_eq!(decode_base64_strict("++++"), Some(vec![0xFB, 0xEF, 0xBE]));
        assert_eq!(decode_base64_strict("QQ=="), Some(b"A".to_vec()));
        assert_eq!(decode_base64_strict("QUI="), Some(b"AB".to_vec()));
        assert_eq!(decode_base64_strict("A!=="), None);
        assert_eq!(decode_base64_strict("QQ==QQ=="), None);
        assert_eq!(decode_base64_strict("QQ="), None);
    }

    #[test]
    fn der_lengths_must_fit_the_data() {
        assert_eq!(
            element(&[0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF], 0).unwrap_err(),
            "truncated DER element"
        );
        assert_eq!(
            element(&[0x04, 0x01, 0xAA], 0).unwrap(),
            (0x04, &[0xAA][..], 3)
        );
    }

    #[test]
    fn source_commit_extensions_must_be_well_formed() {
        let oid = der(0x06, &SOURCE_DIGEST_OID);
        let two_blocks = [der(0x30, &[]), der(0x30, &[])].concat();
        assert_eq!(
            parse_commit_inner(&certificate_with(&two_blocks)).unwrap_err(),
            "malformed extensions block"
        );
        let payload = [der(0x0C, b"a"), der(0x0C, b"b")].concat();
        let extension = der(0x30, &[oid.clone(), der(0x04, &payload)].concat());
        let block = der(0x30, &extension);
        assert_eq!(
            parse_commit_inner(&certificate_with(&block)).unwrap_err(),
            "malformed extension payload"
        );
        let empty_extension = der(0x30, &der(0x30, &[]));
        assert_eq!(
            parse_commit_inner(&certificate_with(&empty_extension)).unwrap(),
            Vec::<String>::new()
        );
    }
}
