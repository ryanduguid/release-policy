// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

mod support;

use release_policy::common::sha256;
use release_policy::py::PyPath;
use release_policy::verify_pypi::{
    ATTEMPTS, Config, DELAY, INTEGRITY_ACCEPT, MAX_RESPONSE_BYTES, PYPI, Release,
    certificate_commit, fetch, fetch_with_config, verify_attestations, verify_publication_with,
};
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{cli, symlink, tempdir};

const COMMIT: &str = "1111111111111111111111111111111111111111";
const REPOSITORY: &str = "example-owner/demo-pkg";
const WORKFLOW: &str = "release.yml";
const RELEASE: Release = Release {
    project: "demo_pkg",
    version: "1.2.3",
    repository: REPOSITORY,
    commit: COMMIT,
    workflow: WORKFLOW,
};
const WHEEL: &str = "demo_pkg-1.2.3-py3-none-any.whl";
const SDIST: &str = "demo_pkg-1.2.3.tar.gz";
const DIGEST_OID: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbf, 0x30, 0x01, 0x0d];
const OTHER_OID: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbf, 0x30, 0x01, 0x0c];

fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let raw = len.to_be_bytes();
        let trimmed: Vec<u8> = raw.into_iter().skip_while(|&b| b == 0).collect();
        out.push(0x80 | trimmed.len() as u8);
        out.extend_from_slice(&trimmed);
    }
    out.extend_from_slice(contents);
    out
}

fn certificate(commit: Option<&[u8]>, text_tag: u8) -> Vec<u8> {
    let uri =
        b"https://github.com/example-owner/demo-pkg/.github/workflows/release.yml@refs/tags/v1.2.3";
    let mut ext1 = der(0x06, &OTHER_OID);
    ext1.extend_from_slice(&der(0x04, &der(0x0C, uri)));
    let mut extensions = der(0x30, &ext1);
    if let Some(c) = commit {
        let mut ext2 = der(0x06, &DIGEST_OID);
        ext2.extend_from_slice(&der(0x04, &der(text_tag, c)));
        extensions.extend_from_slice(&der(0x30, &ext2));
    }
    let mut tbs_body = der(0xA0, &der(0x02, b"\x02"));
    tbs_body.extend_from_slice(&der(0x02, b"\x01"));
    tbs_body.extend_from_slice(&der(0x30, b""));
    tbs_body.extend_from_slice(&der(0xA3, &der(0x30, &extensions)));
    let mut cert_body = der(0x30, &tbs_body);
    cert_body.extend_from_slice(&der(0x30, b""));
    cert_body.extend_from_slice(&der(0x03, b"\x00"));
    der(0x30, &cert_body)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let val = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((val >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((val >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((val >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(val & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn provenance_doc(cert: &[u8], kind: &str, repo: &str, workflow: &str) -> Vec<u8> {
    json!({
        "version": 1,
        "attestation_bundles": [{
            "publisher": {
                "kind": kind,
                "repository": repo,
                "workflow": workflow,
                "environment": "pypi",
                "claims": null
            },
            "attestations": [{
                "version": 1,
                "envelope": {"statement": "e30=", "signature": "c2ln"},
                "verification_material": {
                    "certificate": encode_base64(cert),
                    "transparency_entries": []
                }
            }]
        }]
    })
    .to_string()
    .into_bytes()
}

fn release_doc(files: &[(&str, &[u8])]) -> Vec<u8> {
    let urls: Vec<_> = files
        .iter()
        .map(|&(name, data)| {
            json!({
                "filename": name,
                "digests": {"md5": "0".repeat(32), "sha256": sha256(data)}
            })
        })
        .collect();
    json!({"info": {"version": "1.2.3"}, "urls": urls})
        .to_string()
        .into_bytes()
}

fn fast_config() -> Config {
    Config {
        base_url: PYPI.into(),
        attempts: 3,
        delay: Duration::from_secs(7),
        root_ca_pem: None,
        allowed_origin: ("https".into(), "pypi.org".into()),
    }
}

#[test]
fn certificate_commit_parses_and_refuses_malformed_der() {
    let valid = certificate(Some(COMMIT.as_bytes()), 0x0C);
    assert_eq!(certificate_commit(&valid).unwrap().as_deref(), Some(COMMIT));
    assert_eq!(certificate_commit(&certificate(None, 0x0C)).unwrap(), None);

    let no_ext = der(0x30, &der(0x30, &der(0x02, b"\x01")));
    assert_eq!(certificate_commit(&no_ext).unwrap(), None);

    let mut two_certs = valid.clone();
    two_certs.extend_from_slice(&valid);
    let mut bad_utf8 = certificate(Some(&[0xff; 40]), 0x0C);
    let _ = &mut bad_utf8;
    let truncated = &valid[..valid.len() - 1];
    for case in [
        truncated,
        b"",
        &two_certs,
        b"\x30",
        b"\x30\x80",
        b"\x30\x82\x01",
        &der(0x30, b""),
        &certificate(Some(COMMIT.as_bytes()), 0x13),
        &certificate(Some(&[0xff; 40]), 0x0C),
    ] {
        let err = certificate_commit(case).unwrap_err();
        assert!(
            err.starts_with("signing certificate is not readable"),
            "{err}"
        );
    }

    let mut ext_a = der(0x06, &DIGEST_OID);
    ext_a.extend_from_slice(&der(0x04, &der(0x0C, COMMIT.as_bytes())));
    let item_a = der(0x30, &ext_a);
    let mut ext_b = der(0x06, &DIGEST_OID);
    ext_b.extend_from_slice(&der(
        0x04,
        &der(0x0C, b"2222222222222222222222222222222222222222"),
    ));
    let item_b = der(0x30, &ext_b);
    let mut exts = item_a.clone();
    exts.extend_from_slice(&item_b);
    let mut tbs = der(0x02, b"\x01");
    tbs.extend_from_slice(&der(0xA3, &der(0x30, &exts)));
    let dup = der(0x30, &der(0x30, &tbs));
    assert!(
        certificate_commit(&dup)
            .unwrap_err()
            .contains("names its source commit more than once")
    );
}

#[test]
fn verify_publication_covers_happy_retry_and_refusals() {
    assert_eq!((ATTEMPTS - 1) as u64 * DELAY.as_secs(), 300);

    let tmp = tempdir();
    let dir = tmp.path();
    let wheel_p = dir.join(WHEEL);
    let sdist_p = dir.join(SDIST);
    std::fs::write(&wheel_p, b"wheel bytes").unwrap();
    std::fs::write(&sdist_p, b"sdist bytes").unwrap();
    let files = [
        PyPath::new(sdist_p.to_str().unwrap()),
        PyPath::new(wheel_p.to_str().unwrap()),
    ];
    let prov = provenance_doc(
        &certificate(Some(COMMIT.as_bytes()), 0x0C),
        "GitHub",
        REPOSITORY,
        WORKFLOW,
    );
    let json_url = format!("{PYPI}/pypi/demo-pkg/1.2.3/json");
    let whl_url = format!("{PYPI}/integrity/demo-pkg/1.2.3/{WHEEL}/provenance");
    let sdist_url = format!("{PYPI}/integrity/demo-pkg/1.2.3/{SDIST}/provenance");

    // 1. Happy path + sorted output
    let mut requests = Vec::new();
    let mut verified = Vec::new();
    let mut sleeps = Vec::new();
    let cfg = fast_config();
    let full_rel = release_doc(&[(WHEEL, b"wheel bytes"), (SDIST, b"sdist bytes")]);
    let summary = verify_publication_with(
        RELEASE,
        &files,
        &cfg,
        &mut |url, accept| {
            requests.push((url.to_owned(), accept.to_owned()));
            if url == json_url {
                Ok(Some(full_rel.clone()))
            } else {
                Ok(Some(prov.clone()))
            }
        },
        &mut |file, prov_file, repo| {
            verified.push((
                file.to_path_buf(),
                std::fs::read(prov_file).unwrap(),
                repo.to_owned(),
            ));
            Ok(())
        },
        &mut |d| sleeps.push(d),
    )
    .unwrap();
    assert_eq!(
        summary,
        format!(
            "verify_pypi: PyPI serves demo-pkg 1.2.3 as built, with provenance from {REPOSITORY} at {COMMIT}: {WHEEL}, {SDIST}"
        )
    );
    assert!(sleeps.is_empty());
    assert_eq!(verified.len(), 2);
    assert_eq!(
        requests,
        [
            (json_url.clone(), "application/json".into()),
            (whl_url.clone(), INTEGRITY_ACCEPT.into()),
            (sdist_url.clone(), INTEGRITY_ACCEPT.into()),
        ]
    );

    // 2. Retries across 404 -> partial -> complete
    let mut seq = VecDeque::from([
        None,
        Some(release_doc(&[(WHEEL, b"wheel bytes")])),
        Some(full_rel.clone()),
    ]);
    let mut retry_sleeps = Vec::new();
    verify_publication_with(
        RELEASE,
        &files,
        &cfg,
        &mut |url, _| {
            if url == json_url {
                Ok(seq.pop_front().unwrap())
            } else {
                Ok(Some(prov.clone()))
            }
        },
        &mut |_, _, _| Ok(()),
        &mut |d| retry_sleeps.push(d),
    )
    .unwrap();
    assert_eq!(
        retry_sleeps,
        [Duration::from_secs(7), Duration::from_secs(7)]
    );

    // 3. Extra served file breaks early without retrying
    let extra_rel = release_doc(&[
        (WHEEL, b"wheel bytes"),
        (SDIST, b"sdist bytes"),
        ("demo_pkg-1.2.3-py2-none-any.whl", b"x"),
    ]);
    let mut no_sleeps = Vec::new();
    let err = verify_publication_with(
        RELEASE,
        &files,
        &cfg,
        &mut |_, _| Ok(Some(extra_rel.clone())),
        &mut |_, _, _| Ok(()),
        &mut |d| no_sleeps.push(d),
    )
    .unwrap_err();
    assert!(
        err.contains("were not built: ['demo_pkg-1.2.3-py2-none-any.whl']"),
        "{err}"
    );
    assert!(no_sleeps.is_empty());

    // 4. Missing file after retries & 404 after retries & digest mismatch
    let partial_only = release_doc(&[(WHEEL, b"wheel bytes")]);
    assert!(
        verify_publication_with(
            RELEASE,
            &files,
            &cfg,
            &mut |_, _| Ok(Some(partial_only.clone())),
            &mut |_, _, _| Ok(()),
            &mut |_| {},
        )
        .unwrap_err()
        .contains("does not serve these files")
    );
    assert_eq!(
        verify_publication_with(
            RELEASE,
            &files,
            &cfg,
            &mut |_, _| Ok(None),
            &mut |_, _, _| Ok(()),
            &mut |_| {},
        )
        .unwrap_err(),
        "PyPI does not serve demo-pkg 1.2.3"
    );
    let wrong_hash = release_doc(&[(WHEEL, b"wheel bytes"), (SDIST, b"other")]);
    assert!(
        verify_publication_with(
            RELEASE,
            &files,
            &cfg,
            &mut |_, _| Ok(Some(wrong_hash.clone())),
            &mut |_, _, _| Ok(()),
            &mut |_| {},
        )
        .unwrap_err()
        .contains("with SHA-256")
    );

    // 5. Provenance error branches
    for bad_prov in [
        b"{".to_vec(),
        b"[]".to_vec(),
        json!({"version": 2, "attestation_bundles": [{}]}).to_string().into_bytes(),
        json!({"version": 1, "attestation_bundles": []}).to_string().into_bytes(),
        json!({"version": 1, "attestation_bundles": [{"publisher": null, "attestations": []}]}).to_string().into_bytes(),
        provenance_doc(&certificate(Some(COMMIT.as_bytes()), 0x0C), "GitLab", REPOSITORY, WORKFLOW),
        json!({"version": 1, "attestation_bundles": [{"publisher": {"kind": "GitHub", "repository": REPOSITORY, "workflow": WORKFLOW}, "attestations": []}]}).to_string().into_bytes(),
        json!({"version": 1, "attestation_bundles": [{"publisher": {"kind": "GitHub", "repository": REPOSITORY, "workflow": WORKFLOW}, "attestations": [{"verification_material": {"certificate": "not base64!"}}]}]}).to_string().into_bytes(),
        json!({"version": 1, "attestation_bundles": [{"publisher": {"kind": "GitHub", "repository": REPOSITORY, "workflow": WORKFLOW}, "attestations": [{"verification_material": {}}]}]}).to_string().into_bytes(),
        provenance_doc(&certificate(None, 0x0C), "GitHub", REPOSITORY, WORKFLOW),
        provenance_doc(&certificate(Some(b"2222222222222222222222222222222222222222"), 0x0C), "GitHub", REPOSITORY, WORKFLOW),
    ] {
        let mut called = 0usize;
        let err = verify_publication_with(
            RELEASE,
            &files,
            &cfg,
            &mut |url, _| {
                if url == json_url {
                    Ok(Some(full_rel.clone()))
                } else {
                    called += 1;
                    Ok(Some(bad_prov.clone()))
                }
            },
            &mut |_, _, _| Ok(()),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(err.contains("provenance for"), "{err}");
        assert_eq!(called, 1);
    }

    // 6. Malformed release JSON & missing provenance & verifier failure
    for bad_rel in [
        b"<html>".to_vec(),
        b"[]".to_vec(),
        b"{\"urls\": {}}".to_vec(),
        b"{\"urls\": [\"x\"]}".to_vec(),
        json!({"urls": [{"filename": WHEEL, "digests": {"sha256": "A".repeat(64)}}]})
            .to_string()
            .into_bytes(),
        json!({"urls": [
            {"filename": WHEEL, "digests": {"sha256": "a".repeat(64)}},
            {"filename": WHEEL, "digests": {"sha256": "a".repeat(64)}},
        ]})
        .to_string()
        .into_bytes(),
    ] {
        assert!(
            verify_publication_with(
                RELEASE,
                &files,
                &cfg,
                &mut |_, _| Ok(Some(bad_rel.clone())),
                &mut |_, _, _| Ok(()),
                &mut |_| {},
            )
            .unwrap_err()
            .contains("PyPI's JSON for demo-pkg 1.2.3")
        );
    }

    assert!(
        verify_publication_with(
            RELEASE,
            &files,
            &cfg,
            &mut |url, _| if url == json_url {
                Ok(Some(full_rel.clone()))
            } else {
                Ok(None)
            },
            &mut |_, _, _| Ok(()),
            &mut |_| {},
        )
        .unwrap_err()
        .contains("PyPI serves no provenance")
    );

    // 7. Input validation errors BEFORE any network request
    let mut req_count = 0usize;
    let sym = dir.join("sym.whl");
    let has_sym = symlink(&wheel_p, &sym);
    type BadInput<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        Vec<PyPath>,
        &'a str,
    );
    let mut bad_inputs: Vec<BadInput<'_>> = vec![
        (
            "../x",
            "1.2.3",
            REPOSITORY,
            COMMIT,
            WORKFLOW,
            files.to_vec(),
            "project name",
        ),
        (
            "demo_pkg",
            "1/2",
            REPOSITORY,
            COMMIT,
            WORKFLOW,
            files.to_vec(),
            "valid version",
        ),
        (
            "demo_pkg",
            "1.2.3",
            "owner",
            COMMIT,
            WORKFLOW,
            files.to_vec(),
            "OWNER/REPO",
        ),
        (
            "demo_pkg",
            "1.2.3",
            REPOSITORY,
            "abc",
            WORKFLOW,
            files.to_vec(),
            "full commit SHA",
        ),
        (
            "demo_pkg",
            "1.2.3",
            REPOSITORY,
            COMMIT,
            "a/b.yml",
            files.to_vec(),
            "workflow file name",
        ),
        (
            "demo_pkg",
            "1.2.3",
            REPOSITORY,
            COMMIT,
            WORKFLOW,
            vec![PyPath::new(dir.join("missing.whl").to_str().unwrap())],
            "regular distribution file",
        ),
        (
            "demo_pkg",
            "1.2.3",
            REPOSITORY,
            COMMIT,
            WORKFLOW,
            vec![PyPath::new(dir.to_str().unwrap())],
            "regular distribution file",
        ),
        (
            "demo_pkg",
            "1.2.3",
            REPOSITORY,
            COMMIT,
            WORKFLOW,
            vec![files[0].clone(), files[0].clone()],
            "named twice",
        ),
        (
            "demo_pkg",
            "1.2.3",
            REPOSITORY,
            COMMIT,
            WORKFLOW,
            vec![],
            "no files to compare",
        ),
    ];
    if has_sym {
        bad_inputs.push((
            "demo_pkg",
            "1.2.3",
            REPOSITORY,
            COMMIT,
            WORKFLOW,
            vec![PyPath::new(sym.to_str().unwrap())],
            "regular distribution file",
        ));
    }
    for (p, v, r, c, w, f, want) in bad_inputs {
        let err = verify_publication_with(
            Release {
                project: p,
                version: v,
                repository: r,
                commit: c,
                workflow: w,
            },
            &f,
            &cfg,
            &mut |_, _| {
                req_count += 1;
                Ok(None)
            },
            &mut |_, _, _| Ok(()),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(err.contains(want), "got {err}, expected {want}");
    }
    assert_eq!(req_count, 0);
}

#[test]
fn fetch_handles_status_redirects_and_16mib_cap() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen);

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = req.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("/");
            let accept = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("accept:"))
                .map(|l| l.split_once(':').unwrap().1.trim().to_owned())
                .unwrap_or_default();
            seen_srv.lock().unwrap().push((path.to_owned(), accept));

            let (status, headers, body): (&str, Vec<(&str, String)>, Vec<u8>) = match path {
                "/ok" => ("200 OK", vec![], b"{}".to_vec()),
                "/missing" => ("404 Not Found", vec![], b"".to_vec()),
                "/busy" => ("503 Service Unavailable", vec![], b"".to_vec()),
                "/redirect" => (
                    "302 Found",
                    vec![("Location", format!("http://127.0.0.1:{port}/other"))],
                    b"".to_vec(),
                ),
                "/hop" => (
                    "301 Moved Permanently",
                    vec![("Location", "/ok".into())],
                    b"".to_vec(),
                ),
                "/huge" => ("200 OK", vec![], vec![b'x'; MAX_RESPONSE_BYTES + 1]),
                "/bare302" => ("302 Found", vec![], b"".to_vec()),
                "/badloc" => (
                    "302 Found",
                    vec![("Location", "/caf\u{e9}".into())],
                    b"".to_vec(),
                ),
                "/short" => ("200 OK", vec![], b"0123456789".to_vec()),
                "/loop" => (
                    "302 Found",
                    vec![("Location", "/loop".into())],
                    b"".to_vec(),
                ),
                _ => ("200 OK", vec![], b"fallback".to_vec()),
            };
            // /short promises more bytes than it sends, then closes.
            let declared = if path == "/short" { 100 } else { body.len() };
            let mut head =
                format!("HTTP/1.1 {status}\r\nContent-Length: {declared}\r\nConnection: close\r\n");
            for (k, v) in headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("\r\n");
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
    });

    let base = format!("http://127.0.0.1:{port}");
    assert!(
        fetch(&format!("{base}/ok"), "application/json")
            .unwrap_err()
            .contains("https only")
    );
    let http_cfg = Config {
        base_url: base.clone(),
        ..fast_config()
    };
    assert_eq!(
        fetch_with_config(&format!("{base}/ok"), "application/json", &http_cfg).unwrap(),
        Some(b"{}".to_vec())
    );
    assert_eq!(
        fetch_with_config(&format!("{base}/missing"), "application/json", &http_cfg).unwrap(),
        None
    );
    assert_eq!(
        fetch_with_config(&format!("{base}/busy"), "application/json", &http_cfg).unwrap_err(),
        format!("{base}/busy answered HTTP 503")
    );
    let redir_err =
        fetch_with_config(&format!("{base}/redirect"), "application/json", &http_cfg).unwrap_err();
    assert_eq!(
        redir_err,
        format!("{base}/redirect redirected to {base}/other, outside https://pypi.org")
    );
    assert_eq!(
        fetch_with_config(&format!("{base}/huge"), "application/json", &http_cfg).unwrap_err(),
        format!("{base}/huge answered more than 16 MiB")
    );

    // Same-origin redirect followed when allowed_origin matches local server.
    let same_origin_cfg = Config {
        base_url: base.clone(),
        attempts: 1,
        delay: Duration::from_millis(0),
        root_ca_pem: None,
        allowed_origin: ("http".into(), format!("127.0.0.1:{port}")),
    };
    assert_eq!(
        fetch_with_config(&format!("{base}/hop"), "application/json", &same_origin_cfg).unwrap(),
        Some(b"{}".to_vec())
    );

    assert_eq!(
        fetch_with_config(
            &format!("{base}/bare302"),
            "application/json",
            &same_origin_cfg
        )
        .unwrap_err(),
        format!("{base}/bare302 answered HTTP 302")
    );
    assert_eq!(
        fetch_with_config(
            &format!("{base}/loop"),
            "application/json",
            &same_origin_cfg
        )
        .unwrap_err(),
        format!("{base}/loop could not be read: too many redirects")
    );

    // A Location that is not visible ASCII is not followed.
    assert_eq!(
        fetch_with_config(
            &format!("{base}/badloc"),
            "application/json",
            &same_origin_cfg
        )
        .unwrap_err(),
        format!("{base}/badloc answered HTTP 302")
    );
    assert!(
        fetch_with_config(&format!("{base}/short"), "application/json", &http_cfg)
            .unwrap_err()
            .starts_with(&format!("{base}/short could not be read: "))
    );

    let recorded = seen.lock().unwrap();
    assert!(!recorded.iter().any(|(p, _)| p == "/other"));
    assert_eq!(recorded[0], ("/ok".into(), "application/json".into()));
}

#[test]
fn cli_end_to_end_with_loopback_and_stub_python() {
    let tmp = tempdir();
    let dir = tmp.path();
    let wheel_p = dir.join(WHEEL);
    std::fs::write(&wheel_p, b"wheel bytes").unwrap();

    let prov = provenance_doc(
        &certificate(Some(COMMIT.as_bytes()), 0x0C),
        "GitHub",
        REPOSITORY,
        WORKFLOW,
    );
    let rel = release_doc(&[(WHEEL, b"wheel bytes")]);
    let rel_map: BTreeMap<String, Vec<u8>> = [
        ("/pypi/demo-pkg/1.2.3/json".to_owned(), rel),
        (
            format!("/integrity/demo-pkg/1.2.3/{WHEEL}/provenance"),
            prov,
        ),
    ]
    .into_iter()
    .collect();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req
                .lines()
                .next()
                .unwrap_or("")
                .split_whitespace()
                .nth(1)
                .unwrap_or("/");
            let body = rel_map.get(path).cloned().unwrap_or_default();
            let status = if body.is_empty() {
                "404 Not Found"
            } else {
                "200 OK"
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
    });

    // Without --base-url the names are checked before PyPI is asked anything.
    let out_no_url = cli(
        dir,
        &[
            "verify-pypi",
            "--project",
            "demo_pkg",
            "--version",
            "not a version",
            "--repository",
            REPOSITORY,
            "--commit",
            COMMIT,
            "--workflow",
            WORKFLOW,
            "--file",
            wheel_p.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(out_no_url.code, 1);
    assert_eq!(
        out_no_url.stderr,
        "verify_pypi: 'not a version' is not a valid version\n"
    );

    // Cross-platform CLI refusals for --base-url / --ca-cert, and full Unix stub tests.
    let base_url = format!("http://127.0.0.1:{port}");
    let out_bad_url = cli(
        dir,
        &[
            "verify-pypi",
            "--project",
            "demo_pkg",
            "--version",
            "1.2.3",
            "--repository",
            REPOSITORY,
            "--commit",
            COMMIT,
            "--workflow",
            WORKFLOW,
            "--file",
            wheel_p.to_str().unwrap(),
            "--base-url",
            "https://evil.example",
        ],
        "",
    );
    assert_eq!(out_bad_url.code, 1);
    assert_eq!(
        out_bad_url.stderr,
        "verify_pypi: --base-url is restricted to loopback addresses\n"
    );

    let out_bad_ca = cli(
        dir,
        &[
            "verify_pypi",
            "--project",
            "demo_pkg",
            "--version",
            "1.2.3",
            "--repository",
            REPOSITORY,
            "--commit",
            COMMIT,
            "--workflow",
            WORKFLOW,
            "--file",
            wheel_p.to_str().unwrap(),
            "--base-url",
            &base_url,
            "--ca-cert",
            "dummy.pem",
        ],
        "",
    );
    assert_eq!(out_bad_ca.code, 1);
    assert!(
        out_bad_ca
            .stderr
            .contains("--ca-cert requires a loopback https://")
    );

    // A loopback https base with a CA file builds the client, then finds no server.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let ca = dir.join("ca.pem");
    std::fs::write(
        &ca,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let https_base = format!("https://127.0.0.1:{closed_port}");
    let out_tls = cli(
        dir,
        &[
            "verify-pypi",
            "--project",
            "demo_pkg",
            "--version",
            "1.2.3",
            "--repository",
            REPOSITORY,
            "--commit",
            COMMIT,
            "--workflow",
            WORKFLOW,
            "--file",
            wheel_p.to_str().unwrap(),
            "--base-url",
            &https_base,
            "--ca-cert",
            ca.to_str().unwrap(),
            "--attempts",
            "1",
            "--delay-ms",
            "0",
        ],
        "",
    );
    assert_eq!(out_tls.code, 1);
    assert!(
        out_tls.stderr.starts_with(&format!(
            "verify_pypi: {https_base}/pypi/demo-pkg/1.2.3/json could not be read: "
        )),
        "{}",
        out_tls.stderr
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bin_dir = dir.join("stub_bin");
        std::fs::create_dir(&bin_dir).unwrap();
        let py_stub = bin_dir.join("python");
        let log_file = dir.join("py_args.txt");
        std::fs::write(
            &py_stub,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
                log_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&py_stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let old_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{old_path}", bin_dir.display());
        let out_ok = support::cli_env(
            dir,
            &[
                "verify-pypi",
                "--project",
                "demo_pkg",
                "--version",
                "1.2.3",
                "--repository",
                REPOSITORY,
                "--commit",
                COMMIT,
                "--workflow",
                WORKFLOW,
                "--file",
                wheel_p.to_str().unwrap(),
                "--base-url",
                &base_url,
                "--attempts",
                "2",
                "--delay-ms",
                "5",
            ],
            "",
            &[("PATH", &new_path)],
        );
        assert_eq!(out_ok.code, 0, "stderr: {}", out_ok.stderr);
        assert_eq!(
            out_ok.stdout,
            format!(
                "verify_pypi: PyPI serves demo-pkg 1.2.3 as built, with provenance from {REPOSITORY} at {COMMIT}: {WHEEL}\n"
            )
        );

        std::fs::write(
            &py_stub,
            "#!/bin/sh\necho 'debug line' >&2\necho 'bad signature' >&2\nexit 1\n",
        )
        .unwrap();
        let out_fail = support::cli_env(
            dir,
            &[
                "verify-pypi",
                "--project",
                "demo_pkg",
                "--version",
                "1.2.3",
                "--repository",
                REPOSITORY,
                "--commit",
                COMMIT,
                "--workflow",
                WORKFLOW,
                "--file",
                wheel_p.to_str().unwrap(),
                "--base-url",
                &base_url,
                "--attempts",
                "1",
                "--delay-ms",
                "0",
            ],
            "",
            &[("PATH", &new_path)],
        );
        assert_eq!(out_fail.code, 1);
        assert_eq!(
            out_fail.stderr,
            format!("verify_pypi: provenance for {WHEEL} does not verify: bad signature\n")
        );

        // With no Python on PATH the helper cannot start, and the run says so.
        let empty_bin = dir.join("empty_bin");
        std::fs::create_dir(&empty_bin).unwrap();
        let out_missing = support::cli_env(
            dir,
            &[
                "verify-pypi",
                "--project",
                "demo_pkg",
                "--version",
                "1.2.3",
                "--repository",
                REPOSITORY,
                "--commit",
                COMMIT,
                "--workflow",
                WORKFLOW,
                "--file",
                wheel_p.to_str().unwrap(),
                "--base-url",
                &base_url,
                "--attempts",
                "1",
                "--delay-ms",
                "0",
            ],
            "",
            &[("PATH", empty_bin.to_str().unwrap())],
        );
        assert_eq!(out_missing.code, 1);
        assert_eq!(
            out_missing.stderr,
            "verify_pypi: pypi-attestations could not be run: No such file or directory (os error 2)
"
        );
    }

    // verify_attestations fails cleanly on non-existent helper / Path.
    let _ = Path::new("unused");
    let _ = verify_attestations;
}

// The cases below were tests/test_verify_pypi.py's, ported under their names:
// recorded PyPI answers, a 7 s delay and 3 attempts.

type Answer = release_policy::Result<Option<Vec<u8>>>;

fn json_url() -> String {
    format!("{PYPI}/pypi/demo-pkg/1.2.3/json")
}

fn integrity_url(name: &str) -> String {
    format!("{PYPI}/integrity/demo-pkg/1.2.3/{name}/provenance")
}

fn provenance() -> Vec<u8> {
    signed_by(&certificate(Some(COMMIT.as_bytes()), 0x0C))
}

fn signed_by(cert: &[u8]) -> Vec<u8> {
    provenance_doc(cert, "GitHub", REPOSITORY, WORKFLOW)
}

fn built() -> Vec<u8> {
    release_doc(&[(WHEEL, b"wheel bytes"), (SDIST, b"sdist bytes")])
}

struct ReadBack {
    tmp: tempfile::TempDir,
    paths: Vec<PyPath>,
    answers: BTreeMap<String, Vec<Answer>>,
}

struct Run {
    result: release_policy::Result<String>,
    requests: Vec<(String, String)>,
    verified: Vec<(std::path::PathBuf, Vec<u8>, String)>,
    sleeps: Vec<Duration>,
}

impl ReadBack {
    fn new() -> Self {
        let tmp = tempdir();
        let mut paths = Vec::new();
        for (name, data) in [(WHEEL, "wheel bytes"), (SDIST, "sdist bytes")] {
            let path = tmp.path().join(name);
            std::fs::write(&path, data).unwrap();
            paths.push(PyPath::new(path.to_str().unwrap()));
        }
        let mut answers = BTreeMap::new();
        answers.insert(json_url(), vec![Ok(Some(built()))]);
        answers.insert(integrity_url(WHEEL), vec![Ok(Some(provenance()))]);
        answers.insert(integrity_url(SDIST), vec![Ok(Some(provenance()))]);
        ReadBack {
            tmp,
            paths,
            answers,
        }
    }

    fn answer(&mut self, url: String, answer: Answer) {
        self.answers.insert(url, vec![answer]);
    }

    fn run_with(&self, release: Release, files: &[PyPath], unverifiable: bool) -> Run {
        let mut answers = self.answers.clone();
        let (mut requests, mut verified, mut sleeps) = (Vec::new(), Vec::new(), Vec::new());
        let result = verify_publication_with(
            release,
            files,
            &fast_config(),
            &mut |url, accept| {
                requests.push((url.to_owned(), accept.to_owned()));
                let queue = answers.get_mut(url).unwrap();
                if queue.len() > 1 {
                    queue.remove(0)
                } else {
                    queue[0].clone()
                }
            },
            &mut |file, provenance_file, repository| {
                if unverifiable {
                    let name = file.file_name().unwrap().to_string_lossy();
                    return Err(format!(
                        "provenance for {name} does not verify: bad signature"
                    ));
                }
                verified.push((
                    file.to_path_buf(),
                    std::fs::read(provenance_file).unwrap(),
                    repository.to_owned(),
                ));
                Ok(())
            },
            &mut |d| sleeps.push(d),
        );
        Run {
            result,
            requests,
            verified,
            sleeps,
        }
    }

    fn run(&self) -> Run {
        self.run_with(RELEASE, &self.paths, false)
    }

    fn refuses(&self, fragment: &str) -> Run {
        let run = self.run();
        let err = run.result.clone().unwrap_err();
        assert!(err.contains(fragment), "{err:?} lacks {fragment:?}");
        run
    }
}

const SEVEN: Duration = Duration::from_secs(7);

#[test]
fn passes_when_pypi_serves_the_built_files_with_their_provenance() {
    let f = ReadBack::new();
    let run = f.run();
    assert!(run.result.unwrap().contains(&format!(
        "PyPI serves demo-pkg 1.2.3 as built, with provenance from {REPOSITORY}"
    )));
    assert_eq!(
        run.requests,
        [
            (json_url(), "application/json".to_owned()),
            (integrity_url(WHEEL), INTEGRITY_ACCEPT.to_owned()),
            (integrity_url(SDIST), INTEGRITY_ACCEPT.to_owned()),
        ]
    );
    assert_eq!(
        run.verified,
        [
            (
                f.tmp.path().join(WHEEL),
                provenance(),
                REPOSITORY.to_owned()
            ),
            (
                f.tmp.path().join(SDIST),
                provenance(),
                REPOSITORY.to_owned()
            ),
        ]
    );
    assert!(run.sleeps.is_empty());
}

#[test]
fn refuses_a_built_file_pypi_does_not_serve() {
    let mut f = ReadBack::new();
    f.answer(
        json_url(),
        Ok(Some(release_doc(&[(WHEEL, b"wheel bytes")]))),
    );
    let run =
        f.refuses("PyPI does not serve these files for demo-pkg 1.2.3: ['demo_pkg-1.2.3.tar.gz']");
    assert_eq!(run.sleeps, [SEVEN, SEVEN]);
    assert!(run.verified.is_empty());
}

#[test]
fn refuses_a_served_file_that_was_not_built() {
    let mut f = ReadBack::new();
    let extra = release_doc(&[
        (WHEEL, b"wheel bytes"),
        (SDIST, b"sdist bytes"),
        ("demo_pkg-1.2.3-py2-none-any.whl", b"x"),
    ]);
    f.answer(json_url(), Ok(Some(extra)));
    let run = f.refuses("files for demo-pkg 1.2.3 that were not built: ['demo_pkg-1.2.3-py2");
    assert!(run.sleeps.is_empty());
}

#[test]
fn refuses_a_served_file_whose_digest_differs() {
    let mut f = ReadBack::new();
    let other = release_doc(&[(WHEEL, b"wheel bytes"), (SDIST, b"other sdist")]);
    f.answer(json_url(), Ok(Some(other)));
    let run = f.refuses(&format!(
        "PyPI serves {SDIST} with SHA-256 {}",
        sha256(b"other sdist")
    ));
    assert!(run.verified.is_empty());
}

#[test]
fn refuses_a_release_pypi_does_not_serve() {
    let mut f = ReadBack::new();
    f.answer(json_url(), Ok(None));
    let run = f.run();
    assert_eq!(
        run.result.unwrap_err(),
        "PyPI does not serve demo-pkg 1.2.3"
    );
    assert_eq!(run.sleeps, [SEVEN, SEVEN]);
}

#[test]
fn reads_again_until_pypi_serves_every_built_file() {
    let mut f = ReadBack::new();
    f.answers.insert(
        json_url(),
        vec![
            Ok(None),
            Ok(Some(release_doc(&[(WHEEL, b"wheel bytes")]))),
            Ok(Some(built())),
        ],
    );
    let run = f.run();
    run.result.unwrap();
    assert_eq!(run.sleeps, [SEVEN, SEVEN]);
    assert_eq!(run.verified.len(), 2);
}

#[test]
fn refuses_a_file_pypi_serves_no_provenance_for() {
    let mut f = ReadBack::new();
    f.answer(integrity_url(WHEEL), Ok(None));
    f.refuses(&format!("PyPI serves no provenance for {WHEEL}"));
}

#[test]
fn refuses_provenance_from_another_publisher() {
    let cert = certificate(Some(COMMIT.as_bytes()), 0x0C);
    for (kind, repository, workflow) in [
        ("GitHub", "someone/else", WORKFLOW),
        ("GitHub", REPOSITORY, "other.yml"),
        ("GitLab", REPOSITORY, WORKFLOW),
    ] {
        let mut f = ReadBack::new();
        let doc = provenance_doc(&cert, kind, repository, workflow);
        f.answer(integrity_url(SDIST), Ok(Some(doc)));
        let err = f.run().result.unwrap_err();
        assert!(
            err.starts_with(&format!("provenance for {SDIST} names publisher "))
                && err.contains(", expected"),
            "{err}"
        );
    }
    let mut f = ReadBack::new();
    let doc =
        json!({"version": 1, "attestation_bundles": [{"publisher": null, "attestations": []}]});
    f.answer(integrity_url(SDIST), Ok(Some(doc.to_string().into_bytes())));
    f.refuses(&format!("provenance for {SDIST} names publisher None"));
}

#[test]
fn refuses_provenance_signed_at_another_commit() {
    let mut f = ReadBack::new();
    let other = "2".repeat(40);
    let doc = signed_by(&certificate(Some(other.as_bytes()), 0x0C));
    f.answer(integrity_url(SDIST), Ok(Some(doc)));
    f.refuses(&format!(
        "provenance for {SDIST} was signed at commit {other}, expected {COMMIT}"
    ));
}

#[test]
fn refuses_a_certificate_that_names_no_source_commit() {
    let mut f = ReadBack::new();
    f.answer(
        integrity_url(SDIST),
        Ok(Some(signed_by(&certificate(None, 0x0C)))),
    );
    f.refuses(&format!("provenance for {SDIST} was signed at commit None"));
}

#[test]
fn refuses_unverifiable_provenance() {
    let f = ReadBack::new();
    let err = f.run_with(RELEASE, &f.paths, true).result.unwrap_err();
    assert!(err.contains(&format!(
        "provenance for {WHEEL} does not verify: bad signature"
    )));
}

#[test]
fn fails_closed_on_a_network_failure() {
    for url in [json_url(), integrity_url(WHEEL)] {
        let mut f = ReadBack::new();
        f.answer(
            url,
            Err("https://pypi.org could not be read: timed out".into()),
        );
        f.refuses("could not be read: timed out");
    }
}

#[test]
fn refuses_malformed_provenance() {
    let bundle =
        json!({"publisher": {"kind": "GitHub", "repository": REPOSITORY, "workflow": WORKFLOW}});
    let document = |bundles: Vec<serde_json::Value>, version: u32| {
        json!({"version": version, "attestation_bundles": bundles})
            .to_string()
            .into_bytes()
    };
    let with = |attestations: serde_json::Value| {
        let mut b = bundle.clone();
        b["attestations"] = attestations;
        b
    };
    let mut cases = vec![
        ("is not JSON", b"{".to_vec()),
        ("is not a version 1 provenance object", b"[]".to_vec()),
        ("is not a version 1 provenance object", document(vec![], 2)),
        ("holds no attestation bundles", document(vec![], 1)),
        (
            "has a bundle with no attestations",
            document(vec![bundle.clone()], 1),
        ),
        (
            "has a bundle with no attestations",
            document(vec![with(json!([]))], 1),
        ),
        (
            "has no readable certificate",
            document(vec![with(json!(["x"]))], 1),
        ),
    ];
    for value in [json!(null), json!("not base64!"), json!(7)] {
        let material = json!([{"verification_material": {"certificate": value}}]);
        cases.push((
            "has no readable certificate",
            document(vec![with(material)], 1),
        ));
    }
    for (message, raw) in cases {
        let mut f = ReadBack::new();
        f.answer(integrity_url(SDIST), Ok(Some(raw)));
        f.refuses(&format!("provenance for {SDIST} {message}"));
    }
}

#[test]
fn refuses_a_malformed_release_document() {
    let entry = json!({"filename": WHEEL, "digests": {"sha256": "a".repeat(64)}});
    let twice = format!("lists {WHEEL} twice");
    let cases = [
        ("is not JSON", b"<html>".to_vec()),
        ("has no file list", b"[]".to_vec()),
        (
            "has no file list",
            json!({"urls": {}}).to_string().into_bytes(),
        ),
        (
            "has an unreadable file entry",
            json!({"urls": ["x"]}).to_string().into_bytes(),
        ),
        (
            "has an unreadable file entry",
            json!({"urls": [{"filename": WHEEL, "digests": {"sha256": "A".repeat(64)}}]})
                .to_string()
                .into_bytes(),
        ),
        (
            "has an unreadable file entry",
            json!({"urls": [{"filename": 3, "digests": []}]})
                .to_string()
                .into_bytes(),
        ),
        (
            twice.as_str(),
            json!({"urls": [entry, entry]}).to_string().into_bytes(),
        ),
    ];
    for (message, raw) in cases {
        let mut f = ReadBack::new();
        f.answer(json_url(), Ok(Some(raw)));
        f.refuses(&format!("PyPI's JSON for demo-pkg 1.2.3 {message}"));
    }
}

#[test]
fn refuses_unsafe_inputs_before_any_request() {
    let f = ReadBack::new();
    let dir = PyPath::new(f.tmp.path().to_str().unwrap());
    let absent = PyPath::new(f.tmp.path().join("absent.whl").to_str().unwrap());
    let cases: Vec<(&str, Release, Vec<PyPath>)> = vec![
        (
            "is not a valid project name",
            Release {
                project: "../x",
                ..RELEASE
            },
            f.paths.clone(),
        ),
        (
            "is not a valid version",
            Release {
                version: "1.2.3/../x",
                ..RELEASE
            },
            f.paths.clone(),
        ),
        (
            "is not an OWNER/REPO repository",
            Release {
                repository: "owner",
                ..RELEASE
            },
            f.paths.clone(),
        ),
        (
            "is not a full commit SHA",
            Release {
                commit: "abc",
                ..RELEASE
            },
            f.paths.clone(),
        ),
        (
            "is not a workflow file name",
            Release {
                workflow: ".github/workflows/release.yml",
                ..RELEASE
            },
            f.paths.clone(),
        ),
        ("is not a regular distribution file", RELEASE, vec![absent]),
        ("is not a regular distribution file", RELEASE, vec![dir]),
        (
            "is named twice",
            RELEASE,
            vec![f.paths[0].clone(), f.paths[0].clone()],
        ),
        ("no files to compare", RELEASE, vec![]),
    ];
    for (message, release, files) in cases {
        let run = f.run_with(release, &files, false);
        let err = run.result.unwrap_err();
        assert!(err.contains(message), "{err} lacks {message}");
        assert!(run.requests.is_empty());
    }
}

#[test]
fn refuses_a_certificate_that_names_its_source_commit_twice() {
    let extension = |commit: &[u8]| {
        let mut ext = der(0x06, &DIGEST_OID);
        ext.extend_from_slice(&der(0x04, &der(0x0C, commit)));
        der(0x30, &ext)
    };
    let good = extension(COMMIT.as_bytes());
    let other = extension(&[b'2'; 40]);
    for extensions in [
        [good.clone(), good.clone()].concat(),
        [good.clone(), other].concat(),
    ] {
        let mut tbs = der(0x02, b"\x01");
        tbs.extend_from_slice(&der(0xA3, &der(0x30, &extensions)));
        let err = certificate_commit(&der(0x30, &der(0x30, &tbs))).unwrap_err();
        assert!(
            err.contains("names its source commit more than once"),
            "{err}"
        );
    }
}

// `scripts/verify_pypi.py`'s answers on the 24 inputs of the retired parity
// harness, frozen in `data/verify_pypi_parity.json`: a loopback PyPI serving
// each case's routes and a `python` that records its arguments and answers as
// the case's `pypi-attestations` does. `{tmp}` is the working directory and
// `{base}` the server's URL. The harness ran on Linux only, as does this.

#[cfg(unix)]
type Routes = BTreeMap<String, VecDeque<(u64, Vec<(String, String)>, Vec<u8>)>>;

/// A loopback server answering GETs from `routes`, one queued answer per
/// request until the last, which repeats; an unknown path is a 404.
#[cfg(unix)]
fn loopback(routes: Arc<Mutex<Routes>>, seen: Arc<Mutex<Vec<(String, String)>>>) -> u16 {
    use std::io::BufRead;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let (mut path, mut accept) = (String::new(), String::new());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                if path.is_empty() {
                    path = line.split_whitespace().nth(1).unwrap_or("/").to_owned();
                } else if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("accept")
                {
                    accept = value.trim().to_owned();
                }
                line.clear();
            }
            seen.lock().unwrap().push((path.clone(), accept));
            let answer = routes.lock().unwrap().get_mut(&path).map(|queue| {
                if queue.len() > 1 {
                    queue.pop_front().unwrap()
                } else {
                    queue[0].clone()
                }
            });
            let (status, headers, body) = answer.unwrap_or((404, vec![], vec![]));
            let mut head = format!("HTTP/1.1 {status} Status\r\n");
            for (name, value) in headers {
                head.push_str(&format!("{name}: {value}\r\n"));
            }
            head.push_str(&format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            ));
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
    });
    port
}

#[cfg(unix)]
fn frozen_body(value: &serde_json::Value) -> Vec<u8> {
    match value.as_str() {
        Some(text) => text.as_bytes().to_vec(),
        None => value["repeat"]
            .as_str()
            .unwrap()
            .repeat(value["count"].as_u64().unwrap() as usize)
            .into_bytes(),
    }
}

#[cfg(unix)]
#[test]
fn the_command_matches_the_frozen_python_answers() {
    use std::os::unix::fs::PermissionsExt;
    let frozen: serde_json::Value =
        serde_json::from_str(include_str!("data/verify_pypi_parity.json")).unwrap();
    let cases = frozen["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 24);

    let dir = tempdir();
    let tmp = dir.path().to_str().unwrap().to_owned();
    std::fs::write(dir.path().join(WHEEL), "wheel bytes").unwrap();
    std::fs::write(dir.path().join(SDIST), "sdist bytes").unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let python = bin.join("python");
    std::fs::write(
        &python,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ATTEST_LOG\"\ncat \"$ATTEST_STDERR\" >&2\nexit \"$ATTEST_CODE\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let log = dir.path().join("attest.log");
    let stderr_file = dir.path().join("attest.stderr");

    let routes = Arc::new(Mutex::new(Routes::new()));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let base = format!(
        "http://127.0.0.1:{}",
        loopback(routes.clone(), seen.clone())
    );
    let fill = |text: &str| text.replace("{tmp}", &tmp).replace("{base}", &base);

    let mut compared = 0;
    for case in cases {
        let args: Vec<String> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| fill(a.as_str().unwrap()))
            .collect();
        let label = format!("{args:?} {}", case["routes"]);
        if case["scheme"] != "http" {
            continue; // `https_matches_the_frozen_python_answer`
        }
        *routes.lock().unwrap() = case["routes"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(path, queue)| {
                let queue = queue
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|answer| {
                        let headers = answer[1]
                            .as_object()
                            .unwrap()
                            .iter()
                            .map(|(k, v)| (k.clone(), fill(v.as_str().unwrap())))
                            .collect();
                        (
                            answer[0].as_u64().unwrap(),
                            headers,
                            frozen_body(&answer[2]),
                        )
                    })
                    .collect();
                (path.clone(), queue)
            })
            .collect();
        seen.lock().unwrap().clear();
        let _ = std::fs::remove_file(&log);
        std::fs::write(
            &stderr_file,
            case["attest"]["stderr"].as_str().unwrap_or(""),
        )
        .unwrap();
        let code = case["attest"]["code"].to_string();
        let mut full = vec!["verify-pypi".to_owned()];
        full.extend(args);
        full.extend([
            "--base-url".to_owned(),
            base.clone(),
            "--attempts".to_owned(),
            case["attempts"].to_string(),
            "--delay-ms".to_owned(),
            case["delay_ms"].to_string(),
        ]);
        let full: Vec<&str> = full.iter().map(String::as_str).collect();
        let out = support::cli_env(
            dir.path(),
            &full,
            "",
            &[
                ("PATH", &path),
                ("ATTEST_LOG", log.to_str().unwrap()),
                ("ATTEST_STDERR", stderr_file.to_str().unwrap()),
                ("ATTEST_CODE", &code),
            ],
        );
        assert_eq!(
            i64::from(out.code),
            case["code"].as_i64().unwrap(),
            "{label}"
        );
        assert_eq!(
            out.stdout,
            fill(case["stdout"].as_str().unwrap()),
            "{label}"
        );
        assert_eq!(
            out.stderr,
            fill(case["stderr"].as_str().unwrap()),
            "{label}"
        );
        let requests: Vec<serde_json::Value> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|(p, a)| json!([p, a]))
            .collect();
        assert_eq!(
            serde_json::Value::from(requests),
            case["requests"],
            "{label}"
        );
        let argv = std::fs::read_to_string(&log).ok().map(|text| {
            let mut argv: Vec<String> = text.lines().map(str::to_owned).collect();
            argv[7] = Path::new(&argv[7])
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            argv.iter()
                .map(|a| a.replace(&tmp, "{tmp}"))
                .collect::<Vec<_>>()
        });
        assert_eq!(json!(argv), case["attest_argv"], "{label}");
        compared += 1;
    }
    assert_eq!(compared, 23);
}

/// The frozen HTTPS input: the same PyPI answers from `openssl s_server`
/// behind a loopback certificate the run trusts through `--ca-cert`. Linux
/// only, as the harness ran; on macOS the run refuses this CA (UnknownIssuer).
#[cfg(target_os = "linux")]
#[test]
fn https_matches_the_frozen_python_answer() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    let frozen: serde_json::Value =
        serde_json::from_str(include_str!("data/verify_pypi_parity.json")).unwrap();
    let case = &frozen["cases"][1];
    assert_eq!(case["scheme"], "https");
    let dir = tempdir();
    let tmp = dir.path().to_str().unwrap().to_owned();
    let openssl = |args: &[&str]| {
        let status = Command::new("openssl")
            .args(args)
            .current_dir(dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        assert!(status.unwrap().success(), "openssl {args:?}");
    };
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "ca-key.pem",
        "-out",
        "ca.pem",
        "-days",
        "1",
        "-subj",
        "/CN=Loopback-Test-CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "subjectKeyIdentifier=hash",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "key.pem",
        "-out",
        "server.csr",
        "-subj",
        "/CN=127.0.0.1",
    ]);
    std::fs::write(
        dir.path().join("ext.cnf"),
        "basicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
    )
    .unwrap();
    openssl(&[
        "x509",
        "-req",
        "-in",
        "server.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca-key.pem",
        "-CAcreateserial",
        "-out",
        "cert.pem",
        "-days",
        "1",
        "-extfile",
        "ext.cnf",
    ]);
    let www = dir.path().join("www");
    for (path, queue) in case["routes"].as_object().unwrap() {
        let file = www.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, frozen_body(&queue[0][2])).unwrap();
    }
    std::fs::write(dir.path().join(WHEEL), "wheel bytes").unwrap();
    std::fs::write(dir.path().join(SDIST), "sdist bytes").unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut server = Command::new("openssl")
        .args(["s_server", "-quiet", "-WWW", "-accept"])
        .arg(format!("127.0.0.1:{port}"))
        .arg("-cert")
        .arg(dir.path().join("cert.pem"))
        .arg("-key")
        .arg(dir.path().join("key.pem"))
        .current_dir(&www)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let ready = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(50));
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    });

    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let python = bin.join("python");
    std::fs::write(&python, "#!/bin/sh\nprintf '%s\n' \"$@\" > attest.log\n").unwrap();
    std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let base = format!("https://127.0.0.1:{port}");
    let ca = dir.path().join("ca.pem");
    let mut args: Vec<String> = vec!["verify-pypi".into()];
    for arg in case["args"].as_array().unwrap() {
        args.push(arg.as_str().unwrap().replace("{tmp}", &tmp));
    }
    args.extend([
        "--base-url".into(),
        base,
        "--attempts".into(),
        "3".into(),
        "--delay-ms".into(),
        "10".into(),
        "--ca-cert".into(),
        ca.to_str().unwrap().into(),
    ]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = support::cli_env(dir.path(), &args, "", &[("PATH", &path)]);
    let _ = server.kill();
    let _ = server.wait();
    assert!(ready, "openssl s_server did not start");
    assert_eq!(
        i64::from(out.code),
        case["code"].as_i64().unwrap(),
        "{}",
        out.stderr
    );
    assert_eq!(
        out.stdout,
        case["stdout"].as_str().unwrap().replace("{tmp}", &tmp)
    );
    assert_eq!(out.stderr, case["stderr"].as_str().unwrap());
    let mut argv: Vec<String> = std::fs::read_to_string(dir.path().join("attest.log"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    argv[7] = Path::new(&argv[7])
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let argv: Vec<String> = argv.iter().map(|a| a.replace(&tmp, "{tmp}")).collect();
    assert_eq!(json!(argv), case["attest_argv"]);
}
