// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit, extractor and CLI tests for `audit-binary-canaries`
//! (retired `scripts/audit_binary_canaries.sh`).
mod support;

use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder};
use release_policy::audit::{
    AuditResult, CmdOutput, CommandRunner, Io,
    canaries::{
        SIGNER_WORKFLOW, audit_binary_canaries_with, is_safe_asset_name, is_target_archive,
        load_binary_canaries, parse_sha256sums,
    },
    extract::{extract_archive, extract_tar_gz_bounded, find_executables, is_executable_magic},
    extract_zip::{extract_zip_bounded, extract_zip_with_limits},
    rustsec::CargoEnv,
};
use release_policy::common::sha256;
use serde_json::{Value, json};
use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use support::{FakeGh, cli_env, rule, tempdir};

fn tar_header(name: &str, prefix: &str, typeflag: u8, size: usize) -> [u8; 512] {
    let mut blk = [0u8; 512];
    blk[..name.len()].copy_from_slice(name.as_bytes());
    blk[100..108].copy_from_slice(b"0000755\0");
    blk[108..116].copy_from_slice(b"0000000\0");
    blk[116..124].copy_from_slice(b"0000000\0");
    blk[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    blk[136..148].copy_from_slice(b"00000000000\0");
    blk[148..156].fill(b' ');
    blk[156] = typeflag;
    blk[257..263].copy_from_slice(b"ustar\0");
    blk[263..265].copy_from_slice(b"00");
    blk[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let sum: u32 = blk.iter().map(|&b| u32::from(b)).sum();
    blk[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    blk
}

fn push_tar_entry(raw: &mut Vec<u8>, name: &str, prefix: &str, typeflag: u8, data: &[u8]) {
    raw.extend_from_slice(&tar_header(name, prefix, typeflag, data.len()));
    raw.extend_from_slice(data);
    let pad = (512 - (data.len() % 512)) % 512;
    raw.resize(raw.len() + pad, 0);
}

fn write_tar_gz(path: &Path, entries: &[(&str, &str, u8, &[u8])]) {
    let mut raw = Vec::new();
    for &(name, prefix, kind, data) in entries {
        push_tar_entry(&mut raw, name, prefix, kind, data);
    }
    raw.resize(raw.len() + 1024, 0);
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw).unwrap();
    std::fs::write(path, enc.finish().unwrap()).unwrap();
}

fn build_zip(entries: &[(&str, &[u8], u16, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data, method, ext_attr) in entries {
        let local_off = out.len() as u32;
        let crc = crc32fast::hash(data);
        let compressed = if method == 8 {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        } else {
            data.to_vec()
        };
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&compressed);

        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&0x031Eu16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&ext_attr.to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    let cd_len = cd.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Move a one-entry `zip`'s CRC and sizes into a data descriptor (flag bit 3).
fn with_descriptor(zip: &[u8]) -> Vec<u8> {
    let mut out = zip.to_vec();
    let cd = out.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    out[6] |= 0x08;
    out[14..26].fill(0);
    out[cd + 8] |= 0x08;
    let eocd = out.len() - 22;
    out[eocd + 16..eocd + 20].copy_from_slice(&(cd as u32 + 16).to_le_bytes());
    let mut descriptor = b"PK\x07\x08".to_vec();
    descriptor.extend_from_slice(&out[cd + 16..cd + 28]);
    out.splice(cd..cd, descriptor);
    out
}

/// Extract `raw` as a ZIP into a fresh directory and return any refusal.
fn zip_refusal(raw: &[u8]) -> Option<String> {
    let dir = tempdir();
    let (path, dest) = (dir.path().join("case.zip"), dir.path().join("out"));
    std::fs::write(&path, raw).unwrap();
    std::fs::create_dir(&dest).unwrap();
    extract_archive(&path, &dest).err().map(|e| e.message)
}

fn canary_json(families: Value) -> String {
    json!({"schema": 1, "families": families}).to_string()
}

fn valid_entry() -> Value {
    json!({
        "family": "binary",
        "repository": "ryanduguid/example",
        "evidence": {
            "ref": "v1.2.3",
            "head_sha": "3".repeat(40),
            "policy_sha": "2".repeat(40),
        }
    })
}

struct CanaryFixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    release: PathBuf,
    manifest: PathBuf,
    cargo_home: PathBuf,
}

impl CanaryFixture {
    fn new() -> Self {
        let tmp = tempdir();
        let root = tmp.path().to_path_buf();
        let release = root.join("release");
        let cargo_home = root.join("cargo-home");
        std::fs::create_dir_all(&release).unwrap();
        std::fs::create_dir_all(&cargo_home).unwrap();
        let elf: &[u8] = b"\x7fELF fabricated";
        let macho: &[u8] = b"\xcf\xfa\xed\xfe fabricated";
        let pe: &[u8] = b"MZ fabricated";
        let doc: &[u8] = b"licence\n";

        // PAX tar.gz (with strict byte-framed `x` and `g` headers, plus directory `5`).
        let pax = b"16 path=example\n11 size=15\n11 mtime=1\n";
        write_tar_gz(
            &release.join("example-1.2.3-x86_64-unknown-linux-musl.tar.gz"),
            &[
                ("pax_global", "", b'g', b"11 foo=bar\n"),
                ("docs/", "", b'5', b""),
                ("PaxHeaders/example", "", b'x', pax),
                ("ignored", "", b'0', elf),
                ("example-helper", "", b'0', elf),
                ("LICENSE", "", b'0', doc),
            ],
        );
        // GNU long name tar.gz (`L`) + prefix USTAR.
        write_tar_gz(
            &release.join("example-1.2.3-x86_64-apple-darwin.tar.gz"),
            &[
                ("././@LongLink", "", b'L', b"example\0"),
                ("short", "", b'0', macho),
                ("LICENSE", "", b'0', doc),
            ],
        );
        // Deflated ZIP + stored ZIP.
        std::fs::write(
            release.join("example-1.2.3-x86_64-pc-windows-msvc.zip"),
            build_zip(&[
                ("docs/", b"", 0, 0),
                ("example.exe", pe, 8, 0),
                ("LICENSE", doc, 0, 0),
            ]),
        )
        .unwrap();
        // Source tarball (must be ignored by is_target_archive).
        write_tar_gz(
            &release.join("example-1.2.3.tar.gz"),
            &[("src.rs", "", b'0', elf)],
        );
        std::fs::write(release.join("example-1.2.3.intoto.jsonl"), "{}\n").unwrap();

        let manifest = root.join("canaries.json");
        let python_entry = json!({
            "family": "python",
            "repository": "ryanduguid/other",
            "evidence": {"ref": "v1.0.0", "head_sha": "1".repeat(40), "policy_sha": "1".repeat(40)}
        });
        std::fs::write(&manifest, canary_json(json!([valid_entry(), python_entry]))).unwrap();

        let fixture = Self {
            _tmp: tmp,
            root,
            release,
            manifest,
            cargo_home,
        };
        fixture.write_sums(true);
        fixture
    }

    fn write_sums(&self, trailing_newline: bool) {
        let mut names: Vec<String> = std::fs::read_dir(&self.release)
            .unwrap()
            .filter_map(|e| {
                let n = e.unwrap().file_name().to_string_lossy().into_owned();
                (n.ends_with(".tar.gz") || n.ends_with(".zip")).then_some(n)
            })
            .collect();
        names.sort();
        let mut lines = Vec::new();
        for name in names {
            let digest = sha256(&std::fs::read(self.release.join(&name)).unwrap());
            lines.push(format!("{digest}  {name}"));
        }
        let mut content = lines.join("\n");
        if trailing_newline {
            content.push('\n');
        }
        std::fs::write(self.release.join("SHA256SUMS"), content).unwrap();
    }
}

struct MockCanaryRunner {
    release: PathBuf,
    case: &'static str,
    gh_calls: Vec<Vec<String>>,
    audit_calls: Vec<Vec<String>>,
}

impl MockCanaryRunner {
    fn new(release: PathBuf, case: &'static str) -> Self {
        Self {
            release,
            case,
            gh_calls: Vec::new(),
            audit_calls: Vec::new(),
        }
    }
}

impl CommandRunner for MockCanaryRunner {
    fn run(&mut self, _cwd: &Path, program: &OsStr, args: &[&OsStr]) -> AuditResult<CmdOutput> {
        let prog = program.to_string_lossy().into_owned();
        let owned: Vec<String> = args
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        if prog == "gh" {
            self.gh_calls.push(owned.clone());
            match (refs.first().copied(), refs.get(1).copied()) {
                (Some("release"), Some("view")) => {
                    let mut names: Vec<String> = std::fs::read_dir(&self.release)
                        .unwrap()
                        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                        .collect();
                    names.sort();
                    Ok(CmdOutput::from_streams(
                        0,
                        format!("{}\n", names.join("\n")),
                        String::new(),
                    ))
                }
                (Some("release"), Some("download")) => {
                    let mut dir = PathBuf::new();
                    let mut patterns = Vec::new();
                    let mut i = 0;
                    while i < refs.len() {
                        if refs[i] == "--dir" {
                            dir = PathBuf::from(refs[i + 1]);
                            i += 2;
                        } else if refs[i] == "--pattern" {
                            patterns.push(refs[i + 1]);
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    for pat in patterns {
                        let src = self.release.join(pat);
                        if !src.exists() {
                            return Ok(CmdOutput::from_streams(
                                1,
                                String::new(),
                                format!("missing asset {pat}\n"),
                            ));
                        }
                        std::fs::copy(&src, dir.join(pat)).unwrap();
                    }
                    Ok(CmdOutput::from_streams(0, String::new(), String::new()))
                }
                (Some("attestation"), Some("verify")) => {
                    let subject = refs[2];
                    if self.case == "unsigned"
                        || (self.case == "unsigned-sums" && subject == "SHA256SUMS")
                    {
                        Ok(CmdOutput::from_streams(
                            1,
                            String::new(),
                            "attestation verification failed\n".into(),
                        ))
                    } else {
                        Ok(CmdOutput::from_streams(0, String::new(), String::new()))
                    }
                }
                _ => panic!("unexpected gh args: {refs:?}"),
            }
        } else {
            assert_eq!(prog, "cargo-audit");
            self.audit_calls.push(owned.clone());
            if self.case == "advisory" {
                return Ok(CmdOutput::from_streams(
                    1,
                    String::new(),
                    "error: 1 vulnerability found\n".into(),
                ));
            }
            let bin_idx = refs.iter().position(|&a| a == "bin").unwrap();
            let mut msg = String::new();
            for bin in &refs[bin_idx + 1..] {
                msg.push_str(&format!(
                    "Found 'cargo auditable' data in {bin} (2 dependencies)\n"
                ));
            }
            Ok(CmdOutput::from_streams(0, String::new(), msg))
        }
    }
}

#[test]
fn canary_audit_verifies_extracts_and_audits_all_executables() {
    let fx = CanaryFixture::new();
    let work = fx.root.join("work");
    let db = fx.root.join("advisory-db");
    let mut runner = MockCanaryRunner::new(fx.release.clone(), "clean");
    let mut out = String::new();
    let mut err = String::new();
    let mut out_fn = |s: &str| out.push_str(s);
    let mut err_fn = |s: &str| err.push_str(s);
    let mut io = Io {
        out: &mut out_fn,
        err: &mut err_fn,
    };
    let env = &CargoEnv {
        cargo_home: Some(fx.cargo_home.clone()),
        home: None,
    };
    audit_binary_canaries_with(&fx.manifest, &work, &db, env, &mut runner, &mut io).unwrap();

    assert_eq!(runner.audit_calls.len(), 1);
    assert_eq!(&runner.audit_calls[0][3..6], &["--deny", "warnings", "bin"]);
    assert_eq!(runner.audit_calls[0][6..].len(), 4);
    assert!(
        runner
            .gh_calls
            .iter()
            .filter(|c| c.starts_with(&["attestation".into(), "verify".into()]))
            .all(|c| c.contains(&SIGNER_WORKFLOW.to_owned()))
    );
    assert!(
        !runner
            .gh_calls
            .iter()
            .any(|c| c.iter().any(|a| a.contains("other")))
    );

    // Final SHA256SUMS line without trailing newline is also read.
    fx.write_sums(false);
    let work2 = fx.root.join("work-no-nl");
    let db2 = fx.root.join("db-no-nl");
    let mut runner2 = MockCanaryRunner::new(fx.release.clone(), "clean");
    audit_binary_canaries_with(&fx.manifest, &work2, &db2, env, &mut runner2, &mut io).unwrap();
    assert_eq!(runner2.audit_calls[0][6..].len(), 4);
}

#[test]
fn canary_audit_fails_closed_on_tampered_unsigned_empty_and_malformed_inputs() {
    let fx = CanaryFixture::new();
    let env = &CargoEnv {
        cargo_home: Some(fx.cargo_home.clone()),
        home: None,
    };
    let mut out_fn = |_: &str| {};
    let mut err_buf = String::new();
    let mut err_fn = |s: &str| err_buf.push_str(s);
    let mut io = Io {
        out: &mut out_fn,
        err: &mut err_fn,
    };

    // Relative WORK_DIR -> exit 64.
    let mut r = MockCanaryRunner::new(fx.release.clone(), "clean");
    assert_eq!(
        audit_binary_canaries_with(
            &fx.manifest,
            Path::new("relative-work"),
            &fx.root.join("db0"),
            env,
            &mut r,
            &mut io
        )
        .unwrap_err()
        .code,
        64
    );

    // Existing WORK_DIR -> exit 1 (cannot create).
    let existing_work = fx.root.join("existing-work");
    std::fs::create_dir(&existing_work).unwrap();
    assert!(
        audit_binary_canaries_with(
            &fx.manifest,
            &existing_work,
            &fx.root.join("db-exist"),
            env,
            &mut r,
            &mut io
        )
        .unwrap_err()
        .message
        .contains("cannot create")
    );

    // gh failure with empty stderr still fails cleanly.
    struct SilentFailRunner;
    impl CommandRunner for SilentFailRunner {
        fn run(&mut self, _cwd: &Path, _prog: &OsStr, _args: &[&OsStr]) -> AuditResult<CmdOutput> {
            Ok(CmdOutput::from_streams(1, String::new(), String::new()))
        }
    }
    let mut r_silent = SilentFailRunner;
    assert!(
        audit_binary_canaries_with(
            &fx.manifest,
            &fx.root.join("w-silent"),
            &fx.root.join("db-silent"),
            env,
            &mut r_silent,
            &mut io
        )
        .unwrap_err()
        .message
        .contains("failed with exit status 1")
    );

    // Planted advisory -> exit 1.
    let mut r_adv = MockCanaryRunner::new(fx.release.clone(), "advisory");
    assert_eq!(
        audit_binary_canaries_with(
            &fx.manifest,
            &fx.root.join("w-adv"),
            &fx.root.join("db-adv"),
            env,
            &mut r_adv,
            &mut io
        )
        .unwrap_err()
        .code,
        1
    );

    // Unsigned SHA256SUMS and unsigned archive never invoke cargo-audit.
    for case in ["unsigned-sums", "unsigned"] {
        let mut r_u = MockCanaryRunner::new(fx.release.clone(), case);
        let e = audit_binary_canaries_with(
            &fx.manifest,
            &fx.root.join(format!("w-{case}")),
            &fx.root.join(format!("db-{case}")),
            env,
            &mut r_u,
            &mut io,
        )
        .unwrap_err();
        assert_eq!(e.code, 1);
        assert!(r_u.audit_calls.is_empty());
    }

    // Tampered archive fails SHA-256 check before auditing.
    let target_arc = fx.release.join("example-1.2.3-x86_64-apple-darwin.tar.gz");
    let orig = std::fs::read(&target_arc).unwrap();
    let mut tampered = orig.clone();
    tampered.push(0);
    std::fs::write(&target_arc, &tampered).unwrap();
    let mut r_tamper = MockCanaryRunner::new(fx.release.clone(), "clean");
    let e_tamper = audit_binary_canaries_with(
        &fx.manifest,
        &fx.root.join("w-tamper"),
        &fx.root.join("db-tamper"),
        env,
        &mut r_tamper,
        &mut io,
    )
    .unwrap_err();
    assert!(e_tamper.message.contains("SHA-256 mismatch"));
    assert!(r_tamper.audit_calls.is_empty());
    std::fs::write(&target_arc, &orig).unwrap();

    // Duplicate SHA256SUMS line for an archive fails.
    let sums_path = fx.release.join("SHA256SUMS");
    let sums_orig = std::fs::read_to_string(&sums_path).unwrap();
    let dup_line = sums_orig
        .lines()
        .find(|l| l.ends_with("x86_64-apple-darwin.tar.gz"))
        .unwrap();
    std::fs::write(&sums_path, format!("{sums_orig}{dup_line}\n")).unwrap();
    let mut r_dup = MockCanaryRunner::new(fx.release.clone(), "clean");
    let e_dup = audit_binary_canaries_with(
        &fx.manifest,
        &fx.root.join("w-dup"),
        &fx.root.join("db-dup"),
        env,
        &mut r_dup,
        &mut io,
    )
    .unwrap_err();
    assert!(e_dup.message.contains("expected one SHA256SUMS line"));
    std::fs::write(&sums_path, &sums_orig).unwrap();

    // SHA256SUMS listing no executable archives fails.
    std::fs::write(
        &sums_path,
        format!("{}  example-1.2.3.tar.gz\n", "0".repeat(64)),
    )
    .unwrap();
    let mut r_noarc = MockCanaryRunner::new(fx.release.clone(), "clean");
    let e_noarc = audit_binary_canaries_with(
        &fx.manifest,
        &fx.root.join("w-noarc"),
        &fx.root.join("db-noarc"),
        env,
        &mut r_noarc,
        &mut io,
    )
    .unwrap_err();
    assert!(
        e_noarc
            .message
            .contains("SHA256SUMS lists no executable archive")
    );
    std::fs::write(&sums_path, &sums_orig).unwrap();

    // SHA256SUMS listing an unsafe target-suffixed archive name fails before download.
    std::fs::write(
        &sums_path,
        format!("{}  -bad-x86_64-apple-darwin.tar.gz\n", "0".repeat(64)),
    )
    .unwrap();
    let mut r_unsafe_arc = MockCanaryRunner::new(fx.release.clone(), "clean");
    let e_unsafe_arc = audit_binary_canaries_with(
        &fx.manifest,
        &fx.root.join("w-unsafe-arc"),
        &fx.root.join("db-unsafe-arc"),
        env,
        &mut r_unsafe_arc,
        &mut io,
    )
    .unwrap_err();
    assert!(e_unsafe_arc.message.contains("unsafe target archive name"));
    std::fs::write(&sums_path, &sums_orig).unwrap();

    // Archive without any executable fails.
    write_tar_gz(&target_arc, &[("LICENSE", "", b'0', b"licence\n")]);
    fx.write_sums(true);
    let mut r_noexe = MockCanaryRunner::new(fx.release.clone(), "clean");
    let e_noexe = audit_binary_canaries_with(
        &fx.manifest,
        &fx.root.join("w-noexe"),
        &fx.root.join("db-noexe"),
        env,
        &mut r_noexe,
        &mut io,
    )
    .unwrap_err();
    assert!(e_noexe.message.contains("no executable in"));
    std::fs::write(&target_arc, &orig).unwrap();
    fx.write_sums(true);

    // Missing provenance bundle fails; unsafe bundle name fails before download.
    std::fs::remove_file(fx.release.join("example-1.2.3.intoto.jsonl")).unwrap();
    let mut r_nobundle = MockCanaryRunner::new(fx.release.clone(), "clean");
    let e_nobundle = audit_binary_canaries_with(
        &fx.manifest,
        &fx.root.join("w-nobundle"),
        &fx.root.join("db-nobundle"),
        env,
        &mut r_nobundle,
        &mut io,
    )
    .unwrap_err();
    assert!(
        e_nobundle
            .message
            .contains("expected one provenance bundle")
    );

    std::fs::write(fx.release.join("-evil.intoto.jsonl"), "{}\n").unwrap();
    let mut r_badbundle = MockCanaryRunner::new(fx.release.clone(), "clean");
    let e_badbundle = audit_binary_canaries_with(
        &fx.manifest,
        &fx.root.join("w-badbundle"),
        &fx.root.join("db-badbundle"),
        env,
        &mut r_badbundle,
        &mut io,
    )
    .unwrap_err();
    assert!(
        e_badbundle
            .message
            .contains("unsafe provenance bundle name")
    );
}

#[test]
fn manifest_validation_rejects_missing_and_malformed_canaries() {
    let dir = tempdir();
    let m = dir.path().join("canaries.json");

    // Invalid JSON, non-array families and empty binary list.
    std::fs::write(&m, "{not json").unwrap();
    assert_eq!(load_binary_canaries(&m).unwrap_err().code, 1);
    std::fs::write(&m, "{}").unwrap();
    assert!(
        load_binary_canaries(&m)
            .unwrap_err()
            .message
            .contains("records no binary canary")
    );
    std::fs::write(&m, canary_json(json!([{"family": "python"}]))).unwrap();
    assert!(
        load_binary_canaries(&m)
            .unwrap_err()
            .message
            .contains("records no binary canary")
    );

    // All 5 malformed pin cases.
    let bad_cases = [
        json!({"family": "binary", "repository": "ryanduguid/example", "evidence": {"ref": "v1.2.3", "head_sha": "3".repeat(40)}}),
        json!({"family": "binary", "repository": "ryanduguid/example", "evidence": {"ref": "v1.2.3", "head_sha": "", "policy_sha": "2".repeat(40)}}),
        json!({"family": "binary", "repository": "ryanduguid/example", "evidence": {"ref": "v1.2.3", "head_sha": "3".repeat(39), "policy_sha": "2".repeat(40)}}),
        json!({"family": "binary", "repository": "ryanduguid/example", "evidence": {"ref": "main", "head_sha": "3".repeat(40), "policy_sha": "2".repeat(40)}}),
        json!({"family": "binary", "repository": "example", "evidence": {"ref": "v1.2.3", "head_sha": "3".repeat(40), "policy_sha": "2".repeat(40)}}),
    ];
    for bad in bad_cases {
        std::fs::write(&m, canary_json(json!([bad]))).unwrap();
        let err = load_binary_canaries(&m).unwrap_err();
        assert_eq!(err.code, 1);
        assert!(err.message.contains("malformed binary canary"));
    }

    assert!(is_target_archive(
        "app-1.0.0-x86_64-unknown-linux-musl.tar.gz"
    ));
    // Double dots inside a filename are allowed; path traversal, globs and leading `-` are not.
    assert!(is_target_archive(
        "foo..bar-1.0.0-x86_64-unknown-linux-musl.tar.gz"
    ));
    assert!(!is_target_archive(
        "../app-1.0.0-x86_64-unknown-linux-musl.tar.gz"
    ));
    for bad_name in ["", ".", "..", "-flag", "a*b", "a?b", "a[0]", "a/b", "a\\b"] {
        assert!(!is_safe_asset_name(bad_name), "{bad_name}");
    }
    assert_eq!(
        parse_sha256sums("\nabc  file.tar.gz\r\n  \n").unwrap(),
        vec![("abc".into(), "file.tar.gz".into())]
    );
    for malformed in ["onlyone\n", "abc  file.tar.gz extra\n"] {
        assert!(parse_sha256sums(malformed).is_err());
    }
}

#[test]
fn extractor_handles_formats_and_refuses_unsafe_or_corrupt_archives() {
    let dir = tempdir();
    assert!(is_executable_magic(b"\x7fELF"));
    assert!(is_executable_magic(b"\xcf\xfa\xed\xfe"));
    assert!(is_executable_magic(b"MZ.."));
    assert!(!is_executable_magic(b"text"));

    // USTAR prefix path extracts cleanly.
    let prefixed = dir.path().join("prefixed.tar.gz");
    write_tar_gz(&prefixed, &[("app", "sub", b'0', b"\x7fELF")]);
    let d_pref = dir.path().join("out-pref");
    std::fs::create_dir(&d_pref).unwrap();
    extract_archive(&prefixed, &d_pref).unwrap();
    assert!(d_pref.join("sub").join("app").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(d_pref.join("sub/app"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o100, 0);
    }
    std::fs::create_dir_all(d_pref.join("sub").join("nested-dir")).unwrap();
    assert!(find_executables(&d_pref.join("sub")).unwrap().len() == 1);

    // Unsafe tar paths, symlink, bad checksum, invalid octal, non-UTF8, truncated archive/member/padding.
    let bad_path = dir.path().join("bad-path.tar.gz");
    write_tar_gz(&bad_path, &[("../evil", "", b'0', b"x")]);
    assert!(
        extract_archive(&bad_path, &d_pref)
            .unwrap_err()
            .message
            .contains("unsafe archive member path")
    );

    let abs_path = dir.path().join("abs-path.tar.gz");
    write_tar_gz(&abs_path, &[("/evil", "", b'0', b"x")]);
    assert!(
        extract_archive(&abs_path, &d_pref)
            .unwrap_err()
            .message
            .contains("unsafe archive member path")
    );

    let symlink_tar = dir.path().join("symlink.tar.gz");
    write_tar_gz(&symlink_tar, &[("link", "", b'2', b"")]);
    assert!(
        extract_archive(&symlink_tar, &d_pref)
            .unwrap_err()
            .message
            .contains("unsupported tar entry type")
    );

    let mut bad_ck = tar_header("a", "", b'0', 0);
    bad_ck[148..156].copy_from_slice(b"0000001\0");
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&bad_ck).unwrap();
    let bad_ck_p = dir.path().join("bad-ck.tar.gz");
    std::fs::write(&bad_ck_p, enc.finish().unwrap()).unwrap();
    assert!(
        extract_archive(&bad_ck_p, &d_pref)
            .unwrap_err()
            .message
            .contains("checksum")
    );

    let mut bad_oct = tar_header("a", "", b'0', 0);
    bad_oct[148..156].copy_from_slice(b"zzzzzzz\0");
    let mut enc2 = GzEncoder::new(Vec::new(), Compression::default());
    enc2.write_all(&bad_oct).unwrap();
    let bad_oct_p = dir.path().join("bad-oct.tar.gz");
    std::fs::write(&bad_oct_p, enc2.finish().unwrap()).unwrap();
    assert!(
        extract_archive(&bad_oct_p, &d_pref)
            .unwrap_err()
            .message
            .contains("octal")
    );

    let mut non_utf8_oct = tar_header("a", "", b'0', 0);
    non_utf8_oct[148] = 0xFF;
    let mut enc_nu = GzEncoder::new(Vec::new(), Compression::default());
    enc_nu.write_all(&non_utf8_oct).unwrap();
    let non_utf8_oct_p = dir.path().join("bad-oct-utf8.tar.gz");
    std::fs::write(&non_utf8_oct_p, enc_nu.finish().unwrap()).unwrap();
    assert!(
        extract_archive(&non_utf8_oct_p, &d_pref)
            .unwrap_err()
            .message
            .contains("octal")
    );

    let mut bad_utf8 = tar_header("a", "", b'0', 0);
    bad_utf8[0] = 0xFF;
    let sum: u32 = bad_utf8
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                0x20
            } else {
                u32::from(b)
            }
        })
        .sum();
    bad_utf8[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut enc3 = GzEncoder::new(Vec::new(), Compression::default());
    enc3.write_all(&bad_utf8).unwrap();
    let bad_utf8_p = dir.path().join("bad-utf8.tar.gz");
    std::fs::write(&bad_utf8_p, enc3.finish().unwrap()).unwrap();
    assert!(
        extract_archive(&bad_utf8_p, &d_pref)
            .unwrap_err()
            .message
            .contains("UTF-8")
    );

    // Truncated tar header, truncated member, truncated padding, EOF after valid entry.
    for (fname, raw_tar, needle) in [
        ("trunc-hdr.tar.gz", vec![1u8; 100], "truncated tar archive"),
        (
            "trunc-mem.tar.gz",
            tar_header("a", "", b'0', 10).to_vec(),
            "truncated tar member",
        ),
        (
            "trunc-pad.tar.gz",
            [tar_header("a", "", b'0', 4).as_slice(), b"abcd"].concat(),
            "truncated tar padding",
        ),
    ] {
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(&raw_tar).unwrap();
        let p = dir.path().join(fname);
        std::fs::write(&p, e.finish().unwrap()).unwrap();
        assert!(
            extract_archive(&p, &d_pref)
                .unwrap_err()
                .message
                .contains(needle)
        );
    }

    // Empty octal field parses cleanly (all-zero size field).
    let mut zero_size_hdr = tar_header("empty", "", b'0', 0);
    zero_size_hdr[124..136].fill(0);
    let sum_z: u32 = zero_size_hdr
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                0x20
            } else {
                u32::from(b)
            }
        })
        .sum();
    zero_size_hdr[148..156].copy_from_slice(format!("{sum_z:06o}\0 ").as_bytes());
    let mut ez = GzEncoder::new(Vec::new(), Compression::default());
    ez.write_all(&zero_size_hdr).unwrap();
    let p_zero = dir.path().join("zero-size.tar.gz");
    std::fs::write(&p_zero, ez.finish().unwrap()).unwrap();
    extract_archive(&p_zero, &d_pref).unwrap();

    // Corrupt gzip stream errors cleanly.
    let bad_gz = dir.path().join("bad.tar.gz");
    std::fs::write(&bad_gz, b"\x1f\x8b\x08\x00corrupt").unwrap();
    assert!(extract_archive(&bad_gz, &d_pref).is_err());

    // ZIP error cases: size limit, missing EOCD, bad CD bounds, symlink, unsupported method,
    // bad CRC, malformed local header, bad deflate, bad CD sig, truncated CD, non-UTF-8 name.
    let valid_zip = dir.path().join("ok.zip");
    std::fs::write(
        &valid_zip,
        build_zip(&[("a.txt", b"hi", 0, 0o100755 << 16)]),
    )
    .unwrap();
    extract_archive(&valid_zip, &d_pref).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(d_pref.join("a.txt"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o100, 0);
    }
    assert!(
        extract_zip_bounded(&valid_zip, &d_pref, 4)
            .unwrap_err()
            .message
            .contains("size limit")
    );
    assert!(extract_zip_bounded(&dir.path().join("missing.zip"), &d_pref, 1024).is_err());

    let no_eocd = dir.path().join("no-eocd.zip");
    std::fs::write(&no_eocd, b"not a zip").unwrap();
    assert!(
        extract_archive(&no_eocd, &d_pref)
            .unwrap_err()
            .message
            .contains("end of central")
    );

    let sym_zip = dir.path().join("sym.zip");
    std::fs::write(
        &sym_zip,
        build_zip(&[("link", b"target", 0, 0o120777 << 16)]),
    )
    .unwrap();
    assert!(
        extract_archive(&sym_zip, &d_pref)
            .unwrap_err()
            .message
            .contains("symlink")
    );

    let bad_method = dir.path().join("method.zip");
    std::fs::write(&bad_method, build_zip(&[("a", b"hi", 99, 0)])).unwrap();
    assert!(
        extract_archive(&bad_method, &d_pref)
            .unwrap_err()
            .message
            .contains("compression method")
    );

    let mut bad_crc = build_zip(&[("a", b"hi", 0, 0)]);
    let cd_sig = bad_crc.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bad_crc[14] ^= 0xFF;
    bad_crc[cd_sig + 16] ^= 0xFF;
    let p_crc = dir.path().join("bad-crc.zip");
    std::fs::write(&p_crc, &bad_crc).unwrap();
    assert!(
        extract_archive(&p_crc, &d_pref)
            .unwrap_err()
            .message
            .contains("checksum")
    );

    let mut mismatch_cd = build_zip(&[("a", b"hi", 0, 0)]);
    let cd_m = mismatch_cd
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    mismatch_cd[cd_m + 16] ^= 0xFF;
    let p_mismatch = dir.path().join("mismatch-cd.zip");
    std::fs::write(&p_mismatch, &mismatch_cd).unwrap();
    assert!(
        extract_archive(&p_mismatch, &d_pref)
            .unwrap_err()
            .message
            .contains("disagrees with central directory")
    );

    let mut bad_local = build_zip(&[("a", b"hi", 0, 0)]);
    bad_local[0] = b'X';
    let p_local = dir.path().join("bad-local.zip");
    std::fs::write(&p_local, &bad_local).unwrap();
    assert!(
        extract_archive(&p_local, &d_pref)
            .unwrap_err()
            .message
            .contains("local header")
    );

    let mut bad_bounds = build_zip(&[("a", b"hi", 0, 0)]);
    let cd_s = bad_bounds
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    bad_bounds[cd_s + 20..cd_s + 24].copy_from_slice(&99999u32.to_le_bytes());
    let p_bounds = dir.path().join("bad-bounds.zip");
    std::fs::write(&p_bounds, &bad_bounds).unwrap();
    assert!(
        extract_archive(&p_bounds, &d_pref)
            .unwrap_err()
            .message
            .contains("bounds")
    );

    let mut bad_deflate = build_zip(&[("a", b"hello world", 8, 0)]);
    bad_deflate[31] ^= 0xFF;
    let p_def = dir.path().join("bad-deflate.zip");
    std::fs::write(&p_def, &bad_deflate).unwrap();
    assert!(extract_archive(&p_def, &d_pref).is_err());

    let mut bad_cd_sig = build_zip(&[("a", b"hi", 0, 0)]);
    let cds = bad_cd_sig
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    bad_cd_sig[cds] = b'X';
    let p_cdsig = dir.path().join("bad-cdsig.zip");
    std::fs::write(&p_cdsig, &bad_cd_sig).unwrap();
    assert!(
        extract_archive(&p_cdsig, &d_pref)
            .unwrap_err()
            .message
            .contains("central directory entry")
    );

    let mut trunc_cd = build_zip(&[("a", b"hi", 0, 0)]);
    let cdt = trunc_cd
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    trunc_cd[cdt + 28..cdt + 30].copy_from_slice(&500u16.to_le_bytes());
    let p_tcd = dir.path().join("trunc-cd.zip");
    std::fs::write(&p_tcd, &trunc_cd).unwrap();
    assert!(
        extract_archive(&p_tcd, &d_pref)
            .unwrap_err()
            .message
            .contains("truncated ZIP")
    );

    let mut bad_zip_utf8 = build_zip(&[("a", b"hi", 0, 0)]);
    let cdu = bad_zip_utf8
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    bad_zip_utf8[cdu + 46] = 0xFF;
    let p_zutf = dir.path().join("bad-zutf.zip");
    std::fs::write(&p_zutf, &bad_zip_utf8).unwrap();
    assert!(
        extract_archive(&p_zutf, &d_pref)
            .unwrap_err()
            .message
            .contains("UTF-8")
    );

    let mut bad_eocd_cd = build_zip(&[("a", b"hi", 0, 0)]);
    let eocd_off = bad_eocd_cd
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .unwrap();
    bad_eocd_cd[eocd_off + 12..eocd_off + 16].copy_from_slice(&99999u32.to_le_bytes());
    let p_ecd = dir.path().join("bad-ecd.zip");
    std::fs::write(&p_ecd, &bad_eocd_cd).unwrap();
    assert!(
        extract_archive(&p_ecd, &d_pref)
            .unwrap_err()
            .message
            .contains("central directory bounds")
    );
}

#[test]
fn cli_audit_binary_canaries_end_to_end() {
    let dir = tempdir();
    let manifest = dir.path().join("canaries.json");
    std::fs::write(&manifest, canary_json(json!([valid_entry()]))).unwrap();
    let cargo_home = dir.path().join("cargo-home");
    std::fs::create_dir(&cargo_home).unwrap();

    // Find a tiny ASCII PE payload whose stored ZIP is 100% valid UTF-8 so fake-gh can write it.
    let mut ascii_zip = None;
    for a in b'a'..=b'z' {
        for b in b'a'..=b'z' {
            for c in b'a'..=b'z' {
                let payload = [b'M', b'Z', a, b, c];
                let z = build_zip(&[("app.exe", &payload, 0, 0)]);
                if std::str::from_utf8(&z).is_ok() {
                    ascii_zip = Some(String::from_utf8(z).unwrap());
                    break;
                }
            }
            if ascii_zip.is_some() {
                break;
            }
        }
        if ascii_zip.is_some() {
            break;
        }
    }
    let zip_str = ascii_zip.expect("ASCII stored zip");
    let archive_name = "example-1.2.3-x86_64-pc-windows-msvc.zip";
    let digest = sha256(zip_str.as_bytes());
    let sums = format!("{digest}  {archive_name}\n");
    let work = dir.path().join("work");
    let db = dir.path().join("advisory-db");
    let exe_path = work
        .join("ryanduguid-example")
        .join("extracted")
        .join(archive_name)
        .join("app.exe");
    let exe_s = exe_path.to_string_lossy().into_owned();
    let db_s = db.to_string_lossy().into_owned();
    let sha3 = "3".repeat(40);
    let sha2 = "2".repeat(40);

    let fake = FakeGh::new(json!([
        rule(
            &[
                "release",
                "view",
                "v1.2.3",
                "--repo",
                "ryanduguid/example",
                "--json",
                "assets",
                "--jq",
                ".assets[].name"
            ],
            &format!("{archive_name}\nSHA256SUMS\nexample-1.2.3.intoto.jsonl\n"),
            "",
            0
        ),
        {
            "args": [
                "release", "download", "v1.2.3", "--repo", "ryanduguid/example",
                "--dir", "<dir>", "--pattern", "SHA256SUMS",
                "--pattern", "example-1.2.3.intoto.jsonl"
            ],
            "files": {
                "SHA256SUMS": sums,
                "example-1.2.3.intoto.jsonl": "{}\n"
            },
            "code": 0
        },
        rule(
            &[
                "attestation", "verify", "SHA256SUMS",
                "--repo", "ryanduguid/example",
                "--bundle", "example-1.2.3.intoto.jsonl",
                "--source-ref", "refs/tags/v1.2.3",
                "--source-digest", &sha3,
                "--signer-workflow", SIGNER_WORKFLOW,
                "--signer-digest", &sha2,
                "--deny-self-hosted-runners"
            ],
            "Verified checksum manifest provenance\n",
            "",
            0
        ),
        {
            "args": [
                "release", "download", "v1.2.3", "--repo", "ryanduguid/example",
                "--dir", "<dir>", "--pattern", archive_name
            ],
            "files": {
                archive_name: zip_str
            },
            "code": 0
        },
        rule(
            &[
                "attestation", "verify", archive_name,
                "--repo", "ryanduguid/example",
                "--bundle", "example-1.2.3.intoto.jsonl",
                "--source-ref", "refs/tags/v1.2.3",
                "--source-digest", &sha3,
                "--signer-workflow", SIGNER_WORKFLOW,
                "--signer-digest", &sha2,
                "--deny-self-hosted-runners"
            ],
            "",
            "",
            0
        ),
        rule(
            &["audit", "--db", &db_s, "--deny", "warnings", "bin", &exe_s],
            "",
            &format!("Found 'cargo auditable' data in {exe_s} (1 dependencies)\n"),
            0
        ),
    ]));
    let fake_audit = FakeGh::program("cargo-audit", json!([]));
    let mut env = fake.env();
    for (k, v) in &mut env {
        if k == "PATH" {
            let mut dirs: Vec<PathBuf> = vec![fake_audit.bin()];
            dirs.extend(std::env::split_paths(v));
            *v = std::env::join_paths(dirs)
                .unwrap()
                .to_string_lossy()
                .into_owned();
        }
    }
    env.push((
        "CARGO_HOME".into(),
        cargo_home.to_string_lossy().into_owned(),
    ));
    let env_ref: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

    // Wrong arg count exits 64 (also exercises underscored alias).
    let usage = cli_env(
        dir.path(),
        &["audit_binary_canaries", "only-one"],
        "",
        &env_ref,
    );
    assert_eq!(usage.code, 64);

    // Full end-to-end CLI run passes without GH env var (resolves `gh` via PATH).
    let env_no_gh: Vec<(&str, &str)> = env_ref
        .iter()
        .copied()
        .filter(|(k, _)| *k != "GH")
        .collect();
    let ok = cli_env(
        dir.path(),
        &[
            "audit-binary-canaries",
            &manifest.to_string_lossy(),
            &work.to_string_lossy(),
            &db_s,
        ],
        "",
        &env_no_gh,
    );
    assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
    assert!(ok.stdout.contains("Found 'cargo auditable' data in"));
    assert!(ok.stdout.contains("Verified checksum manifest provenance"));

    // Exercise GH with a fresh work directory and the same stub expectations.
    std::fs::remove_dir_all(&work).unwrap();
    let selected = cli_env(
        dir.path(),
        &[
            "audit-binary-canaries",
            &manifest.to_string_lossy(),
            &work.to_string_lossy(),
            &db_s,
        ],
        "",
        &env_ref,
    );
    assert_eq!(selected.code, 0, "stderr: {}", selected.stderr);
    assert_eq!(selected.stdout, ok.stdout);
}

fn seal_tar_header(blk: &mut [u8; 512]) {
    blk[148..156].fill(b' ');
    let sum: u32 = blk.iter().map(|&b| u32::from(b)).sum();
    blk[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

fn write_gz_bytes(path: &Path, raw: &[u8]) {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw).unwrap();
    std::fs::write(path, enc.finish().unwrap()).unwrap();
}

#[test]
fn hardened_tar_and_zip_bounds_and_headers_fail_closed() {
    let dir = tempdir();
    let dest = dir.path().join("out");
    std::fs::create_dir(&dest).unwrap();

    // 1. Tar OOM DoS: huge octal size rejected before allocation.
    let mut oom_hdr = tar_header("huge", "", b'0', 0);
    oom_hdr[124..136].copy_from_slice(b"77777777777\0");
    seal_tar_header(&mut oom_hdr);
    let p_oom = dir.path().join("oom.tar.gz");
    write_gz_bytes(&p_oom, &oom_hdr);
    assert!(
        extract_archive(&p_oom, &dest)
            .unwrap_err()
            .message
            .contains("size limit")
    );

    // 2. Tar metadata cap: PAX global header > 64 KiB rejected by skip_tar_payload.
    let mut big_g = tar_header("g", "", b'g', 70 * 1024);
    seal_tar_header(&mut big_g);
    let p_bigg = dir.path().join("big-g.tar.gz");
    write_gz_bytes(&p_bigg, &big_g);
    assert!(
        extract_archive(&p_bigg, &dest)
            .unwrap_err()
            .message
            .contains("size limit")
    );

    // Truncated skip_tar_payload (directory with non-zero size and no data).
    let trunc_dir = tar_header("d/", "", b'5', 512);
    let p_tdir = dir.path().join("trunc-dir.tar.gz");
    write_gz_bytes(&p_tdir, &trunc_dir);
    assert!(
        extract_archive(&p_tdir, &dest)
            .unwrap_err()
            .message
            .contains("truncated tar member")
    );

    // 3. Tar BoundedReader reports decompression limit (not truncated).
    let p_lim = dir.path().join("lim.tar.gz");
    write_tar_gz(&p_lim, &[("a", "", b'0', &[b'x'; 2048])]);
    assert!(
        extract_tar_gz_bounded(&p_lim, &dest, 1024)
            .unwrap_err()
            .message
            .contains("decompression limit")
    );

    // 4. Corrupted gzip trailer after EOF zero block fails when draining stream.
    let p_crc_gz = dir.path().join("bad-gz-crc.tar.gz");
    write_tar_gz(&p_crc_gz, &[("a", "", b'0', b"ok")]);
    let mut gz_bytes = std::fs::read(&p_crc_gz).unwrap();
    let last = gz_bytes.len() - 5;
    gz_bytes[last] ^= 0xFF;
    std::fs::write(&p_crc_gz, &gz_bytes).unwrap();
    assert!(extract_archive(&p_crc_gz, &dest).is_err());

    // 5. Dangling PAX header at EOF fails.
    let p_dangling = dir.path().join("dangling.tar.gz");
    write_tar_gz(&p_dangling, &[("PaxHeaders/x", "", b'x', b"10 path=a\n")]);
    assert!(
        extract_archive(&p_dangling, &dest)
            .unwrap_err()
            .message
            .contains("dangling tar extended header")
    );

    // 6. Strict byte-framed PAX parsing rejects malformed records and bad/overflowing size=.
    for (idx, pax_raw) in [
        &b"no-space\n"[..],
        &b"\xFF path=a\n"[..],
        &b"abc path=a\n"[..],
        &b"99 path=a\n"[..],
        &b"10 path=ax"[..],
        &b"7 \xFF\xFE=a\n"[..],
        &b"11 noequal\n"[..],
        &b"12 size=+10\n"[..],
        &b"34 size=9999999999999999999999999\n"[..],
    ]
    .iter()
    .enumerate()
    {
        let p = dir.path().join(format!("bad-pax-{idx}.tar.gz"));
        write_tar_gz(&p, &[("PaxHeaders/x", "", b'x', pax_raw)]);
        assert!(extract_archive(&p, &dest).is_err(), "pax case {idx}");
    }
    for (header_type, record, message) in [
        (b'g', &b"10 size=0\n"[..], "global PAX path or size"),
        (b'x', &b"22 GNU.sparse.major=1\n"[..], "sparse PAX metadata"),
    ] {
        let path = dir.path().join("unsupported-pax.tar.gz");
        write_tar_gz(&path, &[("PaxHeaders/x", "", header_type, record)]);
        assert!(
            extract_archive(&path, &dest)
                .unwrap_err()
                .message
                .contains(message)
        );
    }

    // 7. Non-USTAR header ignores garbage in [345..500], PAX overrides non-UTF-8 legacy name,
    // repeated ././ is stripped, leading `+` octal refused, non-graphic typeflag formatted as hex.
    let mut non_ustar = tar_header("././plain", "ignored-prefix", b'0', 2);
    non_ustar[257..263].copy_from_slice(b"ustar ");
    seal_tar_header(&mut non_ustar);
    let mut raw_nu = Vec::new();
    raw_nu.extend_from_slice(&non_ustar);
    raw_nu.extend_from_slice(b"hi");
    raw_nu.resize(raw_nu.len() + 510, 0);
    // Add a PAX-overridden entry whose legacy 100-byte name contains invalid UTF-8.
    push_tar_entry(&mut raw_nu, "PaxHeaders/u", "", b'x', b"16 path=frompax\n");
    let mut bad_legacy = tar_header("x", "", b'0', 2);
    bad_legacy[0] = 0xFF;
    seal_tar_header(&mut bad_legacy);
    raw_nu.extend_from_slice(&bad_legacy);
    raw_nu.extend_from_slice(b"ok");
    raw_nu.resize(raw_nu.len() + 510, 0);
    raw_nu.resize(raw_nu.len() + 1024, 0);
    let p_nu = dir.path().join("non-ustar.tar.gz");
    write_gz_bytes(&p_nu, &raw_nu);
    extract_archive(&p_nu, &dest).unwrap();
    assert_eq!(std::fs::read(dest.join("plain")).unwrap(), b"hi");
    assert_eq!(std::fs::read(dest.join("frompax")).unwrap(), b"ok");

    let mut plus_oct = tar_header("a", "", b'0', 0);
    plus_oct[124..136].copy_from_slice(b"+0000000001\0");
    seal_tar_header(&mut plus_oct);
    let p_plus = dir.path().join("plus-oct.tar.gz");
    write_gz_bytes(&p_plus, &plus_oct);
    assert!(
        extract_archive(&p_plus, &dest)
            .unwrap_err()
            .message
            .contains("octal")
    );

    let mut ctrl_flag = tar_header("a", "", 0x01, 0);
    seal_tar_header(&mut ctrl_flag);
    let p_ctrl = dir.path().join("ctrl-flag.tar.gz");
    write_gz_bytes(&p_ctrl, &ctrl_flag);
    assert!(
        extract_archive(&p_ctrl, &dest)
            .unwrap_err()
            .message
            .contains("0x01")
    );

    // 8. ZIP overlapping bomb fails cumulative decompression limit.
    let mut bomb = build_zip(&[
        ("limit-a", b"0123456789", 0, 0),
        ("limit-b", b"0123456789", 0, 0),
    ]);
    let p_bomb = dir.path().join("bomb.zip");
    std::fs::write(&p_bomb, &bomb).unwrap();
    assert!(
        extract_zip_with_limits(&p_bomb, &dest, 4096, 15)
            .unwrap_err()
            .message
            .contains("decompression limit")
    );
    bomb.push(0); // trailing byte after EOCD
    let p_trail = dir.path().join("trail.zip");
    std::fs::write(&p_trail, &bomb).unwrap();
    assert!(
        extract_archive(&p_trail, &dest)
            .unwrap_err()
            .message
            .contains("trailing bytes")
    );

    // 9. ZIP64 locator, multi-disk, ZIP64 EOCD & CD sentinels, encrypted entry, Unix/DOS dirs.
    let z64_loc = build_zip(&[("a", b"x", 0, 0)]);
    let eocd_pos = z64_loc
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .unwrap();
    let mut with_loc = Vec::new();
    with_loc.extend_from_slice(&z64_loc[..eocd_pos]);
    with_loc.extend_from_slice(b"PK\x06\x07");
    with_loc.extend_from_slice(&[0u8; 16]);
    with_loc.extend_from_slice(&z64_loc[eocd_pos..]);
    let p_z64l = dir.path().join("z64loc.zip");
    std::fs::write(&p_z64l, &with_loc).unwrap();
    assert!(
        extract_archive(&p_z64l, &dest)
            .unwrap_err()
            .message
            .contains("ZIP64")
    );

    let mut multidisk = build_zip(&[("a", b"x", 0, 0)]);
    let eo = multidisk
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .unwrap();
    multidisk[eo + 4] = 1;
    let p_md = dir.path().join("md.zip");
    std::fs::write(&p_md, &multidisk).unwrap();
    assert!(
        extract_archive(&p_md, &dest)
            .unwrap_err()
            .message
            .contains("multi-disk")
    );

    let mut z64_tot = build_zip(&[("a", b"x", 0, 0)]);
    let eo2 = z64_tot
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .unwrap();
    z64_tot[eo2 + 8..eo2 + 12].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    let p_z64t = dir.path().join("z64tot.zip");
    std::fs::write(&p_z64t, &z64_tot).unwrap();
    assert!(
        extract_archive(&p_z64t, &dest)
            .unwrap_err()
            .message
            .contains("ZIP64")
    );

    let mut z64_cd = build_zip(&[("a", b"x", 0, 0)]);
    let cd_p = z64_cd.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    z64_cd[cd_p + 20..cd_p + 24].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let p_z64cd = dir.path().join("z64cd.zip");
    std::fs::write(&p_z64cd, &z64_cd).unwrap();
    assert!(
        extract_archive(&p_z64cd, &dest)
            .unwrap_err()
            .message
            .contains("ZIP64")
    );

    let mut enc_zip = build_zip(&[("a", b"x", 0, 0)]);
    let cd_e = enc_zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    enc_zip[cd_e + 8] |= 1;
    let p_enc = dir.path().join("enc.zip");
    std::fs::write(&p_enc, &enc_zip).unwrap();
    assert!(
        extract_archive(&p_enc, &dest)
            .unwrap_err()
            .message
            .contains("encrypted")
    );

    // Canonical directory entries with Unix mode or DOS attributes are skipped.
    let dir_attrs = build_zip(&[
        ("unixdir/", b"", 0, 0o040755 << 16),
        ("dosdir/", b"", 0, 0x10),
        ("real.txt", b"ok", 0, 0),
    ]);
    let p_da = dir.path().join("dir-attrs.zip");
    std::fs::write(&p_da, &dir_attrs).unwrap();
    extract_archive(&p_da, &dest).unwrap();
    assert!(!dest.join("unixdir").exists());
    assert!(!dest.join("dosdir").exists());
    assert_eq!(std::fs::read(dest.join("real.txt")).unwrap(), b"ok");
    let invalid_dir = dir.path().join("invalid-dir.zip");
    std::fs::write(&invalid_dir, build_zip(&[("data/", b"hi", 0, 0x10)])).unwrap();
    assert!(
        extract_archive(&invalid_dir, &dest)
            .unwrap_err()
            .message
            .contains("conflicting ZIP directory metadata")
    );

    // 10. Data descriptor bit (flags & 0x0008), stored comp!=uncomp, deflate unconsumed bytes.
    let mut dd_zip = with_descriptor(&build_zip(&[("dd.txt", b"hello", 8, 0)]));
    let p_dd = dir.path().join("dd.zip");
    std::fs::write(&p_dd, &dd_zip).unwrap();
    extract_archive(&p_dd, &dest).unwrap();
    assert_eq!(std::fs::read(dest.join("dd.txt")).unwrap(), b"hello");
    let at = dd_zip.windows(4).position(|w| w == b"PK\x07\x08").unwrap();
    dd_zip[at + 4] ^= 1;
    let bad_descriptor = dir.path().join("bad-descriptor.zip");
    std::fs::write(&bad_descriptor, &dd_zip).unwrap();
    assert!(
        extract_archive(&bad_descriptor, &dest)
            .unwrap_err()
            .message
            .contains("data descriptor disagrees")
    );

    let mut stored_bad = build_zip(&[("s", b"hi", 0, 0)]);
    let cd_sb = stored_bad
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    stored_bad[22..26].copy_from_slice(&3u32.to_le_bytes());
    stored_bad[cd_sb + 24..cd_sb + 28].copy_from_slice(&3u32.to_le_bytes());
    let p_sb = dir.path().join("stored-bad.zip");
    std::fs::write(&p_sb, &stored_bad).unwrap();
    assert!(
        extract_archive(&p_sb, &dest)
            .unwrap_err()
            .message
            .contains("stored member size mismatch")
    );

    // Deflate stream with 1 extra trailing byte inside comp_size fails total_in check.
    let def_extra = build_zip(&[("d", b"hello", 8, 0)]);
    let cd_de = def_extra
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    let old_comp = u32::from_le_bytes(def_extra[18..22].try_into().unwrap());
    let new_comp = old_comp + 1;
    let eocd_de = def_extra
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .unwrap();
    let mut patched = Vec::new();
    patched.extend_from_slice(&def_extra[..cd_de]);
    patched.push(0xAA); // trailing byte inside compressed payload
    let new_cd_off = patched.len() as u32;
    patched.extend_from_slice(&def_extra[cd_de..eocd_de]);
    patched.extend_from_slice(&def_extra[eocd_de..]);
    patched[18..22].copy_from_slice(&new_comp.to_le_bytes());
    let ncd = new_cd_off as usize;
    patched[ncd + 20..ncd + 24].copy_from_slice(&new_comp.to_le_bytes());
    let neocd = patched
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .unwrap();
    patched[neocd + 16..neocd + 20].copy_from_slice(&new_cd_off.to_le_bytes());
    let p_de = dir.path().join("def-extra.zip");
    std::fs::write(&p_de, &patched).unwrap();
    assert!(
        extract_archive(&p_de, &dest)
            .unwrap_err()
            .message
            .contains("did not consume")
    );
}

#[test]
fn extractor_rejects_duplicate_members_and_unowned_zip_gaps() {
    let dir = tempdir();
    let dest = dir.path().join("out");
    std::fs::create_dir(&dest).unwrap();

    // Duplicate tar destination fails create_new check.
    let dup_tar = dir.path().join("dup.tar.gz");
    write_tar_gz(
        &dup_tar,
        &[("dup", "", b'0', b"a"), ("dup", "", b'0', b"b")],
    );
    assert!(
        extract_archive(&dup_tar, &dest)
            .unwrap_err()
            .message
            .contains("cannot create archive member")
    );

    let base = build_zip(&[("a", b"hi", 0, 0)]);
    let cd = base.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let eocd = base.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();

    // Unowned byte between member end and central directory.
    let mut after = [&base[..cd], &[0xAA][..], &base[cd..]].concat();
    let a_eocd = eocd + 1;
    after[a_eocd + 16..a_eocd + 20].copy_from_slice(&((cd + 1) as u32).to_le_bytes());
    let p_after = dir.path().join("gap-after.zip");
    std::fs::write(&p_after, &after).unwrap();
    assert!(
        extract_archive(&p_after, &dest)
            .unwrap_err()
            .message
            .contains("bytes after ZIP member belong to no entry")
    );

    // Extra padding byte inside central directory causes entry count mismatch.
    let mut cd_pad = [&base[..eocd], &[0x00][..], &base[eocd..]].concat();
    let cd_sz = (eocd - cd + 1) as u32;
    cd_pad[eocd + 1 + 12..eocd + 1 + 16].copy_from_slice(&cd_sz.to_le_bytes());
    let p_pad = dir.path().join("cd-pad.zip");
    std::fs::write(&p_pad, &cd_pad).unwrap();
    assert!(
        extract_archive(&p_pad, &dest)
            .unwrap_err()
            .message
            .contains("central directory entry count mismatch")
    );

    // Leading junk byte before first local header.
    let mut lead = [&[0xAA][..], base.as_slice()].concat();
    lead[cd + 1 + 42..cd + 1 + 46].copy_from_slice(&1u32.to_le_bytes());
    lead[eocd + 1 + 16..eocd + 1 + 20].copy_from_slice(&((cd + 1) as u32).to_le_bytes());
    let p_lead = dir.path().join("lead.zip");
    std::fs::write(&p_lead, &lead).unwrap();
    assert!(
        extract_archive(&p_lead, &dest)
            .unwrap_err()
            .message
            .contains("bytes before ZIP members belong to no entry")
    );
}

#[test]
fn zip_flags_the_release_reader_refuses_are_refused() {
    let stored = build_zip(&[("a", b"hi", 0, 0)]);
    let cd = stored.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let flagged = |flags: u16| {
        let mut raw = stored.clone();
        raw[6..8].copy_from_slice(&flags.to_le_bytes());
        raw[cd + 8..cd + 10].copy_from_slice(&flags.to_le_bytes());
        raw
    };
    // The deflate options (bits 1 and 2) and UTF-8 names (bit 11) are read.
    assert_eq!(zip_refusal(&flagged(0x0806)), None);
    for (flags, message) in [
        (0x0020, "a: compressed patched data (flag bit 5)"),
        (0x0040, "a: strong encryption (flag bit 6)"),
        (0x0010, "a: ZIP flags 0x0010 are unsupported"),
        (0x8000, "a: ZIP flags 0x8000 are unsupported"),
    ] {
        assert_eq!(
            zip_refusal(&flagged(flags)).as_deref(),
            Some(message),
            "flags {flags:#06x}"
        );
    }
    // A streaming extractor cannot find where described stored data ends.
    assert_eq!(
        zip_refusal(&with_descriptor(&stored)).as_deref(),
        Some("a: ZIP flags 0x0008 are unsupported")
    );
}

#[test]
fn zip_extra_fields_the_release_reader_refuses_are_refused() {
    let base = build_zip(&[("a", b"hi", 0, 0)]);
    let cd = base.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let eocd = base.len() - 22;
    let local = |extra: &[u8]| {
        let mut raw = [&base[..31], extra, &base[31..]].concat();
        raw[28..30].copy_from_slice(&(extra.len() as u16).to_le_bytes());
        let directory = (cd + extra.len()) as u32;
        raw[eocd + extra.len() + 16..][..4].copy_from_slice(&directory.to_le_bytes());
        raw
    };
    let central = |extra: &[u8]| {
        let mut raw = [&base[..eocd], extra, &base[eocd..]].concat();
        raw[cd + 30..cd + 32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
        let size = (eocd - cd + extra.len()) as u32;
        raw[eocd + extra.len() + 12..][..4].copy_from_slice(&size.to_le_bytes());
        raw
    };
    // Timestamp and Unix owner fields are read.
    let read = [0x55, 0x54, 5, 0, 1, 0, 0, 0, 0, 0x75, 0x78, 0, 0];
    assert_eq!(zip_refusal(&local(&read)), None);
    assert_eq!(zip_refusal(&central(&read)), None);
    for (extra, message) in [
        (
            &[0x75, 0x70, 0, 0][..],
            "a: Unicode path extra fields are unsupported",
        ),
        (
            &[0x6e, 0x75, 0, 0],
            "a: ZIP extra field 756e is unsupported",
        ),
        (&[0x55, 0x54, 0, 0], "a: empty ZIP extended timestamp field"),
        (
            &[0x55, 0x54, 1, 0, 1, 2],
            "a: trailing bytes in a ZIP extra field",
        ),
        (
            &[1, 0, 0, 0],
            "canary archive is a ZIP64 archive; release archives are not",
        ),
    ] {
        for (header, raw) in [("local", local(extra)), ("central", central(extra))] {
            assert_eq!(
                zip_refusal(&raw).as_deref(),
                Some(message),
                "{header} extra {extra:?}"
            );
        }
    }
}

#[test]
fn every_zip_entry_ends_where_the_next_starts() {
    let good = build_zip(&[("a", b"hi", 0, 0), ("b", b"hello", 8, 0)]);
    let cd = good.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let second = cd + 46 + 1;
    let eocd = good.len() - 22;
    // The directory need not list the entries in file order.
    let mut reordered = good.clone();
    reordered[cd..eocd].copy_from_slice(&[&good[second..eocd], &good[cd..second]].concat());
    assert_eq!(zip_refusal(&reordered), None);
    // A local header hidden between the 2 entries belongs to neither.
    let evil = build_zip(&[("a", b"EVIL", 0, 0)]);
    let hidden = &evil[..35];
    let b_off = u32::from_le_bytes(good[second + 42..second + 46].try_into().unwrap()) as usize;
    let mut gap = [&good[..b_off], hidden, &good[b_off..]].concat();
    let moved = |at: usize| (at + hidden.len()) as u32;
    gap[second + 42 + hidden.len()..][..4].copy_from_slice(&moved(b_off).to_le_bytes());
    gap[eocd + 16 + hidden.len()..][..4].copy_from_slice(&moved(cd).to_le_bytes());
    assert_eq!(
        zip_refusal(&gap).as_deref(),
        Some("bytes after ZIP member belong to no entry")
    );
}

#[test]
fn zip_comments_and_central_header_fields_the_release_reader_refuses_are_refused() {
    let base = build_zip(&[("a", b"hi", 0, 0)]);
    let cd = base.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let eocd = base.len() - 22;
    let patched = |at: usize, bytes: &[u8]| {
        let mut raw = base.clone();
        raw[at..at + bytes.len()].copy_from_slice(bytes);
        raw
    };
    // MS-DOS (0) is the other made-by host every tool tried writes.
    assert_eq!(zip_refusal(&patched(cd + 5, &[0])), None);
    let trailing = "trailing bytes after ZIP end of central directory";
    for (raw, message) in [
        (
            [&patched(eocd + 20, &[3, 0])[..], b"hey"].concat(),
            trailing,
        ),
        (patched(eocd + 20, &[3, 0]), trailing),
        (
            patched(cd + 5, &[1]),
            "a: ZIP made-by host 1 is unsupported; release archives use 0 (MS-DOS) or 3 (Unix)",
        ),
        (
            patched(cd + 6, &[45]),
            "a: ZIP version needed 0x002d is unsupported; release archives need 2.0 or lower",
        ),
        (
            patched(cd + 7, &[1]),
            "a: ZIP version needed 0x0114 is unsupported; release archives need 2.0 or lower",
        ),
        (
            patched(cd + 34, &[1]),
            "a: multi-disk ZIP entries are unsupported",
        ),
    ] {
        assert_eq!(zip_refusal(&raw).as_deref(), Some(message));
    }
}
