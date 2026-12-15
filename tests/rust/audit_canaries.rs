// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit, extractor and CLI tests for `audit-binary-canaries`
//! (`scripts/audit_binary_canaries.sh`).
mod support;

use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder};
use release_policy::audit::{
    AuditResult, CmdOutput, CommandRunner, Io,
    canaries::{
        SIGNER_WORKFLOW, audit_binary_canaries_with, is_target_archive, load_binary_canaries,
        parse_sha256sums,
    },
    extract::{extract_archive, extract_zip_bounded, find_executables, is_executable_magic},
    rustsec::CargoEnv,
};
use release_policy::common::sha256;
use serde_json::{Value, json};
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

        // PAX tar.gz (with extended headers `x` and `g`, extra records, plus directory `5`).
        let pax = b"18 path=example\n15 size=15\n12 mtime=1\nmalformed\n";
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
    fn run(&mut self, _cwd: &Path, program: &str, args: &[&str]) -> AuditResult<CmdOutput> {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        if program == "gh" {
            self.gh_calls.push(owned);
            match (args.first().copied(), args.get(1).copied()) {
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
                    while i < args.len() {
                        if args[i] == "--dir" {
                            dir = PathBuf::from(args[i + 1]);
                            i += 2;
                        } else if args[i] == "--pattern" {
                            patterns.push(args[i + 1]);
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
                    let subject = args[2];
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
                _ => panic!("unexpected gh args: {args:?}"),
            }
        } else {
            assert_eq!(program, "cargo-audit");
            self.audit_calls.push(owned);
            if self.case == "advisory" {
                return Ok(CmdOutput::from_streams(
                    1,
                    String::new(),
                    "error: 1 vulnerability found\n".into(),
                ));
            }
            let bin_idx = args.iter().position(|&a| a == "bin").unwrap();
            let mut msg = String::new();
            for bin in &args[bin_idx + 1..] {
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
    let env = CargoEnv {
        cargo_home: Some(&fx.cargo_home),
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
    let env = CargoEnv {
        cargo_home: Some(&fx.cargo_home),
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
        fn run(&mut self, _cwd: &Path, _prog: &str, _args: &[&str]) -> AuditResult<CmdOutput> {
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

    // Missing provenance bundle fails.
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
    assert!(!is_target_archive(
        "../app-1.0.0-x86_64-unknown-linux-musl.tar.gz"
    ));
    assert_eq!(
        parse_sha256sums("\nonlyone\nabc  file.tar.gz\r\n"),
        vec![("abc".into(), "file.tar.gz".into())]
    );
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
    std::fs::write(&valid_zip, build_zip(&[("a.txt", b"hi", 0, 0)])).unwrap();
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
    bad_crc[cd_sig + 16] ^= 0xFF;
    let p_crc = dir.path().join("bad-crc.zip");
    std::fs::write(&p_crc, &bad_crc).unwrap();
    assert!(
        extract_archive(&p_crc, &d_pref)
            .unwrap_err()
            .message
            .contains("checksum")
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
                "--signer-digest", &sha2
            ],
            "",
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
                "--signer-digest", &sha2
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

    // Also run with explicit GH env var set (fails cleanly on existing work dir after resolving).
    let work_gh = dir.path().join("work-gh-set");
    let db_gh = dir.path().join("db-gh-set");
    let res_gh = cli_env(
        dir.path(),
        &[
            "audit-binary-canaries",
            &manifest.to_string_lossy(),
            &work_gh.to_string_lossy(),
            &db_gh.to_string_lossy(),
        ],
        "",
        &env_ref,
    );
    assert_eq!(res_gh.code, 1);
}
