// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

mod support;

use crc32fast::Hasher;
use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
#[cfg(unix)]
use release_policy::binary_release::MAX_ARCHIVE_BYTES;
use release_policy::binary_release::{
    DOCUMENTS, MAX_DECOMPRESSED_BYTES, MAX_MEMBER_BYTES, TARGETS, accept, asset_name, binaries,
    cargo_package, check_no_build_paths, confined_path, data_names, digests, find_data_files,
    find_documents, handoff_names, linkage, macho_linkage, member_names, needed_libraries, package,
    receive, resolve_path, sbom_lists, smoke_with_timeout, toolchain, verify,
};
use release_policy::common::sha256;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::File;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::time::Duration;
use support::{FakeGh, cli, cli_env, rule, symlink, tempdir};

const LINUX: &str = "x86_64-unknown-linux-musl";
const LINUX_ARM: &str = "aarch64-unknown-linux-musl";
const MACOS: &str = "x86_64-apple-darwin";
const MACOS_ARM: &str = "aarch64-apple-darwin";
const WIN: &str = "x86_64-pc-windows-msvc";
const WIN_ARM: &str = "aarch64-pc-windows-msvc";

type TarEntry<'a> = (&'a str, &'a [u8], u8, u32, &'a [u8]);

/// One USTAR header block with the given raw mode and size fields.
fn tar_block(name: &[u8], mode: &[u8], size: &[u8], typeflag: u8, prefix: &[u8]) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    hdr[..name.len()].copy_from_slice(name);
    hdr[100..100 + mode.len()].copy_from_slice(mode);
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    hdr[124..124 + size.len()].copy_from_slice(size);
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    hdr[345..345 + prefix.len()].copy_from_slice(prefix);
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    hdr
}

/// A tar stream of entries, padded to whole blocks, without the end blocks.
fn tar_stream(entries: &[TarEntry<'_>]) -> Vec<u8> {
    let mut tar = Vec::new();
    for &(name, data, typeflag, mode, prefix) in entries {
        let mode = format!("{mode:07o}\0");
        let size = format!("{:011o}\0", data.len());
        let hdr = tar_block(
            name.as_bytes(),
            mode.as_bytes(),
            size.as_bytes(),
            typeflag,
            prefix,
        );
        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        tar.resize(tar.len() + pad, 0);
    }
    tar
}

fn write_gz(path: &Path, bytes: &[u8]) {
    let file = File::create(path).unwrap();
    let mut gz = GzBuilder::new()
        .mtime(0)
        .write(file, Compression::default());
    gz.write_all(bytes).unwrap();
    gz.finish().unwrap();
}

fn write_tar_raw(path: &Path, entries: &[TarEntry<'_>]) {
    let mut tar = tar_stream(entries);
    tar.resize(tar.len() + 1024, 0);
    write_gz(path, &tar);
}

#[allow(clippy::too_many_arguments)]
fn build_single_zip(
    path: &Path,
    name: &str,
    data: &[u8],
    ext_attr: u32,
    method: u16,
    flags: u16,
    extra: &[u8],
    corrupt_crc: bool,
    with_zip64_locator: bool,
) {
    let mut hasher = Hasher::new();
    hasher.update(data);
    let crc = hasher.finalize() ^ if corrupt_crc { 1 } else { 0 };
    let payload = if method == 0 {
        data.to_vec()
    } else {
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    };
    let mut buf = Vec::new();
    let name_b = name.as_bytes();
    buf.extend_from_slice(b"PK\x03\x04");
    buf.extend_from_slice(&20u16.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&method.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0x0021u16.to_le_bytes());
    buf.extend_from_slice(&crc.to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(name_b);
    buf.extend_from_slice(&payload);

    let cd_off = buf.len() as u32;
    let mut cd = Vec::new();
    cd.extend_from_slice(b"PK\x01\x02");
    cd.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes());
    cd.extend_from_slice(&20u16.to_le_bytes());
    cd.extend_from_slice(&flags.to_le_bytes());
    cd.extend_from_slice(&method.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0x0021u16.to_le_bytes());
    cd.extend_from_slice(&crc.to_le_bytes());
    cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
    cd.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
    cd.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&ext_attr.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(name_b);
    cd.extend_from_slice(extra);

    let cd_size = cd.len() as u32;
    buf.extend_from_slice(&cd);
    if with_zip64_locator {
        buf.extend_from_slice(b"PK\x06\x07");
        buf.extend_from_slice(&[0u8; 16]);
    }
    buf.extend_from_slice(b"PK\x05\x06");
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_off.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    std::fs::write(path, buf).unwrap();
}

fn macho_binary(cputype: u32, filetype: u32, commands: &[(u32, &[u8])]) -> Vec<u8> {
    let mut cmd_bytes = Vec::new();
    for &(cmd, payload) in commands {
        let len = (8 + payload.len()) as u32;
        cmd_bytes.extend_from_slice(&cmd.to_le_bytes());
        cmd_bytes.extend_from_slice(&len.to_le_bytes());
        cmd_bytes.extend_from_slice(payload);
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"\xcf\xfa\xed\xfe");
    out.extend_from_slice(&cputype.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&filetype.to_le_bytes());
    out.extend_from_slice(&(commands.len() as u32).to_le_bytes());
    out.extend_from_slice(&(cmd_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&cmd_bytes);
    out
}

fn macho_str_cmd(path: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&24u32.to_le_bytes()); // str offset from command start; 8 + 16 = 24
    p.extend_from_slice(&[0u8; 12]);
    p.extend_from_slice(path);
    p.push(0);
    while p.len() % 8 != 0 {
        p.push(0);
    }
    p
}

fn setup_tree(dir: &Path) {
    let src = dir.join("crate");
    std::fs::create_dir_all(src.join("assets")).unwrap();
    std::fs::write(src.join("LICENSE"), "apache\n").unwrap();
    std::fs::write(src.join("README.md"), "readme\n").unwrap();
    std::fs::write(src.join("NOTICE"), "notice\n").unwrap();
    std::fs::write(src.join("assets/cfg.json"), "{}\n").unwrap();
    std::fs::write(dir.join("LICENSE"), "root-lic\n").unwrap();
    std::fs::write(dir.join("README.md"), "root-readme\n").unwrap();
}

fn linux_package(root: &Path, execs: &Path, out: &Path) -> std::path::PathBuf {
    package(
        execs,
        "app",
        LINUX,
        "my-app",
        "1.2.3",
        &root.join("crate"),
        root,
        1_700_000_000,
        out,
        "assets/cfg.json",
    )
    .unwrap()
}

#[test]
fn validation_names_documents_and_data_files() {
    assert_eq!(
        asset_name("my-tool", "1.2.3", LINUX).unwrap(),
        "my-tool-1.2.3-x86_64-unknown-linux-musl.tar.gz"
    );
    assert_eq!(
        asset_name("my-tool", "0.0.1", WIN).unwrap(),
        "my-tool-0.0.1-x86_64-pc-windows-msvc.zip"
    );
    assert!(asset_name("BadStem", "1.0.0", LINUX).is_err());
    assert!(asset_name("my-tool", "01.0.0", LINUX).is_err());
    assert!(asset_name("my-tool", "1.0.0", "riscv64").is_err());

    assert_eq!(binaries("one two_b").unwrap(), ["one", "two_b"]);
    assert!(binaries("").is_err());
    assert!(binaries("dup dup").is_err());
    assert!(binaries("bad/name").is_err());

    assert_eq!(
        data_names("sub/a.txt\n\n  b.json  \n").unwrap(),
        [
            ("a.txt".into(), "sub/a.txt".into()),
            ("b.json".into(), "b.json".into())
        ]
    );
    assert!(data_names("../evil").is_err());
    assert!(data_names("sub/LICENSE").is_err());
    assert!(data_names("a/same.txt\nb/same.txt").is_err());

    let extra: Vec<&str> = (0..11).map(|_| "x").collect();
    let _ = extra;
    assert_eq!(
        member_names("b a", WIN, &["LICENSE", "README.md"], &["cfg.json"]).unwrap(),
        ["b.exe", "a.exe", "LICENSE", "README.md", "cfg.json"]
    );
    let too_many = [
        "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11",
    ];
    assert!(member_names("a b", LINUX, &DOCUMENTS, &too_many).is_err());
    assert!(
        member_names("a", LINUX, &["LICENSE"], &["license"])
            .unwrap_err()
            .contains("distinct members")
    );

    let tmp = tempdir();
    let base = tmp.path();
    setup_tree(base);
    let docs = find_documents(&base.join("crate"), base).unwrap();
    assert_eq!(docs.len(), 3);
    assert_eq!(
        std::fs::read_to_string(&docs["LICENSE"]).unwrap(),
        "apache\n"
    );

    let empty = base.join("empty");
    std::fs::create_dir(&empty).unwrap();
    assert_eq!(
        find_documents(&empty, &empty).unwrap_err(),
        "missing release documents: LICENSE, README.md"
    );

    let data = find_data_files(&base.join("crate"), "assets/cfg.json\n").unwrap();
    assert_eq!(data.len(), 1);
    assert!(find_data_files(&base.join("crate"), "missing.txt").is_err());

    let outside = base.join("secret.txt");
    std::fs::write(&outside, "secret").unwrap();
    let link = base.join("crate/link.txt");
    if symlink(&outside, &link) {
        assert!(find_data_files(&base.join("crate"), "link.txt").is_err());
    }
}

#[test]
fn cargo_package_cli_requires_the_exact_registry_allowlist() {
    let tmp = tempdir();
    let root = tmp.path();
    let manifest = root.join("Cargo.toml");
    let args = [
        "binary-release",
        "cargo-package",
        "--manifest",
        "Cargo.toml",
        "--version",
        "1.2.3",
        "--binary",
        "demo",
    ];
    let mut crates_io = args.to_vec();
    crates_io.extend(["--crate-registry", "crates-io"]);
    for publish in [
        "false",
        "true",
        "[]",
        r#""crates-io""#,
        r#"["other"]"#,
        r#"["crates-io", "other"]"#,
        r#"["crates-io", "crates-io"]"#,
    ] {
        std::fs::write(
            &manifest,
            format!("[package]\nname = \"demo\"\nversion = \"1.2.3\"\npublish = {publish}\n"),
        )
        .unwrap();
        let out = cli(root, &crates_io, "");
        assert_ne!(out.code, 0, "{publish}");
        assert!(out.stderr.contains("must set publish = [\"crates-io\"]"));
    }
    std::fs::write(
        &manifest,
        "[package]\nname = \"demo\"\nversion = \"1.2.3\"\npublish = [\"crates-io\"]\n",
    )
    .unwrap();
    assert_ne!(cli(root, &args, "").code, 0);
    let out = cli(root, &crates_io, "");
    assert_eq!(
        (out.code, out.stdout.as_str()),
        (0, "demo\n"),
        "{}",
        out.stderr
    );
}

#[test]
fn cargo_package_and_toolchain_checks() {
    let tmp = tempdir();
    let root = tmp.path();
    let comp = root.join("comp");
    std::fs::create_dir_all(&comp).unwrap();

    let manifest = comp.join("Cargo.toml");
    std::fs::write(
        &manifest,
        "[package]\nname = \"demo\"\nversion = \"1.2.3\"\npublish = false\n[[bin]]\nname = \"helper\"\n",
    )
    .unwrap();
    assert_eq!(
        cargo_package(&manifest, "1.2.3", "demo helper").unwrap(),
        "demo"
    );
    assert!(cargo_package(&manifest, "1.2.4", "demo").is_err());
    assert!(cargo_package(&manifest, "1.2.3", "missing").is_err());

    std::fs::write(
        &manifest,
        "[package]\nname = \"demo\"\nversion = \"1.2.3\"\n",
    )
    .unwrap();
    assert!(
        cargo_package(&manifest, "1.2.3", "demo")
            .unwrap_err()
            .contains("publish = false")
    );

    std::fs::write(
        &manifest,
        "[package]\nname = \"demo\"\nversion.workspace = true\npublish = false\n",
    )
    .unwrap();
    assert!(
        cargo_package(&manifest, "1.2.3", "demo")
            .unwrap_err()
            .contains("workspace inheritance")
    );

    std::fs::write(&manifest, "[workspace]\n").unwrap();
    assert!(
        cargo_package(&manifest, "1.2.3", "demo")
            .unwrap_err()
            .contains("[package]")
    );

    std::fs::write(&manifest, b"\xff").unwrap();
    assert!(cargo_package(&manifest, "1.2.3", "demo").is_err());

    // Toolchain resolution: root fallback then component override, legacy refused.
    std::fs::write(
        root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.99.1\"\n",
    )
    .unwrap();
    assert_eq!(toolchain(&comp, root).unwrap(), "1.99.1");

    std::fs::write(
        comp.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"nightly\"\n",
    )
    .unwrap();
    assert!(
        toolchain(&comp, root)
            .unwrap_err()
            .contains("MAJOR.MINOR.PATCH")
    );

    std::fs::write(
        comp.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.98.0\"\n",
    )
    .unwrap();
    assert_eq!(toolchain(&comp, root).unwrap(), "1.98.0");

    std::fs::write(comp.join("rust-toolchain"), "1.99.1\n").unwrap();
    assert!(
        toolchain(&comp, root)
            .unwrap_err()
            .contains("use rust-toolchain.toml")
    );

    let outside = tempdir();
    assert!(
        toolchain(outside.path(), root)
            .unwrap_err()
            .contains("is not inside")
    );
}

/// `package` output verified by `verify` for an executable whose deflate
/// stream far exceeds one 64 KiB output step: half text, half random bytes.
#[test]
fn package_and_verify_roundtrip_a_large_executable() {
    let tmp = tempdir();
    let root = tmp.path();
    setup_tree(root);
    let execs = root.join("execs");
    std::fs::create_dir(&execs).unwrap();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut exe: Vec<u8> = b"MZ text ".repeat(80_000);
    exe.extend((0..655_000).map(|_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    }));
    std::fs::write(execs.join("app.exe"), &exe).unwrap();
    let out = root.join("dist");
    let zip = package(
        &execs,
        "app",
        WIN,
        "my-app",
        "1.2.3",
        &root.join("crate"),
        root,
        100,
        &out,
        "",
    )
    .unwrap();
    let extracted = root.join("extracted");
    verify(&zip, "app", WIN, Some(&extracted), "").unwrap();
    assert!(std::fs::read(extracted.join("app.exe")).unwrap() == exe);
}

#[test]
fn package_and_verify_roundtrip_and_traps() {
    let tmp = tempdir();
    let root = tmp.path();
    setup_tree(root);
    let execs = root.join("execs");
    std::fs::create_dir(&execs).unwrap();
    std::fs::write(execs.join("app"), b"elf").unwrap();
    std::fs::write(execs.join("app.exe"), b"pe").unwrap();
    let out = root.join("dist");

    let tgz = linux_package(root, &execs, &out);
    assert!(tgz.exists());
    // Refuses overwrite.
    assert!(
        package(
            &execs,
            "app",
            LINUX,
            "my-app",
            "1.2.3",
            &root.join("crate"),
            root,
            0,
            &out,
            ""
        )
        .is_err()
    );

    let extracted = root.join("extracted_tgz");
    let got = verify(&tgz, "app", LINUX, Some(&extracted), "assets/cfg.json").unwrap();
    assert_eq!(got, ["app", "LICENSE", "NOTICE", "README.md", "cfg.json"]);
    assert_eq!(std::fs::read(extracted.join("app")).unwrap(), b"elf");
    assert!(verify(&tgz, "app", LINUX, Some(&extracted), "assets/cfg.json").is_err());

    let zip_path = package(
        &execs,
        "app",
        WIN,
        "my-app",
        "1.2.3",
        &root.join("crate"),
        root,
        100,
        &out,
        "assets/cfg.json",
    )
    .unwrap();
    let ext_zip = root.join("extracted_zip");
    assert_eq!(
        verify(&zip_path, "app", WIN, Some(&ext_zip), "assets/cfg.json").unwrap(),
        ["app.exe", "LICENSE", "NOTICE", "README.md", "cfg.json"]
    );
    assert_eq!(std::fs::read(ext_zip.join("app.exe")).unwrap(), b"pe");

    // Malformed / trapped archives.
    let bad = root.join("bad.zip");
    type ZipTrap<'a> = (
        &'a str,
        &'a [u8],
        u32,
        u16,
        u16,
        &'a [u8],
        bool,
        bool,
        &'a str,
    );
    let zip_traps: &[ZipTrap<'_>] = &[
        (
            "app.exe",
            b"x",
            (0o100_644) << 16,
            8,
            0,
            &[],
            false,
            true,
            "ZIP64",
        ),
        (
            "app.exe",
            b"x",
            (0o100_644) << 16,
            8,
            0,
            &[1, 0, 0, 0],
            false,
            false,
            "ZIP64",
        ),
        (
            "app.exe",
            b"x",
            (0o100_644) << 16,
            8,
            0,
            &[],
            true,
            false,
            "Bad CRC-32",
        ),
        (
            "app.exe/",
            b"",
            (0o040_755) << 16,
            0,
            0,
            &[],
            false,
            false,
            "not a regular file",
        ),
        (
            "app.exe",
            b"x",
            (0o120_777) << 16,
            0,
            0,
            &[],
            false,
            false,
            "not a regular file",
        ),
        (
            "app.exe",
            b"x",
            (0o100_644) << 16,
            99,
            0,
            &[],
            false,
            false,
            "unsupported ZIP compression method",
        ),
        (
            "app.exe",
            b"x",
            (0o100_644) << 16,
            8,
            1,
            &[],
            false,
            false,
            "encrypted ZIP",
        ),
    ];
    for &(name, data, ext_attr, method, flags, extra, corrupt_crc, zip64_locator, fragment) in
        zip_traps
    {
        build_single_zip(
            &bad,
            name,
            data,
            ext_attr,
            method,
            flags,
            extra,
            corrupt_crc,
            zip64_locator,
        );
        assert!(
            verify(&bad, "app", WIN, None, "")
                .unwrap_err()
                .contains(fragment),
            "{fragment}"
        );
    }

    std::fs::write(&bad, b"not a zip").unwrap();
    assert!(
        verify(&bad, "app", WIN, None, "")
            .unwrap_err()
            .contains("end of central directory")
    );

    // Hostile ZIP claiming comp_size = 0xFFFF_FFFE in CD must refuse without allocating 4 GiB.
    build_single_zip(
        &bad,
        "app.exe",
        b"x",
        (0o100_644) << 16,
        0,
        0,
        &[],
        false,
        false,
    );
    let mut raw = std::fs::read(&bad).unwrap();
    let cd_pos = raw.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    raw[cd_pos + 20..cd_pos + 24].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    std::fs::write(&bad, raw).unwrap();
    assert!(
        verify(&bad, "app", WIN, None, "")
            .unwrap_err()
            .contains("Overlapped entries: 'app.exe'")
    );

    // Hostile STORED ZIP with comp_size != uncomp_size must refuse with size mismatch.
    build_single_zip(
        &bad,
        "app.exe",
        b"0123456789",
        (0o100_644) << 16,
        0,
        0,
        &[],
        false,
        false,
    );
    let mut raw = std::fs::read(&bad).unwrap();
    let cd_pos = raw.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    raw[cd_pos + 24..cd_pos + 28].copy_from_slice(&1u32.to_le_bytes());
    raw[22..26].copy_from_slice(&1u32.to_le_bytes());
    std::fs::write(&bad, raw).unwrap();
    assert!(
        verify(&bad, "app", WIN, None, "")
            .unwrap_err()
            .contains("uncompressed size mismatch")
    );

    // Tar traps: PAX header, symlink, dir, bad checksum, traversal, non-executable, bomb.
    let bad_tar = root.join("bad.tar.gz");
    write_tar_raw(
        &bad_tar,
        &[
            ("PaxHeaders.0/app", b"11 path=x\n", b'x', 0o644, b""),
            ("app", b"x", b'0', 0o755, b""),
        ],
    );
    assert!(
        verify(&bad_tar, "app", LINUX, None, "")
            .unwrap_err()
            .contains("PAX headers")
    );

    write_tar_raw(
        &bad_tar,
        &[
            ("pax_global_header", b"11 comment=a\n", b'g', 0o644, b""),
            ("app", b"x", b'0', 0o755, b""),
        ],
    );
    assert!(
        verify(&bad_tar, "app", LINUX, None, "")
            .unwrap_err()
            .contains("PAX headers")
    );

    write_tar_raw(&bad_tar, &[("link", b"", b'2', 0o777, b"")]);
    assert!(
        verify(&bad_tar, "app", LINUX, None, "")
            .unwrap_err()
            .contains("not a regular file")
    );

    write_tar_raw(
        &bad_tar,
        &[
            ("app", b"x", b'0', 0o755, b""),
            ("app", b"y", b'0', 0o755, b""),
        ],
    );
    assert!(
        verify(&bad_tar, "app", LINUX, None, "")
            .unwrap_err()
            .contains("duplicate member")
    );

    write_tar_raw(
        &bad_tar,
        &[
            ("app", b"x", b'0', 0o755, b""),
            ("LICENSE", b"l", b'0', 0o644, b""),
            ("license", b"m", b'0', 0o644, b""),
        ],
    );
    assert!(
        verify(&bad_tar, "app", LINUX, None, "")
            .unwrap_err()
            .contains("duplicate member license")
    );

    write_tar_raw(&bad_tar, &[("../app", b"x", b'0', 0o755, b"")]);
    assert!(
        verify(&bad_tar, "app", LINUX, None, "")
            .unwrap_err()
            .contains("unsafe member name")
    );

    write_tar_raw(
        &bad_tar,
        &[
            ("app", b"x", b'0', 0o644, b""),
            ("LICENSE", b"l", b'0', 0o644, b""),
            ("README.md", b"r", b'0', 0o644, b""),
        ],
    );
    assert!(
        verify(&bad_tar, "app", LINUX, None, "")
            .unwrap_err()
            .contains("not executable")
    );

    write_tar_raw(
        &bad_tar,
        &[
            ("LICENSE", b"l", b'0', 0o644, b""),
            ("README.md", b"r", b'0', 0o644, b""),
        ],
    );
    assert!(
        verify(&bad_tar, "app", LINUX, None, "")
            .unwrap_err()
            .contains("executable app is missing")
    );

    write_tar_raw(
        &bad_tar,
        &[
            ("app", b"x", b'0', 0o755, b""),
            ("README.md", b"r", b'0', 0o644, b""),
        ],
    );
    assert!(
        verify(&bad_tar, "app", LINUX, None, "")
            .unwrap_err()
            .contains("members are")
    );

    // Corrupt tar checksum
    let mut bad_hdr_tar = vec![0u8; 1536];
    bad_hdr_tar[..3].copy_from_slice(b"app");
    bad_hdr_tar[148..156].copy_from_slice(b"000000\0 ");
    let mut gz = GzEncoder::new(File::create(&bad_tar).unwrap(), Compression::default());
    gz.write_all(&bad_hdr_tar).unwrap();
    gz.finish().unwrap();
    assert!(
        verify(&bad_tar, "app", LINUX, None, "")
            .unwrap_err()
            .contains("checksum")
    );

    // Archive decompression bomb (> MAX_DECOMPRESSED_BYTES of compressed zeros)
    let bomb = root.join("bomb.tar.gz");
    {
        let mut gz = GzEncoder::new(File::create(&bomb).unwrap(), Compression::fast());
        let zeros = vec![0u8; 1024 * 1024];
        let chunks = (MAX_DECOMPRESSED_BYTES / zeros.len()) + 2;
        for _ in 0..chunks {
            gz.write_all(&zeros).unwrap();
        }
        gz.finish().unwrap();
    }
    assert!(
        verify(&bomb, "app", LINUX, None, "")
            .unwrap_err()
            .contains("size limit")
    );

    // Truncated tar claiming a 512 MiB member must fail cleanly without allocating 512 MiB.
    let huge_hdr = root.join("huge_hdr.tar.gz");
    {
        let mut blk = [0u8; 512];
        blk[..3].copy_from_slice(b"app");
        blk[100..108].copy_from_slice(b"0000755\0");
        blk[108..116].copy_from_slice(b"0000000\0");
        blk[116..124].copy_from_slice(b"0000000\0");
        blk[124..136].copy_from_slice(format!("{:011o}\0", MAX_MEMBER_BYTES).as_bytes());
        blk[136..148].copy_from_slice(b"00000000000\0");
        blk[148..156].fill(b' ');
        blk[156] = b'0';
        blk[257..263].copy_from_slice(b"ustar\0");
        blk[263..265].copy_from_slice(b"00");
        let cksum: u32 = blk.iter().map(|&b| u32::from(b)).sum();
        blk[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());
        let mut gz = GzEncoder::new(File::create(&huge_hdr).unwrap(), Compression::default());
        gz.write_all(&blk).unwrap();
        gz.write_all(b"abcd").unwrap();
        gz.finish().unwrap();
    }
    assert!(
        verify(&huge_hdr, "app", LINUX, None, "")
            .unwrap_err()
            .contains("truncated tar member")
    );

    // Oversize file check without consuming disk on Unix sparse files
    #[cfg(unix)]
    {
        let huge = root.join("huge.tar.gz");
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&huge)
            .unwrap();
        f.set_len((MAX_ARCHIVE_BYTES as u64) + 1).unwrap();
        assert!(
            verify(&huge, "app", LINUX, None, "")
                .unwrap_err()
                .contains("archive size limit")
        );
    }
}

#[test]
fn windows_hardening_and_build_path_checks() {
    let win_no_cfg = "Format: COFF-x86-64\nArch: x86_64\n  IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE (0x40)\n  IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA (0x20)\n  IMAGE_DLL_CHARACTERISTICS_NX_COMPAT (0x100)\nNeededLibraries [\n  KERNEL32.dll\n]\n";
    let err = linkage(win_no_cfg, WIN).unwrap_err();
    assert!(
        err.contains("missing Windows PE hardening flags")
            && err.contains("IMAGE_DLL_CHARACTERISTICS_GUARD_CF"),
        "{err}"
    );
    assert!(
        check_no_build_paths(
            b"clean /src/main.rs",
            &["D:\\a\\repo", "/home/runner/work/repo", "", "/"],
        )
        .is_ok()
    );
    assert!(check_no_build_paths(b"x", &["D:\\a\\repo"]).is_ok());
    let leak_win =
        check_no_build_paths(b"prefix d:\\a\\repo\\src\\main.rs", &["D:\\a\\repo\\"]).unwrap_err();
    assert!(leak_win.contains("unremapped build path"), "{leak_win}");
    let leak_alt =
        check_no_build_paths(b"prefix D:/a/repo/src/main.rs", &["D:\\a\\repo"]).unwrap_err();
    assert!(leak_alt.contains("unremapped build path"), "{leak_alt}");
    let leak_unix = check_no_build_paths(
        b"prefix /home/runner/work/repo/src/main.rs",
        &["/home/runner/work/repo/"],
    )
    .unwrap_err();
    assert!(leak_unix.contains("unremapped build path"), "{leak_unix}");
}

#[test]
fn cli_check_paths_accepts_clean_and_rejects_leaked_executables() {
    let tmp = tempdir();
    let clean = tmp.path().join("clean.exe");
    let leaked = tmp.path().join("leaked.exe");
    std::fs::write(&clean, b"clean /src/main.rs").unwrap();
    std::fs::write(&leaked, b"oops D:\\a\\repo\\target\\release\\app.pdb").unwrap();

    let ok = cli(
        tmp.path(),
        &[
            "binary-release",
            "check-paths",
            "--executable",
            clean.to_str().unwrap(),
            "--forbid",
            "D:\\a\\repo",
        ],
        "",
    );
    assert_eq!(ok.code, 0, "{}", ok.stderr);
    assert!(ok.stdout.contains("contains no forbidden build paths"));

    let bad = cli(
        tmp.path(),
        &[
            "binary-release",
            "check-paths",
            "--executable",
            leaked.to_str().unwrap(),
            "--forbid",
            "D:\\a\\repo",
        ],
        "",
    );
    assert_eq!(bad.code, 1);
    assert!(
        bad.stderr.contains("unremapped build path"),
        "{}",
        bad.stderr
    );

    let missing = cli(
        tmp.path(),
        &[
            "binary-release",
            "check-paths",
            "--executable",
            tmp.path().join("missing.exe").to_str().unwrap(),
            "--forbid",
            "D:\\a\\repo",
        ],
        "",
    );
    assert_eq!(missing.code, 1);
}

#[test]
fn linkage_and_macho_linkage_validation() {
    let linux_ok = "Format: elf64-x86-64\nArch: x86_64\nNeededLibraries [\n]\n";
    assert!(linkage(linux_ok, LINUX).unwrap().is_empty());

    let linux_interp =
        "Format: elf64-x86-64\nArch: x86_64\nType: PT_INTERP\nNeededLibraries [\n]\n";
    assert!(
        linkage(linux_interp, LINUX)
            .unwrap_err()
            .contains("not a static")
    );

    let linux_so = "Format: elf64-x86-64\nArch: x86_64\nNeededLibraries [\n  libc.so.6\n]\n";
    assert!(linkage(linux_so, LINUX).unwrap_err().contains("libc.so.6"));

    assert!(
        linkage(linux_ok, LINUX_ARM)
            .unwrap_err()
            .contains("not an aarch64")
    );
    assert!(
        linkage("Format: a\nFormat: b\n", LINUX)
            .unwrap_err()
            .contains("more than one object")
    );
    assert!(
        linkage("Format: elf64-x86-64\nArch: x86_64\n", LINUX)
            .unwrap_err()
            .contains("no NeededLibraries")
    );
    assert!(needed_libraries("bad").is_err());

    let win_hardening = concat!(
        "  IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE (0x40)\n",
        "  IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA (0x20)\n",
        "  IMAGE_DLL_CHARACTERISTICS_NX_COMPAT (0x100)\n",
        "  IMAGE_DLL_CHARACTERISTICS_GUARD_CF (0x4000)\n",
    );
    let win_ok = format!(
        "Format: COFF-x86-64\nArch: x86_64\n{win_hardening}NeededLibraries [\n  KERNEL32.dll\n  api-ms-win-core-synch-l1-2-0.dll\n]\n"
    );
    assert_eq!(
        linkage(&win_ok, WIN).unwrap(),
        ["KERNEL32.dll", "api-ms-win-core-synch-l1-2-0.dll"]
    );

    let win_rt = "Format: COFF-ARM64\nArch: aarch64\nNeededLibraries [\n  VCRUNTIME140.dll\n]\n";
    assert!(
        linkage(win_rt, WIN_ARM)
            .unwrap_err()
            .contains("C runtime DLLs")
    );

    let win_path = "Format: COFF-x86-64\nArch: x86_64\nNeededLibraries [\n  C:\\bad.dll\n]\n";
    assert!(linkage(win_path, WIN).unwrap_err().contains("by path"));

    let win_foreign = "Format: COFF-x86-64\nArch: x86_64\nNeededLibraries [\n  zlib1.dll\n]\n";
    assert!(
        linkage(win_foreign, WIN)
            .unwrap_err()
            .contains("outside the pinned Windows system set")
    );

    assert!(
        linkage(linux_ok, MACOS)
            .unwrap_err()
            .contains("load commands")
    );
    assert!(
        macho_linkage(b"", LINUX)
            .unwrap_err()
            .contains("only a macOS")
    );

    let arm_ok = macho_binary(
        0x0100_000C,
        2,
        &[
            (0xE, &macho_str_cmd(b"/usr/lib/dyld")),
            (0xC, &macho_str_cmd(b"/usr/lib/libSystem.B.dylib")),
            (
                0x8000_0018,
                &macho_str_cmd(b"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"),
            ),
        ],
    );
    assert_eq!(
        macho_linkage(&arm_ok, MACOS_ARM).unwrap(),
        [
            "/usr/lib/libSystem.B.dylib",
            "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
        ]
    );

    assert!(
        macho_linkage(&arm_ok, MACOS)
            .unwrap_err()
            .contains("x86_64 Mach-O")
    );
    assert!(
        macho_linkage(b"\xca\xfe\xba\xbe", MACOS_ARM)
            .unwrap_err()
            .contains("thin 64-bit")
    );
    assert!(
        macho_linkage(b"\xcf\xfa\xed\xfe\x00", MACOS_ARM)
            .unwrap_err()
            .contains("malformed")
    );

    let bad_type = macho_binary(0x0100_0007, 6, &[]);
    assert!(
        macho_linkage(&bad_type, MACOS)
            .unwrap_err()
            .contains("file type")
    );

    let rpath = macho_binary(
        0x0100_000C,
        2,
        &[(0x8000_001C, &macho_str_cmd(b"@executable_path"))],
    );
    assert!(
        macho_linkage(&rpath, MACOS_ARM)
            .unwrap_err()
            .contains("run-path")
    );

    let dyld_env = macho_binary(0x0100_000C, 2, &[(0x27, &[])]);
    assert!(
        macho_linkage(&dyld_env, MACOS_ARM)
            .unwrap_err()
            .contains("environment variables")
    );

    let bad_dylinker = macho_binary(0x0100_000C, 2, &[(0xE, &macho_str_cmd(b"/tmp/dyld"))]);
    assert!(
        macho_linkage(&bad_dylinker, MACOS_ARM)
            .unwrap_err()
            .contains("dynamic linker")
    );

    let foreign_mac = macho_binary(
        0x0100_000C,
        2,
        &[(0xC, &macho_str_cmd(b"/opt/homebrew/lib/libz.dylib"))],
    );
    assert!(
        macho_linkage(&foreign_mac, MACOS_ARM)
            .unwrap_err()
            .contains("macOS does not ship")
    );

    let mismatched_fw = macho_binary(
        0x0100_000C,
        2,
        &[(
            0xC,
            &macho_str_cmd(b"/System/Library/Frameworks/Foo.framework/Versions/A/Bar"),
        )],
    );
    assert!(
        macho_linkage(&mismatched_fw, MACOS_ARM)
            .unwrap_err()
            .contains("macOS does not ship")
    );
}

#[test]
fn receive_digests_sbom_accept_and_cli() {
    let tmp = tempdir();
    let root = tmp.path();
    setup_tree(root);
    let execs = root.join("execs");
    std::fs::create_dir(&execs).unwrap();
    std::fs::write(execs.join("app"), b"elf").unwrap();
    std::fs::write(execs.join("app.exe"), b"pe").unwrap();

    // Create archives for all 6 targets + source archives + SBOMs to test receive/digests/accept.
    let admit_dist = root.join("admit_dist");
    let pub_dist = root.join("pub_dist");
    std::fs::create_dir_all(&admit_dist).unwrap();
    std::fs::create_dir_all(&pub_dist).unwrap();

    let stem = "my-app";
    let version = "1.2.3";
    let names = handoff_names(stem, version).unwrap();
    assert_eq!(names.len(), 2 + TARGETS.len() * 2 + 1);

    let mut digest_args = Vec::new();
    let incoming_all = root.join("incoming_all");
    std::fs::create_dir(&incoming_all).unwrap();

    // Build target archives cleanly and test receive on Linux target.
    let build_out = root.join("built");
    let tgz = linux_package(root, &execs, &build_out);
    let tgz_bytes = std::fs::read(&tgz).unwrap();
    let tgz_name = tgz.file_name().unwrap().to_str().unwrap().to_owned();
    let inc_one = root.join("inc_one");
    std::fs::create_dir(&inc_one).unwrap();
    std::fs::write(inc_one.join(&tgz_name), &tgz_bytes).unwrap();
    std::fs::write(
        inc_one.join(format!("{tgz_name}.sha256")),
        format!("{}  {tgz_name}\n", sha256(&tgz_bytes)),
    )
    .unwrap();

    let admitted = receive(
        &inc_one,
        stem,
        version,
        "app",
        LINUX,
        &pub_dist,
        &root.join("recv_ext"),
        &root.join("crate"),
        root,
        "assets/cfg.json",
    )
    .unwrap();
    assert!(admitted.exists());

    // Failure unlinks failed admission, leaves already-existing files untouched.
    assert!(
        receive(
            &inc_one,
            stem,
            version,
            "app",
            LINUX,
            &pub_dist,
            &root.join("recv_ext2"),
            &root.join("crate"),
            root,
            "assets/cfg.json",
        )
        .is_err()
    );
    assert!(admitted.exists());

    let bad_dist = root.join("bad_dist");
    std::fs::write(
        inc_one.join(format!("{tgz_name}.sha256")),
        format!("{}  {tgz_name}\n", "0".repeat(64)),
    )
    .unwrap();
    assert!(
        receive(
            &inc_one,
            stem,
            version,
            "app",
            LINUX,
            &bad_dist,
            &root.join("recv_ext3"),
            &root.join("crate"),
            root,
            "assets/cfg.json",
        )
        .unwrap_err()
        .contains("recorded digest")
    );
    assert!(!bad_dist.join(&tgz_name).exists());

    // Populate all handoff files in admit_dist, incoming_all, and pub_dist for digests/accept.
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (role, fname) in &names {
        let data = if role.ends_with("-sbom") {
            json!({"packages": [{"name": "demo"}]})
                .to_string()
                .into_bytes()
        } else {
            format!("payload:{role}").into_bytes()
        };
        std::fs::write(admit_dist.join(fname), &data).unwrap();
        std::fs::write(incoming_all.join(fname), &data).unwrap();
        if !role.ends_with("-sbom") {
            std::fs::write(pub_dist.join(fname), &data).unwrap();
        }
        map.insert(role.clone(), sha256(&data));
    }

    let computed = digests(&admit_dist, stem, version).unwrap();
    assert_eq!(computed.len(), names.len());
    for line in &computed {
        digest_args.push(line.clone());
    }
    let sbom_path = admit_dist.join(&names[8].1);
    assert!(sbom_lists(&sbom_path, "demo").unwrap());
    assert!(!sbom_lists(&sbom_path, "other").unwrap());

    let kept = accept(&incoming_all, &pub_dist, stem, version, &digest_args).unwrap();
    assert_eq!(kept.len(), names.len());
    assert!(pub_dist.join(&names.last().unwrap().1).exists());

    // Accept refuses duplicate/tampered inputs.
    assert!(accept(&incoming_all, &pub_dist, stem, version, &[]).is_err());
    let mut dup = digest_args.clone();
    dup.push(digest_args[0].clone());
    assert!(
        accept(&incoming_all, &pub_dist, stem, version, &dup)
            .unwrap_err()
            .contains("repeated")
    );

    // CLI integration + confined_path + smoke via FakeGh.
    let assets_out = cli(
        root,
        &[
            "binary-release",
            "assets",
            "--stem",
            stem,
            "--version",
            version,
        ],
        "",
    );
    assert_eq!(assets_out.code, 0);
    assert_eq!(assets_out.stdout.lines().count(), names.len());

    let bad_epoch = cli(
        root,
        &[
            "binary-release",
            "package",
            "--binary",
            "app",
            "--target",
            LINUX,
            "--stem",
            stem,
            "--version",
            version,
            "--epoch",
            "-1",
            "--executables",
            execs.to_str().unwrap(),
            "--source",
            root.join("crate").to_str().unwrap(),
            "--root",
            root.to_str().unwrap(),
            "--output-dir",
            build_out.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(bad_epoch.code, 1);
    assert_eq!(
        bad_epoch.stderr,
        "binary_release: epoch is not a Unix time: '-1'\n"
    );

    let sbom_ok = cli(
        root,
        &[
            "binary_release",
            "sbom-lists",
            "--package",
            "demo",
            "--sbom",
            sbom_path.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(sbom_ok.code, 0);
    assert_eq!(
        sbom_ok.stdout,
        format!(
            "{} lists demo\n",
            sbom_path.file_name().unwrap().to_str().unwrap()
        )
    );

    let fake = FakeGh::program(
        "smoke-app",
        json!([rule(&["--version"], "smoke-app 1.2.3\nextra\n", "", 0)]),
    );
    let smoke_exe = fake
        .bin()
        .join(format!("smoke-app{}", std::env::consts::EXE_SUFFIX));
    let mut env_pairs = fake.env();
    env_pairs.push((
        "RUNNER_TEMP".into(),
        fake.bin().parent().unwrap().to_string_lossy().into_owned(),
    ));
    let env_refs: Vec<(&str, &str)> = env_pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let smoke_out = cli_env(
        root,
        &[
            "binary-release",
            "smoke",
            "--version",
            "1.2.3",
            "--executable",
            smoke_exe.to_str().unwrap(),
        ],
        "",
        &env_refs,
    );
    assert_eq!(smoke_out.code, 0, "stderr: {}", smoke_out.stderr);
    assert_eq!(smoke_out.stdout, "smoke-app 1.2.3\n");

    // Bad version from smoke
    fake.set_rules(json!([rule(&["--version"], "smoke-app 9.9.9\n", "", 0)]));
    let smoke_bad = cli_env(
        root,
        &[
            "binary-release",
            "smoke",
            "--version",
            "1.2.3",
            "--executable",
            smoke_exe.to_str().unwrap(),
        ],
        "",
        &env_refs,
    );
    assert_eq!(smoke_bad.code, 1);
    assert!(
        smoke_bad
            .stderr
            .contains("expected a first line ending in ' 1.2.3'")
    );

    // Outside trusted base refused by confined_path
    let outside_base = if cfg!(windows) {
        r"C:\outside\nowhere"
    } else {
        "/etc/passwd"
    };
    assert!(
        confined_path(outside_base)
            .unwrap_err()
            .contains("outside the working, workspace and temporary directories")
    );
}

#[test]
fn cli_runs_every_binary_release_subcommand() {
    let tmp = tempdir();
    let root = tmp.path();
    setup_tree(root);
    let execs = root.join("execs");
    std::fs::create_dir(&execs).unwrap();
    std::fs::write(execs.join("app"), b"elf").unwrap();
    let text = |p: &Path| p.to_str().unwrap().to_owned();
    let run = |args: &[&str]| {
        let mut full = vec!["binary-release"];
        full.extend_from_slice(args);
        cli(root, &full, "")
    };
    let (stem, version, data) = ("my-app", "1.2.3", "assets/cfg.json");
    let source = text(&root.join("crate"));
    let root_arg = text(root);

    let manifest = root.join("crate").join("Cargo.toml");
    std::fs::write(
        &manifest,
        "[package]\nname = \"demo\"\nversion = \"1.2.3\"\npublish = false\n",
    )
    .unwrap();
    let out = run(&[
        "cargo-package",
        "--version",
        version,
        "--binary",
        "demo",
        "--manifest",
        &text(&manifest),
    ]);
    assert_eq!(
        (out.code, out.stdout.as_str()),
        (0, "demo\n"),
        "{}",
        out.stderr
    );

    std::fs::write(
        root.join("crate").join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.98.0\"\n",
    )
    .unwrap();
    let out = run(&["toolchain", "--source", &source, "--root", &root_arg]);
    assert_eq!(
        (out.code, out.stdout.as_str()),
        (0, "1.98.0\n"),
        "{}",
        out.stderr
    );

    let built = root.join("built");
    let out = run(&[
        "package",
        "--binary",
        "app",
        "--target",
        LINUX,
        "--stem",
        stem,
        "--version",
        version,
        "--epoch",
        "1700000000",
        "--executables",
        &text(&execs),
        "--source",
        &source,
        "--root",
        &root_arg,
        "--output-dir",
        &text(&built),
        "--data-files",
        data,
    ]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let archive = Path::new(out.stdout.trim_end()).to_path_buf();
    let package_args = |epoch: &'static str, executables: String| {
        vec![
            "package".to_owned(),
            "--binary".into(),
            "app".into(),
            "--target".into(),
            LINUX.into(),
            "--stem".into(),
            stem.into(),
            "--version".into(),
            version.into(),
            "--epoch".into(),
            epoch.into(),
            "--executables".into(),
            executables,
            "--source".into(),
            source.clone(),
            "--root".into(),
            root_arg.clone(),
            "--output-dir".into(),
            text(&root.join("built-again")),
        ]
    };
    let refs = |args: &[String]| run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    let huge = refs(&package_args("99999999999999999999", text(&execs)));
    assert_eq!(
        (huge.code, huge.stderr.as_str()),
        (
            1,
            "binary_release: epoch is not a Unix time: '99999999999999999999'
"
        )
    );
    let missing = refs(&package_args("1700000000", text(&root.join("no-execs"))));
    assert_eq!(missing.code, 1);
    assert!(
        missing.stderr.starts_with("binary_release: "),
        "{}",
        missing.stderr
    );
    assert!(archive.starts_with(resolve_path(&built)), "{}", out.stdout);
    let name = archive.file_name().unwrap().to_str().unwrap().to_owned();

    let extract = root.join("extracted");
    let verify_args = [
        "verify",
        "--binary",
        "app",
        "--target",
        LINUX,
        "--archive",
        &text(&archive),
        "--data-files",
        data,
    ];
    let listed = run(&verify_args);
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let mut with_extract = verify_args.to_vec();
    let extract_arg = text(&extract);
    with_extract.extend(["--extract-dir", extract_arg.as_str()]);
    let extracted = run(&with_extract);
    assert_eq!((extracted.code, &extracted.stdout), (0, &listed.stdout));
    assert!(extract.join("app").is_file());

    let incoming = root.join("incoming");
    std::fs::create_dir(&incoming).unwrap();
    let bytes = std::fs::read(&archive).unwrap();
    std::fs::write(incoming.join(&name), &bytes).unwrap();
    std::fs::write(
        incoming.join(format!("{name}.sha256")),
        format!("{}  {name}\n", sha256(&bytes)),
    )
    .unwrap();
    let out = run(&[
        "receive",
        "--stem",
        stem,
        "--version",
        version,
        "--binary",
        "app",
        "--target",
        LINUX,
        "--incoming",
        &text(&incoming),
        "--dist",
        &text(&root.join("dist")),
        "--extract-dir",
        &text(&root.join("received")),
        "--source",
        &source,
        "--root",
        &root_arg,
        "--data-files",
        data,
    ]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.trim_end().ends_with(&name), "{}", out.stdout);
    let empty = root.join("empty-incoming");
    std::fs::create_dir(&empty).unwrap();
    let refused = run(&[
        "receive",
        "--stem",
        stem,
        "--version",
        version,
        "--binary",
        "app",
        "--target",
        LINUX,
        "--incoming",
        &text(&empty),
        "--dist",
        &text(&root.join("dist-empty")),
        "--extract-dir",
        &text(&root.join("received-empty")),
        "--source",
        &source,
        "--root",
        &root_arg,
    ]);
    assert_eq!(refused.code, 1);
    assert!(
        refused.stderr.starts_with("binary_release: "),
        "{}",
        refused.stderr
    );

    let readobj = root.join("readobj.txt");
    std::fs::write(
        &readobj,
        concat!(
            "Format: COFF-x86-64\nArch: x86_64\n",
            "  IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE (0x40)\n",
            "  IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA (0x20)\n",
            "  IMAGE_DLL_CHARACTERISTICS_NX_COMPAT (0x100)\n",
            "  IMAGE_DLL_CHARACTERISTICS_GUARD_CF (0x4000)\n",
            "NeededLibraries [\n  KERNEL32.dll\n]\n",
        ),
    )
    .unwrap();
    let out = run(&[
        "linkage",
        "--target",
        WIN,
        "--readobj-output",
        &text(&readobj),
    ]);
    assert_eq!(
        (out.code, out.stdout.as_str()),
        (0, "KERNEL32.dll\n"),
        "{}",
        out.stderr
    );

    let clean_bin = root.join("clean.bin");
    std::fs::write(&clean_bin, b"remapped /src/lib.rs").unwrap();
    let out = run(&[
        "check-paths",
        "--executable",
        &text(&clean_bin),
        "--forbid",
        "D:\\a\\example\\repo",
    ]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("contains no forbidden build paths"));

    let leaky_bin = root.join("leaky.bin");
    std::fs::write(&leaky_bin, b"leaked D:\\a\\example\\repo\\src\\main.rs").unwrap();
    let out = run(&[
        "check-paths",
        "--executable",
        &text(&leaky_bin),
        "--forbid",
        "D:\\a\\example\\repo",
    ]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.contains("unremapped build path"),
        "{}",
        out.stderr
    );

    let macho = root.join("macho");
    std::fs::write(
        &macho,
        macho_binary(
            0x0100_000C,
            2,
            &[
                (0xE, &macho_str_cmd(b"/usr/lib/dyld")),
                (0xC, &macho_str_cmd(b"/usr/lib/libSystem.B.dylib")),
            ],
        ),
    )
    .unwrap();
    let out = run(&[
        "macho-linkage",
        "--target",
        MACOS_ARM,
        "--executable",
        &text(&macho),
    ]);
    assert_eq!(
        (out.code, out.stdout.as_str()),
        (0, "/usr/lib/libSystem.B.dylib\n"),
        "{}",
        out.stderr
    );

    let names = handoff_names(stem, version).unwrap();
    let (dist, staged) = (root.join("handoff"), root.join("staged"));
    std::fs::create_dir(&dist).unwrap();
    std::fs::create_dir(&staged).unwrap();
    for (role, file) in &names {
        let body = json!({"packages": [{"name": role}]}).to_string();
        std::fs::write(dist.join(file), &body).unwrap();
        if !role.ends_with("-sbom") {
            std::fs::write(staged.join(file), &body).unwrap();
        }
    }
    let sbom = text(&dist.join(&names.iter().find(|(r, _)| r.ends_with("-sbom")).unwrap().1));
    let out = run(&["sbom-lists", "--package", "absent", "--sbom", &sbom]);
    assert_eq!(out.code, 1);
    assert!(
        out.stderr.ends_with(" does not list the package absent\n"),
        "{}",
        out.stderr
    );

    let out = run(&[
        "digests",
        "--stem",
        stem,
        "--version",
        version,
        "--dist",
        &text(&dist),
    ]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(out.stdout.lines().count(), names.len());
    let mut accept_args = vec![
        "accept".to_owned(),
        "--stem".into(),
        stem.into(),
        "--version".into(),
        version.into(),
        "--incoming".into(),
        text(&dist),
        "--dist".into(),
        text(&staged),
    ];
    for line in out.stdout.lines() {
        accept_args.extend(["--digest".to_owned(), line.to_owned()]);
    }
    let accept_refs: Vec<&str> = accept_args.iter().map(String::as_str).collect();
    let out = run(&accept_refs);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(out.stdout.lines().count(), names.len());
}

#[test]
fn zip_structures_that_lie_are_refused() {
    let tmp = tempdir();
    let bad = tmp.path().join("bad.zip");
    let built = |data: &[u8], method: u16, extra: &[u8]| {
        build_single_zip(
            &bad,
            "app.exe",
            data,
            0o100_644 << 16,
            method,
            0,
            extra,
            false,
            false,
        );
        std::fs::read(&bad).unwrap()
    };
    let refused = |raw: &[u8]| {
        std::fs::write(&bad, raw).unwrap();
        verify(&bad, "app", WIN, None, "").unwrap_err()
    };
    let stored = built(b"0123456789", 0, &[]);
    let eocd = stored.len() - 22;
    let cd = stored.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    let patched = |at: usize, bytes: &[u8]| {
        let mut raw = stored.clone();
        raw[at..at + bytes.len()].copy_from_slice(bytes);
        raw
    };

    for (raw, message) in [
        (
            patched(eocd + 8, &2u16.to_le_bytes()),
            "bad.zip lists 1 members in a 53-byte directory",
        ),
        (
            patched(eocd + 4, &1u16.to_le_bytes()),
            "bad.zip: malformed ZIP end of central directory",
        ),
        (
            patched(eocd + 20, &5u16.to_le_bytes()),
            "bad.zip: malformed ZIP end of central directory",
        ),
        (
            patched(cd, b"PK\x01\x09"),
            "bad.zip: malformed ZIP central directory entry",
        ),
        (
            patched(cd + 32, &100u16.to_le_bytes()),
            "bad.zip: truncated ZIP central directory entry",
        ),
        (
            patched(eocd + 16, &(eocd as u32 + 1).to_le_bytes()),
            "bad.zip: malformed ZIP central directory offset",
        ),
        (
            patched(eocd + 12, &57u32.to_le_bytes()),
            "bad.zip: malformed ZIP central directory offset",
        ),
        (
            patched(eocd + 8, &[0; 4]),
            "bad.zip: trailing data in ZIP central directory",
        ),
        (
            patched(cd + 42, &(eocd as u32).to_le_bytes()),
            "bad.zip: truncated ZIP local header for app.exe",
        ),
        (
            patched(0, b"PK\x03\x05"),
            "Bad magic number for file header in bad.zip",
        ),
        (
            patched(cd + 20, &u32::MAX.to_le_bytes()),
            "bad.zip is a ZIP64 archive; release archives are not",
        ),
    ] {
        assert_eq!(refused(&raw), message);
    }

    // A name flagged as UTF-8 must decode as UTF-8.
    let mut raw = patched(cd + 8, &0x800u16.to_le_bytes());
    raw[cd + 46] = 0xff;
    assert!(refused(&raw).contains("can't decode byte 0xff"));

    // A deflated entry that inflates to fewer or more bytes than its headers
    // state, and one whose sizes differ between its headers.
    let deflated = built(b"0123456789", 8, &[]);
    let dcd = deflated
        .windows(4)
        .rposition(|w| w == b"PK\x01\x02")
        .unwrap();
    for size in [11u32, 9] {
        let mut raw = deflated.clone();
        raw[dcd + 24..dcd + 28].copy_from_slice(&size.to_le_bytes());
        assert_eq!(
            refused(&raw),
            "app.exe: the local header's flags, method, CRC or sizes differ from the central directory's"
        );
        raw[22..26].copy_from_slice(&size.to_le_bytes());
        assert_eq!(refused(&raw), "app.exe: uncompressed size mismatch");
    }

    // Other whole extra fields are skipped; the archive then fails only for
    // its missing documents. A field cut short or naming a Unicode path is
    // refused, as zipfile refuses the one and renames the entry for the other.
    let raw = built(b"x", 0, &[0x55, 0x54, 1, 0, 7]);
    assert!(refused(&raw).starts_with("members are ['app.exe']"));
    let raw = built(b"x", 0, &[0x55, 0x54, 1, 0, 7, 0]);
    assert_eq!(
        refused(&raw),
        "app.exe: trailing bytes in a ZIP extra field"
    );
    let raw = built(b"x", 0, &[0x55, 0x54, 9, 0]);
    assert_eq!(refused(&raw), "Corrupt extra field 5455 (size=9)");
    let raw = built(b"x", 0, &[0x75, 0x70, 0, 0]);
    assert_eq!(
        refused(&raw),
        "app.exe: Unicode path extra fields are unsupported"
    );
}

/// A stored ZIP of (central directory name, local header name, data) entries.
fn stored_zip(entries: &[(&[u8], &[u8], &[u8])]) -> Vec<u8> {
    let (mut out, mut central) = (Vec::new(), Vec::new());
    for &(central_name, local_name, data) in entries {
        let mut hasher = Hasher::new();
        hasher.update(data);
        let sums: Vec<u8> = [hasher.finalize(), data.len() as u32, data.len() as u32]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let offset = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04\x14\0\0\0\0\0\0\0\x21\0");
        out.extend_from_slice(&sums);
        out.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(local_name);
        out.extend_from_slice(data);
        central.extend_from_slice(b"PK\x01\x02\x14\x03\x14\0\0\0\0\0\0\0\x21\0");
        central.extend_from_slice(&sums);
        central.extend_from_slice(&(central_name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&(0o100_644u32 << 16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(central_name);
    }
    let count = (entries.len() as u16).to_le_bytes();
    let mut end = b"PK\x05\x06\0\0\0\0".to_vec();
    end.extend_from_slice(&count);
    end.extend_from_slice(&count);
    end.extend_from_slice(&(central.len() as u32).to_le_bytes());
    end.extend_from_slice(&(out.len() as u32).to_le_bytes());
    end.extend_from_slice(&[0, 0]);
    [out, central, end].concat()
}

#[test]
fn zip_entries_zipfile_refuses_are_refused() {
    let tmp = tempdir();
    let zip = tmp.path().join("z.zip");
    let check = |raw: &[u8]| {
        std::fs::write(&zip, raw).unwrap();
        verify(&zip, "app", WIN, None, "")
    };
    let mut entries: [(&[u8], &[u8], &[u8]); 3] = [
        (b"app.exe", b"app.exe", b"x"),
        (b"LICENSE", b"LICENSE", b"l"),
        (b"README.md", b"README.md", b"r"),
    ];
    let good = stored_zip(&entries);
    assert_eq!(check(&good).unwrap(), ["app.exe", "LICENSE", "README.md"]);
    let first = good.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let last = good.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    let eocd = good.len() - 22;
    let patched = |at: usize, bytes: &[u8]| {
        let mut raw = good.clone();
        raw[at..at + bytes.len()].copy_from_slice(bytes);
        raw
    };
    let sizes = [2u8, 0, 0, 0, 2, 0, 0, 0];
    for (raw, message) in [
        (
            patched(first + 8, &0x20u16.to_le_bytes()),
            "app.exe: compressed patched data (flag bit 5)",
        ),
        (
            patched(first + 8, &0x40u16.to_le_bytes()),
            "app.exe: strong encryption (flag bit 6)",
        ),
        (
            patched(first + 6, &[64]),
            "app.exe: ZIP version needed 0x0040 is unsupported; release archives need 2.0 or lower",
        ),
        // Data that runs into the next entry, or into the central directory.
        (
            patched(first + 20, &sizes),
            "Overlapped entries: 'app.exe' (possible zip bomb)",
        ),
        (
            patched(last + 20, &sizes),
            "Overlapped entries: 'README.md' (possible zip bomb)",
        ),
        // zipfile reads the directory that ends at the end record.
        (
            [&good[..eocd], b"junk", &good[eocd..]].concat(),
            "z.zip: malformed ZIP central directory offset",
        ),
    ] {
        assert_eq!(check(&raw).unwrap_err(), message);
    }
    // A local header that names another file than the central directory.
    entries[0].1 = b"../evil.exe";
    assert_eq!(
        check(&stored_zip(&entries)).unwrap_err(),
        "File name in directory 'app.exe' and header b'../evil.exe' differ."
    );
}

#[test]
fn archive_entries_that_escape_the_archive_root_are_refused() {
    let tmp = tempdir();
    let root = tmp.path();
    let out = root.join("out");
    // Absolute, parent, drive-relative, drive-absolute and UNC names, in both formats.
    let names = [
        "/app",
        "/etc/passwd",
        "..",
        "../app",
        "LICENSE/../app",
        "C:app",
        "C:\\app",
        "\\\\server\\share\\app",
    ];
    let tar = root.join("escape.tar.gz");
    let zip = root.join("escape.zip");
    for name in names {
        write_tar_raw(
            &tar,
            &[
                (name, b"x", b'0', 0o755, b""),
                ("app", b"x", b'0', 0o755, b""),
                ("LICENSE", b"l", b'0', 0o644, b""),
                ("README.md", b"r", b'0', 0o644, b""),
            ],
        );
        let tar_error = verify(&tar, "app", LINUX, Some(&out), "").unwrap_err();
        build_single_zip(&zip, name, b"x", 0o100_644 << 16, 0, 0, &[], false, false);
        let zip_error = verify(&zip, "app", WIN, Some(&out), "").unwrap_err();
        let unsafe_name = format!("unsafe member name {}", release_policy::py::repr_str(name));
        assert_eq!(tar_error, unsafe_name);
        assert_eq!(zip_error, unsafe_name);
        assert!(!out.exists());
    }
    // A USTAR prefix joins into a path, which is refused like any other.
    write_tar_raw(&tar, &[("app", b"x", b'0', 0o755, b"..")]);
    assert_eq!(
        verify(&tar, "app", LINUX, None, "").unwrap_err(),
        "unsafe member name '../app'"
    );
    // Symbolic and hard links are not regular files.
    for typeflag in *b"12" {
        write_tar_raw(&tar, &[("app", b"", typeflag, 0o777, b"")]);
        assert_eq!(
            verify(&tar, "app", LINUX, None, "").unwrap_err(),
            "app is not a regular file"
        );
    }
    build_single_zip(
        &zip,
        "app.exe",
        b"/etc/passwd",
        0o120_777 << 16,
        0,
        0,
        &[],
        false,
        false,
    );
    assert_eq!(
        verify(&zip, "app", WIN, None, "").unwrap_err(),
        "app.exe is not a regular file"
    );
    assert!(!out.exists());
}

#[test]
fn tar_streams_that_lie_are_refused() {
    let tmp = tempdir();
    let root = tmp.path();
    let tar = root.join("t.tar.gz");
    let refused = |bytes: &[u8]| {
        write_gz(&tar, bytes);
        verify(&tar, "app", LINUX, None, "").unwrap_err()
    };

    // Members without end blocks still read; an empty mode field reads as 0
    // and extracts as 0o644; a whole-block member needs no padding.
    let license = vec![b'l'; 512];
    let mut stream = tar_stream(&[("app", b"x", b'0', 0o755, b"")]);
    stream.extend_from_slice(&tar_block(b"LICENSE", b"", b"00000001000\0", b'0', b""));
    stream.extend_from_slice(&license);
    stream.extend_from_slice(&tar_stream(&[("README.md", b"r", b'0', 0o644, b"")]));
    write_gz(&tar, &stream);
    let out = root.join("nested").join("out");
    assert_eq!(
        verify(&tar, "app", LINUX, Some(&out), "").unwrap(),
        ["app", "LICENSE", "README.md"]
    );
    assert_eq!(std::fs::read(out.join("LICENSE")).unwrap(), license);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(out.join("LICENSE"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    assert_eq!(refused(&stream[..100]), "truncated tar archive");
    let mut trailing = stream.clone();
    trailing.extend_from_slice(&tar_block(
        b"PaxHeaders/x",
        b"0000644\0",
        b"00000000000\0",
        b'x',
        b"",
    ));
    trailing.extend_from_slice(&[0; 1024]);
    assert_eq!(refused(&trailing), "end of file header");
    // A gzip member whose deflate data is not deflate.
    std::fs::write(&tar, b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03garbage").unwrap();
    assert_eq!(
        verify(&tar, "app", LINUX, None, "").unwrap_err(),
        "corrupt deflate stream"
    );
    let pax = tar_block(b"PaxHeaders/app", b"0000644\0", b"00000002000\0", b'x', b"");
    assert_eq!(refused(&pax), "truncated PAX header in tar archive");
    let unpadded = &tar_stream(&[("app", b"x", b'0', 0o755, b"")])[..513];
    assert_eq!(refused(unpadded), "truncated tar padding for app");
    let directory = tar_stream(&[("bin/", b"", b'5', 0o755, b"")]);
    assert_eq!(refused(&directory), "bin is not a regular file");

    let names: Vec<String> = (0..13).map(|i| format!("m{i:02}")).collect();
    let entries: Vec<TarEntry<'_>> = names
        .iter()
        .map(|n| (n.as_str(), &b"x"[..], b'0', 0o644, &b""[..]))
        .collect();
    assert_eq!(
        refused(&tar_stream(&entries)),
        "m12 exceeds the archive's member count or size limit"
    );
}

#[test]
fn receive_and_accept_refuse_what_does_not_match() {
    let tmp = tempdir();
    let root = tmp.path();
    setup_tree(root);
    let execs = root.join("execs");
    std::fs::create_dir(&execs).unwrap();
    std::fs::write(execs.join("app"), b"elf").unwrap();
    let (stem, version) = ("my-app", "1.2.3");
    let tgz = linux_package(root, &execs, &root.join("built"));
    let archive = std::fs::read(&tgz).unwrap();
    let name = tgz.file_name().unwrap().to_str().unwrap().to_owned();
    std::fs::write(execs.join("app.exe"), b"exe").unwrap();
    for (triple, epoch, message) in [
        (LINUX, 1 << 33, "overflow in number field"),
        (
            WIN,
            4_354_819_200,
            "epoch 4354819200 is after 2107, the last year a ZIP holds",
        ),
    ] {
        let late = root.join(format!("late-{triple}"));
        let error = package(
            &execs,
            "app",
            triple,
            stem,
            version,
            &root.join("crate"),
            root,
            epoch,
            &late,
            "",
        )
        .unwrap_err();
        assert_eq!(error, message);
        assert_eq!(std::fs::read_dir(&late).unwrap().count(), 0);
    }
    let digest_line = |bytes: &[u8]| format!("{}  {name}\n", sha256(bytes)).into_bytes();
    let mut count = 0;
    let mut attempt = |archive: &[u8], digest: &[u8], source: &str| {
        count += 1;
        let incoming = root.join(format!("in{count}"));
        std::fs::create_dir(&incoming).unwrap();
        std::fs::write(incoming.join(&name), archive).unwrap();
        std::fs::write(incoming.join(format!("{name}.sha256")), digest).unwrap();
        let dist = root.join(format!("dist{count}"));
        let error = receive(
            &incoming,
            stem,
            version,
            "app",
            LINUX,
            &dist,
            &root.join(format!("ext{count}")),
            &root.join(source),
            root,
            "assets/cfg.json",
        )
        .unwrap_err();
        assert!(!dist.join(&name).exists());
        error
    };

    let not_one_line = format!("{name}.sha256 is not one sha256sum line for {name}");
    assert_eq!(attempt(&archive, &[b'0'; 1025], "crate"), not_one_line);
    assert_eq!(attempt(&archive, b"nonsense\n", "crate"), not_one_line);
    assert!(!attempt(b"junk", &digest_line(b"junk"), "crate").is_empty());

    // The tag lacks NOTICE, or holds a different README.md.
    for (dir, notice, readme) in [
        ("tag1", None, "readme\n"),
        ("tag2", Some("notice\n"), "other\n"),
    ] {
        let tag = root.join(dir);
        std::fs::create_dir_all(tag.join("assets")).unwrap();
        std::fs::write(tag.join("LICENSE"), "apache\n").unwrap();
        std::fs::write(tag.join("README.md"), readme).unwrap();
        std::fs::write(tag.join("assets/cfg.json"), "{}\n").unwrap();
        if let Some(text) = notice {
            std::fs::write(tag.join("NOTICE"), text).unwrap();
        }
    }
    assert_eq!(
        attempt(&archive, &digest_line(&archive), "tag1"),
        format!(
            "{name} ships ['LICENSE', 'NOTICE', 'README.md', 'cfg.json'], the tag has ['LICENSE', 'README.md', 'cfg.json']"
        )
    );
    assert_eq!(
        attempt(&archive, &digest_line(&archive), "tag2"),
        format!("{name}'s README.md differs from the tagged README.md")
    );

    #[cfg(unix)]
    {
        let sparse = root.join("sparse");
        let file = File::create(&sparse).unwrap();
        file.set_len(MAX_ARCHIVE_BYTES as u64 + 1).unwrap();
        drop(file);
        let incoming = root.join("in-big");
        std::fs::create_dir(&incoming).unwrap();
        std::fs::rename(&sparse, incoming.join(&name)).unwrap();
        std::fs::write(incoming.join(format!("{name}.sha256")), digest_line(b"")).unwrap();
        assert_eq!(
            receive(
                &incoming,
                stem,
                version,
                "app",
                LINUX,
                &root.join("dist-big"),
                &root.join("ext-big"),
                &root.join("crate"),
                root,
                "assets/cfg.json"
            )
            .unwrap_err(),
            format!("{name} exceeds the archive size limit")
        );
    }

    // An incoming entry that is a directory is not a regular file.
    let incoming = root.join("in-dir");
    std::fs::create_dir_all(incoming.join(&name)).unwrap();
    std::fs::write(
        incoming.join(format!("{name}.sha256")),
        digest_line(&archive),
    )
    .unwrap();
    assert_eq!(
        receive(
            &incoming,
            stem,
            version,
            "app",
            LINUX,
            &root.join("dist-dir"),
            &root.join("ext-dir"),
            &root.join("crate"),
            root,
            "assets/cfg.json"
        )
        .unwrap_err(),
        format!("{name} is not a regular file")
    );

    // accept: this job's own build, then the received copy, must match the digest.
    let names = handoff_names(stem, version).unwrap();
    let staged = |dir: &str, changed: Option<&str>| {
        let path = root.join(dir);
        std::fs::create_dir(&path).unwrap();
        for (role, file) in &names {
            if dir.starts_with("own") && role.ends_with("-sbom") {
                continue;
            }
            let body = if Some(file.as_str()) == changed {
                "changed"
            } else {
                role.as_str()
            };
            std::fs::write(path.join(file), body).unwrap();
        }
        path
    };
    let outputs: Vec<String> = names
        .iter()
        .map(|(role, _)| format!("{role}={}", sha256(role.as_bytes())))
        .collect();
    let first = names[0].1.as_str();
    let incoming = staged("acc-in", None);
    assert_eq!(
        accept(
            &incoming,
            &staged("own1", Some(first)),
            stem,
            version,
            &outputs
        )
        .unwrap_err(),
        format!("{first} from the admit job differs from this job's own")
    );
    assert_eq!(
        accept(
            &staged("acc-in2", Some(first)),
            &staged("own2", None),
            stem,
            version,
            &outputs
        )
        .unwrap_err(),
        format!("{first} does not match the admit job's digest")
    );
    assert_eq!(
        accept(&incoming, &staged("own3", None), stem, version, &outputs)
            .unwrap()
            .len(),
        names.len()
    );

    let sbom = root.join("sbom.json");
    for document in ["{}", "{\"packages\": 1}"] {
        std::fs::write(&sbom, document).unwrap();
        assert!(!sbom_lists(&sbom, "demo").unwrap());
    }
}

#[test]
fn smoke_macho_toolchain_and_manifest_refusals() {
    let tmp = tempdir();
    let root = tmp.path();

    let missing = root.join("missing-exe");
    assert!(
        smoke_with_timeout(&missing, "1.2.3", Duration::from_secs(5))
            .unwrap_err()
            .contains("missing-exe")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let slow = root.join("slow");
        std::fs::write(&slow, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A child forked by another test thread can hold the script open for
        // writing until it execs, so running it may first fail as busy.
        let error = (0..50)
            .map(|_| smoke_with_timeout(&slow, "1.2.3", Duration::from_secs(1)).unwrap_err())
            .find(|e| !e.contains("Text file busy"))
            .unwrap();
        assert_eq!(
            error,
            format!("Command '{}' timed out after 1 seconds", slow.display())
        );
    }

    const X86_64: u32 = 0x0100_0007;
    const EXECUTE: u32 = 2;
    let malformed = |bytes: &[u8]| {
        assert_eq!(
            macho_linkage(bytes, MACOS).unwrap_err(),
            "malformed Mach-O load commands"
        );
    };
    // A dylib command too short to hold its name offset.
    malformed(&macho_binary(X86_64, EXECUTE, &[(0xC, &[])]));
    // A dylib name without its terminating NUL.
    let mut unterminated = 24u32.to_le_bytes().to_vec();
    unterminated.extend_from_slice(&[0; 12]);
    unterminated.extend_from_slice(b"abc");
    malformed(&macho_binary(X86_64, EXECUTE, &[(0xC, &unterminated)]));
    // An unknown load command is skipped.
    let segment = macho_binary(X86_64, EXECUTE, &[(0x19, &[0; 8])]);
    assert_eq!(
        macho_linkage(&segment, MACOS).unwrap(),
        Vec::<String>::new()
    );
    // More commands counted than present, a command shorter than its header,
    // and commands that stop short of the declared size.
    let mut counted = segment.clone();
    counted[16..20].copy_from_slice(&2u32.to_le_bytes());
    malformed(&counted);
    let mut short = segment.clone();
    short[36..40].copy_from_slice(&4u32.to_le_bytes());
    malformed(&short);
    let mut slack = segment.clone();
    slack[20..24].copy_from_slice(&24u32.to_le_bytes());
    slack.extend_from_slice(&[0; 8]);
    malformed(&slack);

    // Toolchain files: a directory, unreadable TOML, then none at all.
    let tc = root.join("tc");
    let src = tc.join("src");
    std::fs::create_dir_all(src.join("rust-toolchain.toml")).unwrap();
    assert!(
        toolchain(&src, &tc)
            .unwrap_err()
            .ends_with("rust-toolchain.toml must be a regular file")
    );
    std::fs::remove_dir(src.join("rust-toolchain.toml")).unwrap();
    std::fs::write(src.join("rust-toolchain.toml"), "[toolchain\n").unwrap();
    assert!(
        toolchain(&src, &tc)
            .unwrap_err()
            .contains("rust-toolchain.toml is not readable TOML")
    );
    std::fs::remove_file(src.join("rust-toolchain.toml")).unwrap();
    assert!(
        toolchain(&src, &tc)
            .unwrap_err()
            .starts_with("no rust-toolchain.toml between ")
    );

    // Manifests: a missing version, a [[bin]] without a name, a symbolic link.
    let manifest = root.join("Cargo.toml");
    std::fs::write(&manifest, "[package]\nname = \"demo\"\npublish = false\n").unwrap();
    assert!(
        cargo_package(&manifest, "1.2.3", "demo")
            .unwrap_err()
            .ends_with("must state a literal package name and version; workspace inheritance is not supported")
    );
    std::fs::write(
        &manifest,
        "[package]\nname = \"demo\"\nversion = \"1.2.3\"\npublish = false\n\n[[bin]]\npath = \"src/main.rs\"\n",
    )
    .unwrap();
    assert_eq!(cargo_package(&manifest, "1.2.3", "demo").unwrap(), "demo");
    let linked = root.join("Linked.toml");
    if symlink(&manifest, &linked) {
        assert!(
            cargo_package(&linked, "1.2.3", "demo")
                .unwrap_err()
                .ends_with("must not be a symbolic link")
        );
    }
}

#[test]
fn paths_resolve_like_python_and_links_are_not_confined() {
    let tmp = tempdir();
    let root = resolve_path(tmp.path());
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(
        resolve_path(Path::new("no-such-dir/x")),
        resolve_path(&cwd.join("no-such-dir/x"))
    );
    assert_eq!(resolve_path(&root.join("a/../b")), root.join("b"));
    // Dangling links resolve through their relative or absolute targets.
    let relative = root.join("relative-link");
    let absolute = root.join("absolute-link");
    if symlink(Path::new("missing"), &relative) && symlink(&root.join("gone/missing"), &absolute) {
        assert_eq!(resolve_path(&relative), root.join("missing"));
        assert_eq!(resolve_path(&absolute), root.join("gone/missing"));
        assert!(
            confined_path(relative.to_str().unwrap())
                .unwrap_err()
                .ends_with("must not be a symbolic link")
        );
    }
}

#[test]
fn cli_verify_reports_a_refused_archive() {
    let tmp = tempdir();
    let root = tmp.path();
    let archive = root.join("bad.tar.gz");
    std::fs::write(&archive, b"not gzip").unwrap();
    let out = cli(
        root,
        &[
            "binary-release",
            "verify",
            "--binary",
            "app",
            "--target",
            LINUX,
            "--archive",
            archive.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(out.code, 1);
    assert!(out.stderr.starts_with("binary_release: "), "{}", out.stderr);
}

#[test]
fn package_refuses_a_name_too_long_for_ustar() {
    let tmp = tempdir();
    let root = tmp.path();
    setup_tree(root);
    let execs = root.join("execs");
    std::fs::create_dir(&execs).unwrap();
    let long = "a".repeat(101);
    std::fs::write(execs.join(&long), b"elf").unwrap();
    assert_eq!(
        package(
            &execs,
            &long,
            LINUX,
            "my-app",
            "1.2.3",
            &root.join("crate"),
            root,
            0,
            &root.join("out"),
            ""
        )
        .unwrap_err(),
        format!("USTAR member name too long: {long}")
    );
}

#[test]
fn package_refuses_an_output_directory_under_a_file() {
    let tmp = tempdir();
    let root = tmp.path();
    setup_tree(root);
    let execs = root.join("execs");
    std::fs::create_dir(&execs).unwrap();
    std::fs::write(execs.join("app"), b"elf").unwrap();
    let blocker = root.join("blocker");
    std::fs::write(&blocker, b"").unwrap();
    let error = package(
        &execs,
        "app",
        LINUX,
        "my-app",
        "1.2.3",
        &root.join("crate"),
        root,
        0,
        &blocker.join("out"),
        "",
    )
    .unwrap_err();
    assert!(error.contains("blocker"), "{error}");
}

#[test]
fn load_commands_longer_than_the_file_are_malformed() {
    let mut truncated = macho_binary(0x0100_000C, 2, &[]);
    truncated[20..24].copy_from_slice(&8u32.to_le_bytes());
    assert_eq!(
        macho_linkage(&truncated, MACOS_ARM).unwrap_err(),
        "malformed Mach-O load commands"
    );
}

#[test]
fn a_second_gzip_member_that_is_not_gzip_fails_the_member_read() {
    let tmp = tempdir();
    let tar = tmp.path().join("t.tar.gz");
    write_gz(
        &tar,
        &tar_block(b"app", b"0000755\0", b"00000000012\0", b'0', b""),
    );
    let mut bytes = std::fs::read(&tar).unwrap();
    bytes.extend_from_slice(b"not a gzip member");
    std::fs::write(&tar, bytes).unwrap();
    assert_eq!(
        verify(&tar, "app", LINUX, None, "").unwrap_err(),
        "invalid gzip header"
    );
}

/// Stop `path` opening whilst the returned hold lives: Windows keeps it open
/// unshared and Unix removes its permissions. None where the process opens it
/// anyway, as root does.
fn hold_unreadable(path: &Path) -> Option<Vec<File>> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(path)
            .unwrap();
        Some(vec![held])
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o0)).unwrap();
        File::open(path).is_err().then(Vec::new)
    }
}

#[test]
fn verify_reports_archives_and_extract_dirs_it_cannot_use() {
    let tmp = tempdir();
    let root = tmp.path();
    let error = verify(&root.join("missing.tar.gz"), "app", LINUX, None, "").unwrap_err();
    assert!(error.contains("missing.tar.gz"), "{error}");
    // A path ending in `..` has no file name, and a directory is no archive.
    let dir = root.join("dir");
    std::fs::create_dir(&dir).unwrap();
    for triple in [LINUX, WIN] {
        let error = verify(&dir.join(".."), "app", triple, None, "").unwrap_err();
        #[cfg(unix)]
        assert_eq!(error, "Is a directory (os error 21)", "{triple}");
        #[cfg(windows)]
        assert_eq!(
            error,
            format!(
                "[WinError 5] Access is denied: '{}'",
                dir.join("..").display().to_string().replace('\\', "\\\\")
            ),
            "{triple}"
        );
    }

    let tgz = root.join("ok.tar.gz");
    write_tar_raw(
        &tgz,
        &[
            ("app", b"x", b'0', 0o755, b""),
            ("LICENSE", b"l", b'0', 0o644, b""),
            ("README.md", b"r", b'0', 0o644, b""),
        ],
    );
    assert_eq!(
        verify(&tgz, "app", LINUX, None, "").unwrap(),
        ["app", "LICENSE", "README.md"]
    );
    let blocker = root.join("blocker");
    std::fs::write(&blocker, b"").unwrap();
    let error = verify(&tgz, "app", LINUX, Some(&blocker.join("out")), "").unwrap_err();
    assert!(error.contains("blocker"), "{error}");
    // `new/..` is the existing root, so creating it fails once `new` exists.
    let up = root.join("new").join("..");
    let error = verify(&tgz, "app", LINUX, Some(&up), "").unwrap_err();
    #[cfg(unix)]
    assert_eq!(error, format!("[Errno 17] File exists: '{}'", up.display()));
    #[cfg(windows)]
    assert_eq!(error, "entity already exists");

    if let Some(_hold) = hold_unreadable(&tgz) {
        for triple in [LINUX, WIN] {
            let error = verify(&tgz, "app", triple, None, "").unwrap_err();
            assert!(error.contains("ok.tar.gz"), "{triple}: {error}");
        }
    }
}

#[test]
fn receive_and_accept_report_inputs_they_cannot_open() {
    let tmp = tempdir();
    let root = tmp.path();
    setup_tree(root);
    let execs = root.join("execs");
    std::fs::create_dir(&execs).unwrap();
    std::fs::write(execs.join("app"), b"elf").unwrap();
    let (stem, version) = ("my-app", "1.2.3");
    let tgz = linux_package(root, &execs, &root.join("built"));
    let name = tgz.file_name().unwrap().to_str().unwrap().to_owned();
    let receive_into = |incoming: &Path, dist: &Path| {
        receive(
            incoming,
            stem,
            version,
            "app",
            LINUX,
            dist,
            &root.join("ext"),
            &root.join("crate"),
            root,
            "assets/cfg.json",
        )
        .unwrap_err()
    };

    let error = receive_into(&root.join("absent"), &root.join("dist0"));
    assert!(error.contains("absent"), "{error}");
    let incoming = root.join("incoming");
    std::fs::create_dir(&incoming).unwrap();
    let archive = std::fs::read(&tgz).unwrap();
    std::fs::write(incoming.join(&name), &archive).unwrap();
    std::fs::write(
        incoming.join(format!("{name}.sha256")),
        format!("{}  {name}\n", sha256(&archive)),
    )
    .unwrap();
    let blocker = root.join("blocker");
    std::fs::write(&blocker, b"").unwrap();
    let error = receive_into(&incoming, &blocker.join("dist"));
    assert!(error.contains("blocker"), "{error}");
    if let Some(_hold) = hold_unreadable(&incoming.join(&name)) {
        let dist = root.join("dist2");
        let error = receive_into(&incoming, &dist);
        assert!(error.contains(&name), "{error}");
        assert!(!dist.join(&name).exists());
    }

    let names = handoff_names(stem, version).unwrap();
    let outputs: Vec<String> = names
        .iter()
        .map(|(role, _)| format!("{role}={}", sha256(role.as_bytes())))
        .collect();
    let incoming = root.join("acc-in");
    std::fs::create_dir(&incoming).unwrap();
    for (role, file) in &names {
        std::fs::write(incoming.join(file), role).unwrap();
    }
    // This job's own build is missing.
    let own = root.join("own-empty");
    std::fs::create_dir(&own).unwrap();
    let error = accept(&incoming, &own, stem, version, &outputs).unwrap_err();
    assert!(
        names.iter().any(|(_, file)| error.contains(file.as_str())),
        "{error}"
    );
    // The received SBOM cannot be opened.
    let own = root.join("own");
    std::fs::create_dir(&own).unwrap();
    for (role, file) in &names {
        if !role.ends_with("-sbom") {
            std::fs::write(own.join(file), role).unwrap();
        }
    }
    let (_, sbom) = names
        .iter()
        .find(|(role, _)| role.ends_with("-sbom"))
        .unwrap();
    if let Some(_hold) = hold_unreadable(&incoming.join(sbom)) {
        let error = accept(&incoming, &own, stem, version, &outputs).unwrap_err();
        assert!(error.contains(sbom.as_str()), "{error}");
    }
}

#[test]
fn binary_release_cli_refuses_escaping_archive_members() {
    let tmp = tempdir();
    let root = tmp.path();
    let out = root.join("extracted");
    let tar = root.join("escape.tar.gz");
    let zip = root.join("escape.zip");
    for name in [
        "../app",
        "/etc/passwd",
        "\\root\\app",
        "sub/app",
        "C:app",
        "\\\\server\\share\\app",
    ] {
        write_tar_raw(
            &tar,
            &[
                (name, b"x", b'0', 0o755, b""),
                ("app", b"x", b'0', 0o755, b""),
                ("LICENSE", b"l", b'0', 0o644, b""),
                ("README.md", b"r", b'0', 0o644, b""),
            ],
        );
        build_single_zip(&zip, name, b"x", 0o100_644 << 16, 0, 0, &[], false, false);
        for (archive, target) in [(&tar, LINUX), (&zip, WIN)] {
            let res = support::cli(
                root,
                &[
                    "binary-release",
                    "verify",
                    "--archive",
                    archive.to_str().unwrap(),
                    "--binary",
                    "app",
                    "--target",
                    target,
                    "--extract-dir",
                    out.to_str().unwrap(),
                ],
                "",
            );
            assert_ne!(res.code, 0, "{name}: {}", res.stderr);
            assert!(
                res.stderr.contains("unsafe member name"),
                "{name}: {}",
                res.stderr
            );
            assert!(!out.exists());
        }
    }
    for bad_nul in ["LICENSE\0../app", "LICENSE\0"] {
        build_single_zip(
            &zip,
            bad_nul,
            b"x",
            0o100_644 << 16,
            0,
            0,
            &[],
            false,
            false,
        );
        let res = support::cli(
            root,
            &[
                "binary-release",
                "verify",
                "--archive",
                zip.to_str().unwrap(),
                "--binary",
                "app",
                "--target",
                WIN,
                "--extract-dir",
                out.to_str().unwrap(),
            ],
            "",
        );
        assert_ne!(res.code, 0, "{bad_nul:?}: {}", res.stderr);
        assert!(
            res.stderr.contains("unsafe member name"),
            "{bad_nul:?}: {}",
            res.stderr
        );
        assert!(!out.exists());
    }
}

/// Confinement still trusts the temporary directory once the working directory
/// has been removed. The CLI refuses to start without one, so this test runs
/// again in a child process, which removes its own working directory; Unix
/// allows that, Windows does not.
#[cfg(unix)]
#[test]
fn confinement_survives_a_removed_working_directory() {
    const CHILD: &str = "RELEASE_POLICY_TEST_REMOVED_CWD";
    let tmp = tempdir();
    if std::env::var_os(CHILD).is_none() {
        let gone = tmp.path().join("gone");
        std::fs::create_dir(&gone).unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "confinement_survives_a_removed_working_directory",
            ])
            .arg("--nocapture")
            .env(CHILD, "1")
            .current_dir(gone)
            .output()
            .unwrap();
        let passed = String::from_utf8_lossy(&out.stdout).contains("1 passed");
        assert!(out.status.success() && passed, "{out:?}");
        return;
    }
    std::fs::remove_dir(std::env::current_dir().unwrap()).unwrap();
    assert!(std::env::current_dir().is_err());
    let inside = tmp.path().join("inside");
    assert_eq!(
        confined_path(inside.to_str().unwrap()).unwrap(),
        resolve_path(&inside)
    );
}

/// Check that llvm-readobj parses the crafted thin and universal Mach-O images alike.
#[test]
fn llvm_readobj_reads_the_crafted_mach_o_files_alike() {
    let Ok(rustc) = std::process::Command::new("rustc").arg("-vV").output() else {
        return;
    };
    let host = String::from_utf8_lossy(&rustc.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap_or("")
        .trim()
        .to_owned();
    let Ok(sysroot) = std::process::Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
    else {
        return;
    };
    let bin_dir = Path::new(String::from_utf8_lossy(&sysroot.stdout).trim())
        .join("lib")
        .join("rustlib")
        .join(host)
        .join("bin");
    let Some(readobj) = ["llvm-readobj", "llvm-readobj.exe"]
        .into_iter()
        .map(|name| bin_dir.join(name))
        .find(|p| p.is_file())
    else {
        return;
    };

    const ARM64: u32 = 0x0100_000C;
    const X86_64: u32 = 0x0100_0007;
    const DYLIB_COMMANDS: [(&str, u32); 5] = [
        ("LC_LOAD_DYLIB", 0xC),
        ("LC_LOAD_WEAK_DYLIB", 0x8000_0018),
        ("LC_REEXPORT_DYLIB", 0x8000_001F),
        ("LC_LAZY_LOAD_DYLIB", 0x20),
        ("LC_LOAD_UPWARD_DYLIB", 0x8000_0023),
    ];
    let system_libs = [
        "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
        "/System/Library/Frameworks/Security.framework/Versions/A/Security",
        "/usr/lib/libSystem.B.dylib",
        "/usr/lib/libiconv.2.dylib",
    ];
    let mut cmds: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut dyld = 12u32.to_le_bytes().to_vec();
    dyld.extend_from_slice(b"/usr/lib/dyld\0");
    while !dyld.len().is_multiple_of(8) {
        dyld.push(0);
    }
    cmds.push((0xE, dyld));
    for lib in system_libs {
        cmds.push((0xC, macho_str_cmd(lib.as_bytes())));
    }
    for (name, kind) in DYLIB_COMMANDS {
        cmds.push((
            kind,
            macho_str_cmd(format!("/usr/lib/lib{name}.dylib").as_bytes()),
        ));
    }
    let cmd_refs: Vec<(u32, &[u8])> = cmds.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    let executable = macho_binary(ARM64, 2, &cmd_refs);

    let tmp = tempdir();
    let path = tmp.path().join("example");
    let read = |bytes: &[u8]| {
        std::fs::write(&path, bytes).unwrap();
        let out = std::process::Command::new(&readobj)
            .args(["--file-headers", "--needed-libs", path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };

    let mut from_readobj = needed_libraries(&read(&executable)).unwrap();
    let mut from_macho = macho_linkage(&executable, MACOS_ARM).unwrap();
    from_readobj.sort();
    from_macho.sort();
    assert_eq!(from_readobj, from_macho);

    let clean = macho_binary(
        X86_64,
        2,
        &[(0xC, &macho_str_cmd(b"/usr/lib/libSystem.B.dylib"))],
    );
    let evil = macho_binary(
        ARM64,
        2,
        &[
            (0xC, &macho_str_cmd(b"/usr/lib/libSystem.B.dylib")),
            (0xC, &macho_str_cmd(b"@rpath/libevil.dylib")),
        ],
    );
    let mut fat = Vec::new();
    fat.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    fat.extend_from_slice(&2u32.to_be_bytes());
    let mut offset = 4096u32;
    let mut body = Vec::new();
    for (cpu, slice) in [(X86_64, &clean), (ARM64, &evil)] {
        fat.extend_from_slice(&(cpu as i32).to_be_bytes());
        fat.extend_from_slice(&0i32.to_be_bytes());
        fat.extend_from_slice(&offset.to_be_bytes());
        fat.extend_from_slice(&(slice.len() as u32).to_be_bytes());
        fat.extend_from_slice(&12u32.to_be_bytes());
        body.extend_from_slice(slice);
        let pad = (4096 - (slice.len() % 4096)) % 4096;
        body.extend(std::iter::repeat_n(0u8, pad));
        offset += (slice.len() + pad) as u32;
    }
    fat.resize(4096, 0);
    fat.extend_from_slice(&body);
    let universal_out = read(&fat);
    assert_eq!(universal_out.matches("Format: Mach-O").count(), 2);
    assert!(universal_out.contains("@rpath/libevil.dylib"));
}
