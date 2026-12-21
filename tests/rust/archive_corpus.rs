// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! A differential corpus for `verify`: the archives earlier reviews crafted,
//! and one case per header field of a small valid ZIP and tar, set to 0, to
//! its maximum and one either side of its value. Each outcome must match
//! `tests/rust/data/archive_corpus.txt`, whose accepted listings were checked
//! against Python's zipfile and tarfile, bsdtar, UnZip, 7-Zip and GNU tar with
//! `tests/parity/archive_corpus.py` (see PORTING.md).
//!
//! `ARCHIVE_CORPUS_DIR=<dir>` writes each archive, the port's extraction and
//! `outcomes.txt` there; `ARCHIVE_CORPUS_BLESS=1` rewrites the expected file.

mod support;

use crc32fast::Hasher;
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder};
use release_policy::binary_release::verify;
use release_policy::common::sha256;
use std::io::Write;
use std::path::{Path, PathBuf};

const LINUX: &str = "x86_64-unknown-linux-musl";
const WIN: &str = "x86_64-pc-windows-msvc";
const EXPECTED: &str = "tests/rust/data/archive_corpus.txt";

fn crc(data: &[u8]) -> u32 {
    let mut hasher = Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn gz(stream: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(stream).unwrap();
    encoder.finish().unwrap()
}

fn u16s(values: &[usize]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|&v| (v as u16).to_le_bytes())
        .collect()
}

fn u32s(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn u64s(values: &[usize]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|&v| (v as u64).to_le_bytes())
        .collect()
}

#[derive(Clone)]
struct Entry {
    name: Vec<u8>,
    local_name: Vec<u8>,
    data: Vec<u8>,
    method: u16,
    local_method: u16,
    flags: u16,
    made: usize,
    attr: u32,
    local_extra: Vec<u8>,
    central_extra: Vec<u8>,
    comment: Vec<u8>,
    /// Stored bytes, when not the data or its deflate stream.
    payload: Option<Vec<u8>>,
    /// Local CRC and sizes, when not the central directory's.
    local_sums: Option<[u32; 3]>,
    /// Bytes after the entry's data (and descriptor).
    after: Vec<u8>,
}

fn entry(name: &str, data: &[u8]) -> Entry {
    Entry {
        name: name.into(),
        local_name: name.into(),
        data: data.into(),
        method: 0,
        local_method: 0,
        flags: 0,
        made: (3 << 8) | 20,
        attr: 0o100_644 << 16,
        local_extra: Vec::new(),
        central_extra: Vec::new(),
        comment: Vec::new(),
        payload: None,
        local_sums: None,
        after: Vec::new(),
    }
}

impl Entry {
    fn deflated(self) -> Self {
        Entry {
            method: 8,
            local_method: 8,
            ..self
        }
    }

    fn payload(&self) -> Vec<u8> {
        self.payload.clone().unwrap_or_else(|| {
            if self.method == 8 {
                deflate(&self.data)
            } else {
                self.data.clone()
            }
        })
    }

    fn sums(&self) -> [u32; 3] {
        [
            crc(&self.data),
            self.payload().len() as u32,
            self.data.len() as u32,
        ]
    }

    fn local(&self) -> Vec<u8> {
        let described = self.flags & 8 != 0;
        let sums = self
            .local_sums
            .unwrap_or(if described { [0; 3] } else { self.sums() });
        let mut out = b"PK\x03\x04".to_vec();
        out.extend(u16s(&[
            20,
            self.flags.into(),
            self.local_method.into(),
            0,
            0x21,
        ]));
        out.extend(u32s(&sums));
        out.extend(u16s(&[self.local_name.len(), self.local_extra.len()]));
        out.extend([&self.local_name[..], &self.local_extra, &self.payload()].concat());
        if described {
            out.extend(b"PK\x07\x08");
            out.extend(u32s(&self.sums()));
        }
        out.extend(&self.after);
        out
    }

    fn central(&self, offset: usize) -> Vec<u8> {
        let mut out = b"PK\x01\x02".to_vec();
        out.extend(u16s(&[
            self.made,
            20,
            self.flags.into(),
            self.method.into(),
            0,
            0x21,
        ]));
        out.extend(u32s(&self.sums()));
        out.extend(u16s(&[
            self.name.len(),
            self.central_extra.len(),
            self.comment.len(),
            0,
            0,
        ]));
        out.extend(u32s(&[self.attr, offset as u32]));
        out.extend([&self.name[..], &self.central_extra, &self.comment].concat());
        out
    }
}

fn end_record(count: usize, size: usize, offset: usize, comment: &[u8]) -> Vec<u8> {
    let mut out = b"PK\x05\x06".to_vec();
    out.extend(u16s(&[0, 0, count, count]));
    out.extend(u32s(&[size as u32, offset as u32]));
    out.extend(u16s(&[comment.len()]));
    out.extend(comment);
    out
}

/// A ZIP of `entries` after `lead` bytes that belong to no entry.
fn zip_after(lead: &[u8], entries: &[Entry]) -> Vec<u8> {
    let (mut out, mut cd) = (lead.to_vec(), Vec::new());
    for e in entries {
        cd.extend(e.central(out.len()));
        out.extend(e.local());
    }
    let end = end_record(entries.len(), cd.len(), out.len(), b"");
    [out, cd, end].concat()
}

fn zip(entries: &[Entry]) -> Vec<u8> {
    zip_after(b"", entries)
}

fn docs() -> [Entry; 2] {
    [entry("LICENSE", b"l"), entry("README.md", b"r")]
}

fn base_zip() -> Vec<u8> {
    let [license, readme] = docs();
    zip(&[
        entry("app.exe", b"good good good").deflated(),
        license,
        readme,
    ])
}

/// The round 2 review's z1: a ZIP64 locator before an end record 19 bytes into
/// the old 65,577-byte search, pointing at a directory that lists `EVIL`.
fn zip_locator() -> Vec<u8> {
    let seen = [
        entry("app.exe", b"good"),
        entry("LICENSE", b"l"),
        entry("README.md", b"r"),
    ];
    let mut out = Vec::new();
    let offsets: Vec<usize> = seen
        .iter()
        .map(|e| {
            let at = out.len();
            out.extend(e.local());
            at
        })
        .collect();
    let mut hidden = Vec::new();
    for e in [
        entry("app.exe", b"EVIL"),
        entry("LICENSE", b"l"),
        entry("README.md", b"r"),
    ] {
        hidden.extend(e.central(out.len()));
        out.extend(e.local());
    }
    let a_start = out.len();
    let mut a: Vec<u8> = (0..2).flat_map(|i| seen[i].central(offsets[i])).collect();
    let b_start = a_start + a.len() + 46 + seen[2].name.len();
    let mut z64 = b"PK\x06\x06".to_vec();
    z64.extend(u64s(&[44]));
    z64.extend(u16s(&[45, 45]));
    z64.extend(u32s(&[0, 0]));
    z64.extend(u64s(&[3, 3, hidden.len(), b_start]));
    let mut locator = b"PK\x06\x07".to_vec();
    locator.extend(u32s(&[0]));
    locator.extend(u64s(&[b_start + hidden.len()]));
    locator.extend(u32s(&[1]));
    let mut last = seen[2].clone();
    last.comment = [hidden, z64, locator].concat();
    a.extend(last.central(offsets[2]));
    let end = end_record(3, a.len(), a_start, &[b'A'; 65535]);
    [out, a, end, b"A".to_vec()].concat()
}

/// The round 2 review's z1b: an end record 1 byte farther back than zipfile searches.
fn zip_far_record() -> Vec<u8> {
    let [license, readme] = docs();
    let raw = zip(&[entry("app.exe", b"good"), license, readme]);
    let mut out = raw[..raw.len() - 2].to_vec();
    out.extend(u16s(&[65535]));
    out.extend([b'A'; 65535]);
    out.extend(b"AA");
    out
}

/// The round 2 review's z2 to z7: app.exe, LICENSE, README.md and NOTICE, one changed.
fn zip_local(kind: &str) -> Vec<u8> {
    let [license, readme] = docs();
    let mut entries = [
        entry("app.exe", b"good"),
        license,
        readme,
        entry("NOTICE", b"EVIL"),
    ];
    let evil = entry("app.exe", b"EVIL").local();
    match kind {
        "unicode-path" => {
            let mut path = vec![1];
            path.extend(u32s(&[crc(b"NOTICE")]));
            path.extend(b"app.exe");
            entries[3].local_extra = [u16s(&[0x7075, path.len()]), path].concat();
        }
        "local-size" => {
            entries[0].local_sums = Some([crc(b"goodEVIL"), 8, 8]);
            entries[0].after = b"EVIL".to_vec();
        }
        "local-method" => {
            let plain = b"EVIL-DECODED";
            let packed = deflate(plain);
            entries[3].local_sums = Some([crc(plain), packed.len() as u32, plain.len() as u32]);
            entries[3].data = packed;
            entries[3].local_method = 8;
        }
        "dos-dir" => {
            entries[3].made = 20;
            entries[3].attr = 0x10;
        }
        "gap" => entries[0].after = evil,
        _ => entries[3].after = evil,
    }
    zip(&entries)
}

/// Named ZIP cases beyond the field sweep: the earlier rounds' and the rules'.
fn zip_cases() -> Vec<(String, Vec<u8>)> {
    let [license, readme] = docs();
    let app = entry("app.exe", b"good good good").deflated();
    let with = |change: &dyn Fn(&mut Entry)| {
        let mut changed = app.clone();
        change(&mut changed);
        zip(&[changed, license.clone(), readme.clone()])
    };
    let mut cases = vec![
        ("z1-locator", zip_locator()),
        ("z1b-far-record", zip_far_record()),
        ("comment", {
            let raw = base_zip();
            let mut out = raw[..raw.len() - 2].to_vec();
            out.extend(u16s(&[3]));
            out.extend(b"hey");
            out
        }),
        ("appended", [base_zip(), b"x".to_vec()].concat()),
        (
            "lead",
            zip_after(b"lead", &[app.clone(), license.clone(), readme.clone()]),
        ),
        ("lying", with(&|e| e.local_name = b"../evil.exe".to_vec())),
        ("descriptor", with(&|e| e.flags = 8)),
        (
            "descriptor-stored",
            zip(&[
                Entry {
                    flags: 8,
                    ..entry("app.exe", b"good")
                },
                license.clone(),
                readme.clone(),
            ]),
        ),
        (
            "descriptor-local-sums",
            with(&|e| {
                e.flags = 8;
                e.local_sums = Some(e.sums());
            }),
        ),
        ("descriptor-wrong", {
            let mut raw = with(&|e| e.flags = 8);
            let at = raw.windows(4).position(|w| w == b"PK\x07\x08").unwrap();
            raw[at + 4] ^= 1;
            raw
        }),
        (
            "deflate-junk",
            with(&|e| e.payload = Some([deflate(&e.data), b"junk".to_vec()].concat())),
        ),
        (
            "deflate-cut",
            with(&|e| {
                let full = deflate(&e.data);
                e.payload = Some(full[..full.len() - 1].to_vec());
            }),
        ),
        (
            "method-12",
            with(&|e| {
                e.method = 12;
                e.local_method = 12;
            }),
        ),
        (
            "extra-ut",
            with(&|e| e.local_extra = vec![0x55, 0x54, 5, 0, 1, 0, 0, 0, 0]),
        ),
        (
            "extra-ux",
            with(&|e| e.central_extra = vec![0x75, 0x78, 0, 0]),
        ),
        ("extra-ntfs", with(&|e| e.local_extra = vec![0x0a, 0, 0, 0])),
        (
            "extra-asi",
            with(&|e| e.local_extra = vec![0x6e, 0x75, 0, 0]),
        ),
        (
            "extra-trailing",
            with(&|e| e.central_extra = vec![0x55, 0x54, 1, 0, 1, 2]),
        ),
        (
            "extra-zip64-local",
            with(&|e| e.local_extra = vec![1, 0, 0, 0]),
        ),
        ("attr-readonly", with(&|e| e.attr |= 0x21)),
        ("attr-hidden", with(&|e| e.attr |= 0x02)),
        ("attr-symlink", with(&|e| e.attr = 0o120_777 << 16)),
        ("entry-comment", with(&|e| e.comment = b"note".to_vec())),
        ("utf8-flag", with(&|e| e.flags = 0x800)),
        ("flag-bit-4", with(&|e| e.flags = 0x10)),
    ];
    for kind in [
        "unicode-path",
        "local-size",
        "local-method",
        "dos-dir",
        "gap",
        "gap-last",
    ] {
        cases.push((
            match kind {
                "unicode-path" => "z2-unicode-path",
                "local-size" => "z3-local-size",
                "gap" => "z4-gap",
                "local-method" => "z5-local-method",
                "dos-dir" => "z6-dos-dir",
                _ => "z7-gap-last",
            },
            zip_local(kind),
        ));
    }
    let mut cases: Vec<(String, Vec<u8>)> = cases
        .into_iter()
        .map(|(name, raw)| (name.to_owned(), raw))
        .collect();
    cases.extend(round_3_zips());
    cases.extend(deflate_distance_zips());
    for host in (0..=20).chain([30, 255]).filter(|&h| h != 0 && h != 3) {
        cases.push((format!("host-{host}"), with(&|e| e.made = (host << 8) | 20)));
    }
    cases
        .into_iter()
        .map(|(name, raw)| (format!("zip-{name}"), raw))
        .collect()
}

/// The round 3 review's made-by, version-needed and timestamp probes.
fn round_3_zips() -> Vec<(String, Vec<u8>)> {
    let [license, readme] = docs();
    let app = entry("app.exe", b"good good good").deflated();
    let with = |change: &dyn Fn(&mut Entry)| {
        let mut changed = app.clone();
        change(&mut changed);
        zip(&[changed, license.clone(), readme.clone()])
    };
    let needs = |version: u16| {
        let mut raw = base_zip();
        let at = raw.windows(4).position(|w| w == b"PK\x01\x02").unwrap() + 6;
        raw[at..at + 2].copy_from_slice(&version.to_le_bytes());
        raw
    };
    let mut cases = vec![
        // 7-Zip reads an Amiga (host 1) mode with bits 06000 = 04000 as a directory.
        (
            "amiga-dir".to_owned(),
            with(&|e| {
                e.made = (1 << 8) | 20;
                e.attr = 0o004_644 << 16;
            }),
        ),
        (
            "ut-empty-local".to_owned(),
            with(&|e| e.local_extra = vec![0x55, 0x54, 0, 0]),
        ),
        (
            "ut-empty-central".to_owned(),
            with(&|e| e.central_extra = vec![0x55, 0x54, 0, 0]),
        ),
    ];
    for version in [10u16, 21, 45, 46, 63, 0x022d] {
        cases.push((format!("needs-{version:04x}"), needs(version)));
    }
    cases
}

#[derive(Clone, Copy)]
enum Token {
    /// A byte below 144, which fixed Huffman codes in 8 bits.
    Literal(u8),
    /// A match of length 3 to 10 at a distance from 1 to 32,768.
    Match(usize, usize),
}

enum Block<'a> {
    Stored(&'a [u8]),
    Fixed(&'a [Token]),
}

#[derive(Default)]
struct Bits {
    out: Vec<u8>,
    used: usize,
}

impl Bits {
    /// Append `count` bits of `value`, least significant first.
    fn put(&mut self, value: usize, count: usize) {
        for i in 0..count {
            if self.used.is_multiple_of(8) {
                self.out.push(0);
            }
            *self.out.last_mut().unwrap() |= (((value >> i) & 1) as u8) << (self.used % 8);
            self.used += 1;
        }
    }

    /// Append a Huffman code, most significant bit first.
    fn code(&mut self, code: usize, count: usize) {
        for i in (0..count).rev() {
            self.put(code >> i, 1);
        }
    }
}

/// The first distance of deflate distance code `code`, and its extra bits.
fn distance_code(code: usize) -> (usize, usize) {
    if code < 4 {
        (code + 1, 0)
    } else {
        let extra = code / 2 - 1;
        (((2 + (code & 1)) << extra) + 1, extra)
    }
}

/// A raw deflate stream of `blocks`, the last one final, and the bytes a
/// decoder that reads a zeroed window before the output writes.
fn hand_deflate(blocks: &[Block]) -> (Vec<u8>, Vec<u8>) {
    const WINDOW: usize = 32 * 1024;
    let (mut bits, mut out) = (Bits::default(), vec![0; WINDOW]);
    for (i, block) in blocks.iter().enumerate() {
        let last = usize::from(i + 1 == blocks.len());
        match block {
            Block::Stored(data) => {
                bits.put(last, 3);
                bits.out.extend(u16s(&[data.len(), !data.len()]));
                bits.out.extend(*data);
                bits.used = bits.out.len() * 8;
                out.extend(*data);
            }
            Block::Fixed(tokens) => {
                bits.put(last | 2, 3);
                for &token in *tokens {
                    match token {
                        Token::Literal(byte) => {
                            bits.code(0x30 + usize::from(byte), 8);
                            out.push(byte);
                        }
                        Token::Match(len, distance) => {
                            bits.code(len - 2, 7);
                            let code = (0..30)
                                .rev()
                                .find(|&c| distance_code(c).0 <= distance)
                                .unwrap();
                            let (first, extra) = distance_code(code);
                            bits.code(code, 5);
                            bits.put(distance - first, extra);
                            for _ in 0..len {
                                out.push(out[out.len() - distance]);
                            }
                        }
                    }
                }
                bits.code(0, 7);
            }
        }
    }
    (bits.out, out.split_off(WINDOW))
}

/// Deflate streams with a match that points before the start of the output,
/// which zlib refuses as 'invalid distance too far back', and one that points
/// at its first byte.
fn deflate_distance_zips() -> Vec<(String, Vec<u8>)> {
    use Token::{Literal, Match};
    let abc = [Literal(b'a'), Literal(b'b'), Literal(b'c')];
    // 300 literals before and after the bad match keep miniz_oxide in its fast
    // inner loop (which requires >=259 output bytes and >=14 input bytes left)
    // so the fast-loop distance check executes in CI.
    let mut fast_loop = vec![Literal(b'a'); 300];
    fast_loop.push(Match(4, 1000));
    fast_loop.extend(std::iter::repeat_n(Literal(b'b'), 300));
    let fast_blocks = [Block::Fixed(&fast_loop)];
    let cases: [(&str, &[Block]); 7] = [
        ("far-distance", &[Block::Fixed(&[Match(3, 1)])]),
        (
            "one-past-start",
            &[Block::Fixed(&[Literal(b'a'), Literal(b'b'), Match(3, 3)])],
        ),
        (
            "beyond-output",
            &[Block::Fixed(&[abc[0], abc[1], abc[2], Match(4, 1000)])],
        ),
        (
            "beyond-output-later-block",
            &[Block::Fixed(&abc), Block::Fixed(&[Match(4, 1000)])],
        ),
        ("fast-loop-beyond-output", &fast_blocks),
        (
            "stored-then-beyond",
            &[Block::Stored(b"abc"), Block::Fixed(&[Match(4, 4)])],
        ),
        (
            "stored-then-start",
            &[Block::Stored(b"abc"), Block::Fixed(&[Match(3, 3)])],
        ),
    ];
    let [license, readme] = docs();
    cases
        .into_iter()
        .map(|(name, blocks)| {
            let (stream, data) = hand_deflate(blocks);
            let app = Entry {
                payload: Some(stream),
                ..entry("app.exe", &data).deflated()
            };
            (
                format!("deflate-{name}"),
                zip(&[app, license.clone(), readme.clone()]),
            )
        })
        .collect()
}

/// Deterministic bytes that deflate cannot shrink.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Member sizes either side of one 64 KiB inflate step and well past it,
/// compressible and not: (label, data).
fn sized_members() -> Vec<(String, Vec<u8>)> {
    let mut members = vec![
        ("empty".to_owned(), Vec::new()),
        ("1".to_owned(), b"g".to_vec()),
    ];
    for len in [65_535, 65_536, 65_537, 1 << 20] {
        members.push((
            format!("{len}-text"),
            b"good ".repeat(len / 5 + 1)[..len].to_vec(),
        ));
        members.push((format!("{len}-noise"), noise(len)));
    }
    members.push(("5mib-noise".to_owned(), noise(5 << 20)));
    members
}

/// Each sized member as `app.exe` (deflated and stored) and as tar `app`.
fn size_cases() -> Vec<(String, bool, Vec<u8>)> {
    let mut cases = Vec::new();
    for (label, data) in sized_members() {
        let [license, readme] = docs();
        let stored = entry("app.exe", &data);
        cases.push((
            format!("zip-size-{label}-deflated"),
            true,
            zip(&[stored.clone().deflated(), license.clone(), readme.clone()]),
        ));
        cases.push((
            format!("zip-size-{label}-stored"),
            true,
            zip(&[stored, license, readme]),
        ));
        let tar = [
            member("app", &data, 0o755, &[]),
            member("LICENSE", b"l", 0o644, &[]),
            member("README.md", b"r", 0o644, &[]),
            vec![0; 1024],
        ]
        .concat();
        cases.push((format!("t-size-{label}"), false, gz(&tar)));
    }
    cases
}

/// Each header field set to 0, to its maximum and to 1 either side of its value.
fn field_variants(raw: &[u8], at: usize, width: usize) -> Vec<(&'static str, Vec<u8>)> {
    let mut bytes = [0u8; 8];
    bytes[..width].copy_from_slice(&raw[at..at + width]);
    let value = u64::from_le_bytes(bytes);
    let mask = if width == 8 {
        u64::MAX
    } else {
        (1 << (8 * width)) - 1
    };
    [
        ("zero", 0),
        ("max", mask),
        ("plus", value.wrapping_add(1) & mask),
        ("minus", value.wrapping_sub(1) & mask),
    ]
    .into_iter()
    .map(|(label, v)| {
        let mut out = raw.to_vec();
        out[at..at + width].copy_from_slice(&v.to_le_bytes()[..width]);
        (label, out)
    })
    .collect()
}

/// A header's fields: (name, offset, width).
type Fields = &'static [(&'static str, usize, usize)];

fn zip_sweep() -> Vec<(String, Vec<u8>)> {
    static LOCAL: [(&str, usize, usize); 11] = [
        ("sig", 0, 4),
        ("version", 4, 2),
        ("flags", 6, 2),
        ("method", 8, 2),
        ("time", 10, 2),
        ("date", 12, 2),
        ("crc", 14, 4),
        ("csize", 18, 4),
        ("usize", 22, 4),
        ("namelen", 26, 2),
        ("extralen", 28, 2),
    ];
    static CENTRAL: [(&str, usize, usize); 17] = [
        ("sig", 0, 4),
        ("made", 4, 2),
        ("version", 6, 2),
        ("flags", 8, 2),
        ("method", 10, 2),
        ("time", 12, 2),
        ("date", 14, 2),
        ("crc", 16, 4),
        ("csize", 20, 4),
        ("usize", 24, 4),
        ("namelen", 28, 2),
        ("extralen", 30, 2),
        ("commentlen", 32, 2),
        ("disk", 34, 2),
        ("intattr", 36, 2),
        ("extattr", 38, 4),
        ("offset", 42, 4),
    ];
    static END: [(&str, usize, usize); 8] = [
        ("sig", 0, 4),
        ("disk", 4, 2),
        ("cddisk", 6, 2),
        ("ondisk", 8, 2),
        ("total", 10, 2),
        ("cdsize", 12, 4),
        ("cdoffset", 16, 4),
        ("commentlen", 20, 2),
    ];
    let raw = base_zip();
    let find = |sig: &[u8]| -> Vec<usize> {
        raw.windows(4)
            .enumerate()
            .filter(|(_, w)| *w == sig)
            .map(|(i, _)| i)
            .collect()
    };
    let (locals, centrals) = (find(b"PK\x03\x04"), find(b"PK\x01\x02"));
    let mut headers: Vec<(String, usize, Fields)> = Vec::new();
    for (label, at) in [("first", 0), ("last", 2)] {
        headers.push((format!("local-{label}"), locals[at], &LOCAL[..]));
        headers.push((format!("central-{label}"), centrals[at], &CENTRAL[..]));
    }
    headers.push(("end".into(), raw.len() - 22, &END[..]));
    let mut cases = Vec::new();
    for (header, base, fields) in headers {
        for &(field, at, width) in fields {
            for (label, mutated) in field_variants(&raw, base + at, width) {
                cases.push((format!("zip-{header}-{field}-{label}"), mutated));
            }
        }
    }
    cases
}

fn field(text: &[u8], width: usize) -> Vec<u8> {
    let mut out = text.to_vec();
    out.resize(width, 0);
    out
}

/// A USTAR header with the given fields replaced, its checksum recomputed
/// unless a replacement covers it.
fn tar_header(name: &str, size: usize, mode: u32, fields: &[(usize, Vec<u8>)]) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    for (at, value) in [
        (100, format!("{mode:07o}\0")),
        (108, "0000000\0".into()),
        (116, "0000000\0".into()),
        (124, format!("{size:011o}\0")),
        (136, "00000000000\0".into()),
        (329, "0000000\0".into()),
        (337, "0000000\0".into()),
    ] {
        h[at..at + value.len()].copy_from_slice(value.as_bytes());
    }
    h[156] = b'0';
    h[257..265].copy_from_slice(b"ustar\x0000");
    let checksum = |h: &mut [u8; 512]| {
        h[148..156].fill(b' ');
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    };
    checksum(&mut h);
    for (at, value) in fields {
        h[*at..at + value.len()].copy_from_slice(value);
    }
    if !fields.iter().any(|(at, v)| *at < 156 && at + v.len() > 148) {
        checksum(&mut h);
    }
    h
}

fn member(name: &str, data: &[u8], mode: u32, fields: &[(usize, Vec<u8>)]) -> Vec<u8> {
    let mut out = tar_header(name, data.len(), mode, fields).to_vec();
    out.extend(data);
    out.resize(out.len().div_ceil(512) * 512, 0);
    out
}

fn tar_with(app_fields: &[(usize, Vec<u8>)]) -> Vec<u8> {
    [
        member("app", b"good", 0o755, app_fields),
        member("LICENSE", b"l", 0o644, &[]),
        member("README.md", b"r", 0o644, &[]),
        vec![0; 1024],
    ]
    .concat()
}

/// The round 2 review's tar streams.
fn tar_probe(kind: &str) -> Vec<u8> {
    let good = member("app", b"good", 0o755, &[]);
    let evil = member("app", b"EVIL", 0o755, &[]);
    let lic = member("LICENSE", b"l", 0o644, &[]);
    let readme = member("README.md", b"r", 0o644, &[]);
    let end = vec![0; 1024];
    let notice = |size: &[u8]| tar_header("NOTICE", 0, 0o644, &[(124, field(size, 12))]).to_vec();
    match kind {
        "lone-zero" => [good, lic, readme, vec![0; 512], evil, end].concat(),
        "plus-zero" => [
            good,
            lic,
            tar_header("README.md", 0, 0o644, &[(124, field(b"+0", 12))]).to_vec(),
            notice(b"00000002000"),
            evil,
            end,
        ]
        .concat(),
        "plus-octal" => [good, lic, readme, notice(b"+0000002000"), evil, end].concat(),
        "nbsp-size" => [good, lic, readme, notice(b"\xc2\xa000002000"), evil, end].concat(),
        "nbsp-mode" => [
            member("app", b"good", 0, &[(100, field(b"\xc2\xa00755", 8))]),
            lic,
            readme,
            end,
        ]
        .concat(),
        _ => [
            member("app", b"good", 0o755, &[(108, field(b"zzzzzzz", 8))]),
            lic,
            readme,
            end,
        ]
        .concat(),
    }
}

fn tar_cases() -> Vec<(String, Vec<u8>)> {
    const NUMERIC: [(&str, usize, usize, u64); 8] = [
        ("mode", 100, 8, 0o755),
        ("uid", 108, 8, 0),
        ("gid", 116, 8, 0),
        ("size", 124, 12, 4),
        ("mtime", 136, 12, 0),
        ("chksum", 148, 8, 0),
        ("devmajor", 329, 8, 0),
        ("devminor", 337, 8, 0),
    ];
    const TEXT: [(&str, usize, usize); 7] = [
        ("name", 0, 100),
        ("linkname", 157, 100),
        ("magic", 257, 6),
        ("version", 263, 2),
        ("uname", 265, 32),
        ("gname", 297, 32),
        ("prefix", 345, 155),
    ];
    let base = tar_header("app", 4, 0o755, &[]);
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for kind in [
        "lone-zero",
        "plus-zero",
        "plus-octal",
        "nbsp-size",
        "nbsp-mode",
        "bad-uid",
    ] {
        cases.push((format!("t-{kind}"), tar_probe(kind)));
    }
    for (name, at, width, value) in NUMERIC {
        let value = if name == "chksum" {
            u64::from_str_radix(std::str::from_utf8(&base[148..154]).unwrap(), 8).unwrap()
        } else {
            value
        };
        let octal = |v: u64| field(format!("{v:0w$o}", w = width - 1).as_bytes(), width);
        let mut variants = vec![
            ("zero", octal(0)),
            ("max", field(&vec![b'7'; width - 1], width)),
            ("plus", octal(value + 1)),
            ("nul", vec![0; width]),
            ("spaces", vec![b' '; width]),
            (
                "sign",
                field(format!("+{value:0w$o}", w = width - 2).as_bytes(), width),
            ),
            (
                "nbsp",
                field(
                    format!("\u{a0}{value:0w$o}", w = width - 3).as_bytes(),
                    width,
                ),
            ),
            (
                "leadnul",
                field(format!("\0{value:0w$o}", w = width - 2).as_bytes(), width),
            ),
            (
                "tab",
                field(format!("\t{value:0w$o}", w = width - 2).as_bytes(), width),
            ),
            ("spaced", field(format!(" {value:o} ").as_bytes(), width)),
            ("junk", field(format!("{value:o}\0x").as_bytes(), width)),
            ("base256", {
                let mut b = vec![0u8; width];
                let n = (width - 1).min(8);
                b[width - n..].copy_from_slice(&value.to_be_bytes()[8 - n..]);
                b[0] |= 0x80;
                b
            }),
        ];
        if value > 0 {
            variants.push(("minus", octal(value - 1)));
        }
        for (label, bytes) in variants {
            cases.push((format!("t-{name}-{label}"), tar_with(&[(at, bytes)])));
        }
    }
    for (name, at, width) in TEXT {
        let first = base[at];
        for (label, bytes) in [
            ("zero", vec![0]),
            ("max", vec![0xff; width]),
            ("plus", vec![first.wrapping_add(1)]),
            ("minus", vec![first.wrapping_sub(1)]),
        ] {
            cases.push((format!("t-{name}-{label}"), tar_with(&[(at, bytes)])));
        }
    }
    for flag in [
        0u8, 0xff, b'1', b'/', b'2', b'3', b'4', b'5', b'6', b'7', b'x', b'g', b'L', b'K', b'S',
        b'V',
    ] {
        cases.push((
            format!("t-typeflag-{flag:02x}"),
            tar_with(&[(156, vec![flag])]),
        ));
    }
    let mut cases: Vec<(String, Vec<u8>)> = cases.into_iter().map(|(n, s)| (n, gz(&s))).collect();
    let good = gz(&tar_with(&[]));
    let n = good.len();
    let patched = |at: usize| {
        let mut raw = good.clone();
        raw[at] ^= 1;
        raw
    };
    cases.extend([
        ("t-gzip-crc".to_owned(), patched(n - 8)),
        ("t-gzip-isize".to_owned(), patched(n - 4)),
        (
            "t-gzip-trailing".to_owned(),
            [good.clone(), b"x".to_vec()].concat(),
        ),
        ("t-gzip-two-members".to_owned(), {
            let stream = tar_with(&[]);
            [gz(&stream[..1024]), gz(&stream[1024..])].concat()
        }),
    ]);
    cases
}

/// Every case: (name, is a ZIP, archive bytes).
fn corpus() -> Vec<(String, bool, Vec<u8>)> {
    let zips = zip_cases()
        .into_iter()
        .chain(zip_sweep())
        .map(|(n, r)| (n, true, r));
    let tars = tar_cases().into_iter().map(|(n, r)| (n, false, r));
    zips.chain(tars).chain(size_cases()).collect()
}

/// Verify and extract one case into `dir`: `<name>=<sha256 prefix>,...` or the refusal.
fn run(dir: &Path, case: &str, raw: &[u8], is_zip: bool) -> Result<String, String> {
    let (suffix, triple) = if is_zip {
        ("zip", WIN)
    } else {
        ("tar.gz", LINUX)
    };
    let archive = dir.join(format!("{case}.{suffix}"));
    std::fs::write(&archive, raw).unwrap();
    let out = dir.join(format!("{case}.port"));
    let names = verify(&archive, "app", triple, Some(&out), "")?;
    let listing: Vec<String> = names
        .iter()
        .map(|n| {
            format!(
                "{n}={}",
                &sha256(&std::fs::read(out.join(n)).unwrap())[..16]
            )
        })
        .collect();
    Ok(listing.join(","))
}

fn outcome(dir: &Path, case: &str, raw: &[u8], is_zip: bool) -> String {
    match run(dir, case, raw, is_zip) {
        Ok(listing) => format!("accept {listing}"),
        Err(message) => format!("refuse {}", message.escape_debug()),
    }
}

fn refusal(case: &str, raw: &[u8], is_zip: bool) -> String {
    run(support::tempdir().path(), case, raw, is_zip).unwrap_err()
}

#[test]
fn corpus_outcomes_match_the_checked_run() {
    let tmp = support::tempdir();
    let dir = std::env::var_os("ARCHIVE_CORPUS_DIR")
        .map_or_else(|| tmp.path().to_path_buf(), PathBuf::from);
    std::fs::create_dir_all(&dir).unwrap();
    let cases = corpus();
    let mut names: Vec<&str> = cases.iter().map(|(n, _, _)| n.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), cases.len(), "case names are unique");
    let lines: String = cases
        .iter()
        .map(|(case, is_zip, raw)| format!("{case}\t{}\n", outcome(&dir, case, raw, *is_zip)))
        .collect();
    std::fs::write(dir.join("outcomes.txt"), &lines).unwrap();
    let expected_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(EXPECTED);
    if std::env::var_os("ARCHIVE_CORPUS_BLESS").is_some() {
        // A blessed run compares the file with itself, so CI never blesses.
        assert!(std::env::var_os("CI").is_none(), "CI does not bless");
        std::fs::write(&expected_path, &lines).unwrap();
    }
    let expected = std::fs::read_to_string(&expected_path)
        .unwrap()
        .replace("\r\n", "\n");
    for (got, want) in lines.lines().zip(expected.lines()) {
        assert_eq!(got, want);
    }
    assert_eq!(lines.lines().count(), expected.lines().count());
}

#[test]
fn round_2_zip_probes_are_refused() {
    let local =
        "the local header's flags, method, CRC or sizes differ from the central directory's";
    for (raw, message) in [
        (
            zip_locator(),
            "probe.zip: bytes follow the ZIP end of central directory record".to_owned(),
        ),
        (
            zip_far_record(),
            "probe.zip: bytes follow the ZIP end of central directory record".to_owned(),
        ),
        (
            zip_local("unicode-path"),
            "NOTICE: Unicode path extra fields are unsupported".to_owned(),
        ),
        (zip_local("local-size"), format!("app.exe: {local}")),
        (zip_local("local-method"), format!("NOTICE: {local}")),
        (
            zip_local("dos-dir"),
            "NOTICE is not a regular file".to_owned(),
        ),
        (
            zip_local("gap"),
            "probe.zip: bytes after ZIP entry app.exe belong to no entry".to_owned(),
        ),
        (
            zip_local("gap-last"),
            "probe.zip: bytes after ZIP entry NOTICE belong to no entry".to_owned(),
        ),
    ] {
        assert_eq!(refusal("probe", &raw, true), message);
    }
}

#[test]
fn round_2_tar_probes_are_refused() {
    for kind in [
        "plus-zero",
        "plus-octal",
        "nbsp-size",
        "nbsp-mode",
        "bad-uid",
    ] {
        let message = refusal("probe", &gz(&tar_probe(kind)), false);
        assert!(
            message.starts_with("invalid tar octal header: "),
            "{kind}: {message}"
        );
    }
    // A member after a lone zero block is ignored by every reader.
    let tmp = support::tempdir();
    let listing = run(tmp.path(), "probe", &gz(&tar_probe("lone-zero")), false).unwrap();
    assert!(listing.starts_with("app="), "{listing}");
}

/// Deflated members either side of one 64 KiB inflate step, and well past it,
/// come back byte for byte.
#[test]
fn large_deflated_members_round_trip() {
    let tmp = support::tempdir();
    for (label, data) in sized_members() {
        let [license, readme] = docs();
        let raw = zip(&[entry("app.exe", &data).deflated(), license, readme]);
        run(tmp.path(), &label, &raw, true).unwrap_or_else(|e| panic!("{label}: {e}"));
        let got = std::fs::read(tmp.path().join(format!("{label}.port/app.exe"))).unwrap();
        assert!(got == data, "{label}");
    }
}

#[test]
fn round_3_zip_probes_are_refused() {
    let cases: std::collections::BTreeMap<String, Vec<u8>> = round_3_zips().into_iter().collect();
    let version = |v: &str| {
        format!(
            "app.exe: ZIP version needed {v} is unsupported; release archives need 2.0 or lower"
        )
    };
    for (case, message) in [
        (
            "amiga-dir",
            "app.exe: ZIP made-by host 1 is unsupported; release archives use 0 (MS-DOS) or 3 (Unix)"
                .to_owned(),
        ),
        (
            "ut-empty-local",
            "app.exe: empty ZIP extended timestamp field".to_owned(),
        ),
        (
            "ut-empty-central",
            "app.exe: empty ZIP extended timestamp field".to_owned(),
        ),
        ("needs-0015", version("0x0015")),
        ("needs-002d", version("0x002d")),
        ("needs-002e", version("0x002e")),
        ("needs-003f", version("0x003f")),
        ("needs-022d", version("0x022d")),
    ] {
        assert_eq!(refusal("probe", &cases[case], true), message, "{case}");
    }
    let tmp = support::tempdir();
    assert!(run(tmp.path(), "probe", &cases["needs-000a"], true).is_ok());
}

/// A match that points before the start of the output is refused, as zlib
/// (and so the script and zipfile) refuses it, in the first block, a later
/// block and after a stored block. Inflating in several calls read a zeroed
/// window there instead and accepted every one.
#[test]
fn deflate_matches_before_the_output_are_refused() {
    let tmp = support::tempdir();
    for (case, raw) in deflate_distance_zips() {
        let got = run(tmp.path(), &case, &raw, true);
        if case == "deflate-stored-then-start" {
            got.unwrap();
            let app = std::fs::read(tmp.path().join(format!("{case}.port/app.exe"))).unwrap();
            assert_eq!(app, b"abcabc");
        } else {
            let message = got.unwrap_err();
            assert!(
                message.starts_with("app.exe: deflate decode failed: "),
                "{case}: {message}"
            );
        }
    }
}

/// Formats the script reads that the port refuses: no release workflow
/// verifies an archive that `package` did not write.
#[test]
fn common_tool_formats_outside_the_accepted_set_are_refused() {
    let gnu = |magic: &[u8]| gz(&tar_with(&[(257, magic.to_vec())]));
    assert_eq!(
        refusal("probe", &gnu(b"ustar  \0"), false),
        "app is not a USTAR header"
    );
    assert_eq!(
        refusal("probe", &gnu(&[0; 8]), false),
        "app is not a USTAR header"
    );
    let [license, readme] = docs();
    let seven_zip = zip(&[
        Entry {
            attr: (0o100_644 << 16) | 0x8020,
            ..entry("app.exe", b"good")
        },
        license,
        readme,
    ]);
    assert_eq!(
        refusal("probe", &seven_zip, true),
        "app.exe is not a regular file"
    );
    let raw = base_zip();
    let commit = [&raw[..raw.len() - 2], &u16s(&[40]), &[b'0'; 40]].concat();
    assert_eq!(
        refusal("probe", &commit, true),
        "probe.zip: bytes follow the ZIP end of central directory record"
    );
}
