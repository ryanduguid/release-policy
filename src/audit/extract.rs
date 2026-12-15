// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Safe `.tar.gz` (USTAR/PAX/GNU) archive extraction, shared path confinement
//! and executable magic detection for `audit-binary-canaries`.

use super::{AuditError, AuditResult, extract_zip, io_fail};
use crate::binary_release::{MAX_ARCHIVE_BYTES, MAX_DECOMPRESSED_BYTES};
use flate2::read::MultiGzDecoder;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

pub(crate) const MAX_TAR_META_BYTES: usize = 64 * 1024;

pub fn extract_archive(archive: &Path, dest: &Path) -> AuditResult<()> {
    let name = archive
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if name.ends_with(".zip") {
        extract_zip::extract_zip_bounded(archive, dest, MAX_ARCHIVE_BYTES)
    } else {
        extract_tar_gz_bounded(archive, dest, MAX_DECOMPRESSED_BYTES)
    }
}

pub fn is_executable_magic(head: &[u8]) -> bool {
    head.starts_with(b"\x7fELF") || head.starts_with(b"\xcf\xfa\xed\xfe") || head.starts_with(b"MZ")
}

pub fn find_executables(dir: &Path) -> AuditResult<Vec<PathBuf>> {
    let mut entries = Vec::new();
    for item in std::fs::read_dir(dir).map_err(io_fail)? {
        let entry = item.map_err(io_fail)?;
        let path = entry.path();
        if path.is_file() {
            entries.push(path);
        }
    }
    entries.sort();
    let mut found = Vec::new();
    for path in entries {
        let mut head = [0u8; 4];
        let mut file = File::open(&path).map_err(io_fail)?;
        let n = file.read(&mut head).map_err(io_fail)?;
        if is_executable_magic(&head[..n]) {
            found.push(path);
        }
    }
    Ok(found)
}

pub(crate) fn safe_dest_path(dest: &Path, raw_name: &str) -> AuditResult<PathBuf> {
    let mut trimmed = raw_name;
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains('\0')
    {
        return Err(AuditError::fail(format!(
            "unsafe archive member path: {raw_name}"
        )));
    }
    let rel = Path::new(trimmed);
    for comp in rel.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(AuditError::fail(format!(
                "unsafe archive member path: {raw_name}"
            )));
        }
    }
    Ok(dest.join(rel))
}

pub(crate) fn write_member(dest: &Path, name: &str, data: &[u8], mode: u32) -> AuditResult<()> {
    let out = safe_dest_path(dest, name)?;
    let parent = out.parent().expect("member has parent");
    std::fs::create_dir_all(parent).map_err(io_fail)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode & 0o777);
    }
    #[cfg(not(unix))]
    let _ = mode;
    options
        .open(&out)
        .map_err(|err| AuditError::fail(format!("cannot create archive member {name}: {err}")))?
        .write_all(data)
        .map_err(io_fail)
}

struct BoundedReader<R> {
    inner: R,
    left: usize,
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = buf.len().min(self.left.saturating_add(1));
        let n = self.inner.read(&mut buf[..want])?;
        if n > self.left {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "archive exceeds decompression limit",
            ));
        }
        self.left -= n;
        Ok(n)
    }
}

fn read_exact_or_eof(reader: &mut dyn Read, buf: &mut [u8]) -> AuditResult<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(AuditError::fail("truncated tar archive"));
            }
            Ok(n) => filled += n,
            Err(e) => return Err(io_fail(e)),
        }
    }
    Ok(true)
}

fn parse_octal(field: &[u8]) -> AuditResult<u64> {
    let text = std::str::from_utf8(field)
        .map_err(|_| AuditError::fail("invalid tar octal field"))?
        .trim_matches(|c: char| c == ' ' || c == '\0');
    if text.is_empty() {
        return Ok(0);
    }
    if !text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(AuditError::fail("invalid tar octal field"));
    }
    u64::from_str_radix(text, 8).map_err(|_| AuditError::fail("invalid tar octal field"))
}

fn header_str(field: &[u8]) -> AuditResult<String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8(field[..end].to_vec())
        .map_err(|_| AuditError::fail("non-UTF-8 tar header name"))
}

fn valid_checksum(block: &[u8; 512]) -> AuditResult<bool> {
    let expected = parse_octal(&block[148..156])?;
    let mut unsigned: i64 = 0;
    let mut signed: i64 = 0;
    for (idx, &b) in block.iter().enumerate() {
        let (u, s) = if (148..156).contains(&idx) {
            (0x20, 0x20)
        } else {
            (i64::from(b), i64::from(b as i8))
        };
        unsigned += u;
        signed += s;
    }
    Ok(expected as i64 == unsigned || expected as i64 == signed)
}

fn read_tar_payload(reader: &mut dyn Read, size: usize, max_size: usize) -> AuditResult<Vec<u8>> {
    if size > max_size {
        return Err(AuditError::fail("tar entry exceeds size limit"));
    }
    let mut data = Vec::with_capacity(size.min(64 * 1024));
    reader
        .take(size as u64)
        .read_to_end(&mut data)
        .map_err(io_fail)?;
    if data.len() != size {
        return Err(AuditError::fail("truncated tar member"));
    }
    let pad = (512 - (size % 512)) % 512;
    if pad > 0 {
        let mut sink = [0u8; 512];
        if !read_exact_or_eof(reader, &mut sink[..pad])? {
            return Err(AuditError::fail("truncated tar padding"));
        }
    }
    Ok(data)
}

fn skip_tar_payload(reader: &mut dyn Read, size: usize, max_size: usize) -> AuditResult<()> {
    if size > max_size {
        return Err(AuditError::fail("tar entry exceeds size limit"));
    }
    let total = size.next_multiple_of(512);
    let copied = io::copy(&mut reader.take(total as u64), &mut io::sink()).map_err(io_fail)?;
    if copied != total as u64 {
        return Err(AuditError::fail("truncated tar member"));
    }
    Ok(())
}

fn parse_pax_records(data: &[u8]) -> AuditResult<(Option<String>, Option<usize>)> {
    let mut path = None;
    let mut size = None;
    let mut pos = 0;
    while pos < data.len() {
        let sp = data[pos..]
            .iter()
            .position(|&b| b == b' ')
            .map(|r| pos + r)
            .ok_or_else(|| AuditError::fail("malformed PAX record"))?;
        let len_str = std::str::from_utf8(&data[pos..sp])
            .map_err(|_| AuditError::fail("malformed PAX record"))?;
        let rec_len: usize = len_str
            .parse()
            .map_err(|_| AuditError::fail("malformed PAX record"))?;
        let end = pos
            .checked_add(rec_len)
            .filter(|&e| e <= data.len() && rec_len >= (sp - pos) + 2)
            .ok_or_else(|| AuditError::fail("malformed PAX record"))?;
        if data[end - 1] != b'\n' {
            return Err(AuditError::fail("malformed PAX record"));
        }
        let body = std::str::from_utf8(&data[sp + 1..end - 1])
            .map_err(|_| AuditError::fail("non-UTF-8 PAX record"))?;
        let (key, val) = body
            .split_once('=')
            .ok_or_else(|| AuditError::fail("malformed PAX record"))?;
        if key.starts_with("GNU.sparse.") {
            return Err(AuditError::fail("unsupported sparse PAX metadata"));
        }
        if key == "path" {
            path = Some(val.to_owned());
        } else if key == "size" {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AuditError::fail("invalid PAX size record"));
            }
            size = Some(
                val.parse::<usize>()
                    .map_err(|_| AuditError::fail("invalid PAX size record"))?,
            );
        }
        pos = end;
    }
    Ok((path, size))
}

struct TarState {
    pax_path: Option<String>,
    pax_size: Option<usize>,
    gnu_name: Option<String>,
}

fn tar_header_name(block: &[u8; 512]) -> AuditResult<String> {
    let base = header_str(&block[0..100])?;
    if &block[257..263] == b"ustar\0" {
        let prefix = header_str(&block[345..500])?;
        if !prefix.is_empty() {
            return Ok(format!("{prefix}/{base}"));
        }
    }
    Ok(base)
}

fn format_typeflag(flag: u8) -> String {
    if flag.is_ascii_graphic() {
        format!("'{}'", flag as char)
    } else {
        format!("0x{flag:02x}")
    }
}

fn handle_tar_block(
    block: &[u8; 512],
    stream: &mut dyn Read,
    dest: &Path,
    state: &mut TarState,
) -> AuditResult<()> {
    if !valid_checksum(block)? {
        return Err(AuditError::fail("invalid tar header checksum"));
    }
    let typeflag = block[156];
    let size_u64 = parse_octal(&block[124..136])?;
    if size_u64 > MAX_DECOMPRESSED_BYTES as u64 {
        return Err(AuditError::fail("tar entry exceeds size limit"));
    }
    let size = size_u64 as usize;
    match typeflag {
        b'x' => {
            let raw = read_tar_payload(stream, size, MAX_TAR_META_BYTES)?;
            (state.pax_path, state.pax_size) = parse_pax_records(&raw)?;
        }
        b'g' => {
            let raw = read_tar_payload(stream, size, MAX_TAR_META_BYTES)?;
            let (path, size) = parse_pax_records(&raw)?;
            if path.is_some() || size.is_some() {
                return Err(AuditError::fail("refusing global PAX path or size"));
            }
        }
        b'L' => {
            let raw = read_tar_payload(stream, size, MAX_TAR_META_BYTES)?;
            state.gnu_name = Some(header_str(&raw)?);
        }
        b'5' => {
            let _ = (
                state.pax_path.take(),
                state.pax_size.take(),
                state.gnu_name.take(),
            );
            skip_tar_payload(stream, size, MAX_DECOMPRESSED_BYTES)?;
        }
        b'0' | 0 => {
            let name = match state.pax_path.take().or(state.gnu_name.take()) {
                Some(override_name) => override_name,
                None => tar_header_name(block)?,
            };
            let actual_size = state.pax_size.take().unwrap_or(size);
            let data = read_tar_payload(stream, actual_size, MAX_DECOMPRESSED_BYTES)?;
            let mode = parse_octal(&block[100..108])? as u32;
            write_member(dest, &name, &data, mode)?;
        }
        _ => {
            return Err(AuditError::fail(format!(
                "refusing unsupported tar entry type {}",
                format_typeflag(typeflag)
            )));
        }
    }
    Ok(())
}

pub fn extract_tar_gz_bounded(
    archive: &Path,
    dest: &Path,
    max_decompressed: usize,
) -> AuditResult<()> {
    let file = File::open(archive).map_err(io_fail)?;
    let gz = MultiGzDecoder::new(BufReader::new(file));
    let mut stream = BoundedReader {
        inner: gz,
        left: max_decompressed,
    };
    let mut state = TarState {
        pax_path: None,
        pax_size: None,
        gnu_name: None,
    };
    let mut block = [0u8; 512];
    while read_exact_or_eof(&mut stream, &mut block)? {
        if block.iter().all(|&b| b == 0) {
            io::copy(&mut stream, &mut io::sink()).map_err(io_fail)?;
            break;
        }
        handle_tar_block(&block, &mut stream, dest, &mut state)?;
    }
    if state.pax_path.is_some() || state.pax_size.is_some() || state.gnu_name.is_some() {
        return Err(AuditError::fail(
            "dangling tar extended header at end of archive",
        ));
    }
    Ok(())
}
