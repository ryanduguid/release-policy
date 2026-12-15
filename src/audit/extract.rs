// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Safe `.tar.gz` (USTAR/PAX/GNU) and `.zip` archive extraction plus
//! executable magic detection for `audit-binary-canaries`.

use super::{AuditError, AuditResult, io_fail};
use crate::binary_release::{MAX_ARCHIVE_BYTES, MAX_DECOMPRESSED_BYTES};
use flate2::read::{DeflateDecoder, MultiGzDecoder};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};

pub fn extract_archive(archive: &Path, dest: &Path) -> AuditResult<()> {
    let name = archive
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if name.ends_with(".zip") {
        extract_zip_bounded(archive, dest, MAX_ARCHIVE_BYTES)
    } else {
        extract_tar_gz(archive, dest)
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

fn safe_dest_path(dest: &Path, raw_name: &str) -> AuditResult<PathBuf> {
    let trimmed = raw_name.strip_prefix("./").unwrap_or(raw_name);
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

fn write_member(dest: &Path, name: &str, data: &[u8]) -> AuditResult<()> {
    let out = safe_dest_path(dest, name)?;
    let parent = out.parent().expect("member has parent");
    std::fs::create_dir_all(parent).map_err(io_fail)?;
    std::fs::write(&out, data).map_err(io_fail)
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

fn read_tar_payload(reader: &mut dyn Read, size: usize) -> AuditResult<Vec<u8>> {
    let mut data = vec![0u8; size];
    if size > 0 && !read_exact_or_eof(reader, &mut data)? {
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

fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<usize>) {
    let mut path = None;
    let mut size = None;
    for line in String::from_utf8_lossy(data).lines() {
        if let Some((_, rest)) = line.split_once(' ') {
            if let Some(v) = rest.strip_prefix("path=") {
                path = Some(v.to_owned());
            } else if let Some(v) = rest.strip_prefix("size=")
                && let Ok(parsed) = v.parse::<usize>()
            {
                size = Some(parsed);
            }
        }
    }
    (path, size)
}

struct TarState {
    pax_path: Option<String>,
    pax_size: Option<usize>,
    gnu_name: Option<String>,
}

fn tar_header_name(block: &[u8; 512]) -> AuditResult<String> {
    let base = header_str(&block[0..100])?;
    let prefix = header_str(&block[345..500])?;
    Ok(if prefix.is_empty() {
        base
    } else {
        format!("{prefix}/{base}")
    })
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
    let size = parse_octal(&block[124..136])? as usize;
    let default_name = tar_header_name(block)?;
    match typeflag {
        b'x' => {
            (state.pax_path, state.pax_size) = parse_pax_records(&read_tar_payload(stream, size)?)
        }
        b'g' => {
            let _ = read_tar_payload(stream, size)?;
        }
        b'L' => {
            let raw = read_tar_payload(stream, size)?;
            state.gnu_name = Some(header_str(&raw)?);
        }
        b'5' => {
            let _ = (
                state.pax_path.take(),
                state.pax_size.take(),
                state.gnu_name.take(),
            );
            let _ = read_tar_payload(stream, size)?;
        }
        b'0' | 0 => {
            let name = state
                .pax_path
                .take()
                .or_else(|| state.gnu_name.take())
                .unwrap_or(default_name);
            let actual_size = state.pax_size.take().unwrap_or(size);
            let data = read_tar_payload(stream, actual_size)?;
            write_member(dest, &name, &data)?;
        }
        _ => {
            return Err(AuditError::fail(format!(
                "refusing unsupported tar entry type '{typeflag}' for {default_name}"
            )));
        }
    }
    Ok(())
}

fn extract_tar_gz(archive: &Path, dest: &Path) -> AuditResult<()> {
    let file = File::open(archive).map_err(io_fail)?;
    let gz = MultiGzDecoder::new(BufReader::new(file));
    let mut stream = gz.take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    let mut state = TarState {
        pax_path: None,
        pax_size: None,
        gnu_name: None,
    };
    let mut block = [0u8; 512];
    while read_exact_or_eof(&mut stream, &mut block)? {
        if block.iter().all(|&b| b == 0) {
            break;
        }
        handle_tar_block(&block, &mut stream, dest, &mut state)?;
    }
    Ok(())
}

fn u16_le(raw: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([raw[off], raw[off + 1]])
}

fn u32_le(raw: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
}

struct ZipMeta {
    method: u16,
    crc: u32,
    comp_size: usize,
    uncomp_size: usize,
    local_off: usize,
}

fn extract_zip_entry(raw: &[u8], cd_pos: &mut usize, dest: &Path) -> AuditResult<()> {
    if *cd_pos + 46 > raw.len() || &raw[*cd_pos..*cd_pos + 4] != b"PK\x01\x02" {
        return Err(AuditError::fail("malformed ZIP central directory entry"));
    }
    let meta = ZipMeta {
        method: u16_le(raw, *cd_pos + 10),
        crc: u32_le(raw, *cd_pos + 16),
        comp_size: u32_le(raw, *cd_pos + 20) as usize,
        uncomp_size: u32_le(raw, *cd_pos + 24) as usize,
        local_off: u32_le(raw, *cd_pos + 42) as usize,
    };
    let name_len = u16_le(raw, *cd_pos + 28) as usize;
    let extra_len = u16_le(raw, *cd_pos + 30) as usize;
    let comment_len = u16_le(raw, *cd_pos + 32) as usize;
    let ext_attr = u32_le(raw, *cd_pos + 38);
    let name_end = *cd_pos + 46 + name_len;
    let entry_end = name_end + extra_len + comment_len;
    if entry_end > raw.len() {
        return Err(AuditError::fail("truncated ZIP central directory entry"));
    }
    let name = std::str::from_utf8(&raw[*cd_pos + 46..name_end])
        .map_err(|_| AuditError::fail("non-UTF-8 ZIP member name"))?;
    *cd_pos = entry_end;
    if (ext_attr >> 16) & 0o170000 == 0o120000 {
        return Err(AuditError::fail(format!("refusing ZIP symlink: {name}")));
    }
    if name.ends_with('/') {
        return Ok(());
    }
    let data = read_zip_local_data(raw, &meta)?;
    write_member(dest, name, &data)
}

fn read_zip_local_data(raw: &[u8], meta: &ZipMeta) -> AuditResult<Vec<u8>> {
    let off = meta.local_off;
    if off + 30 > raw.len() || &raw[off..off + 4] != b"PK\x03\x04" {
        return Err(AuditError::fail("malformed ZIP local header"));
    }
    let data_start = off + 30 + u16_le(raw, off + 26) as usize + u16_le(raw, off + 28) as usize;
    let data_end = data_start.saturating_add(meta.comp_size);
    if data_end > raw.len() || meta.uncomp_size > MAX_DECOMPRESSED_BYTES {
        return Err(AuditError::fail("ZIP member exceeds archive bounds"));
    }
    let compressed = &raw[data_start..data_end];
    let data = match meta.method {
        0 => compressed.to_vec(),
        8 => {
            let mut out = Vec::with_capacity(meta.uncomp_size.min(64 * 1024));
            let mut dec = DeflateDecoder::new(compressed).take((meta.uncomp_size + 1) as u64);
            dec.read_to_end(&mut out)
                .map_err(|e| AuditError::fail(format!("invalid ZIP deflate stream: {e}")))?;
            out
        }
        method => {
            return Err(AuditError::fail(format!(
                "unsupported ZIP compression method {method}"
            )));
        }
    };
    if data.len() != meta.uncomp_size || crc32fast::hash(&data) != meta.crc {
        return Err(AuditError::fail("ZIP member checksum or size mismatch"));
    }
    Ok(data)
}

pub fn extract_zip_bounded(archive: &Path, dest: &Path, max_bytes: usize) -> AuditResult<()> {
    let size = std::fs::metadata(archive).map_err(io_fail)?.len();
    if size > max_bytes as u64 {
        return Err(AuditError::fail("ZIP archive exceeds size limit"));
    }
    let raw = std::fs::read(archive).map_err(io_fail)?;
    let search_start = raw.len().saturating_sub(22 + 0xFFFF);
    let eocd_rel = raw[search_start..]
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .filter(|&p| raw.len() - (search_start + p) >= 22)
        .ok_or_else(|| AuditError::fail("missing ZIP end of central directory"))?;
    let eocd = search_start + eocd_rel;
    let total = u16_le(&raw, eocd + 10) as usize;
    let cd_size = u32_le(&raw, eocd + 12) as usize;
    let mut cd_pos = u32_le(&raw, eocd + 16) as usize;
    if cd_pos.saturating_add(cd_size) > raw.len() {
        return Err(AuditError::fail("malformed ZIP central directory bounds"));
    }
    for _ in 0..total {
        extract_zip_entry(&raw, &mut cd_pos, dest)?;
    }
    Ok(())
}
