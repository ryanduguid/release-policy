// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Safe `.zip` extraction with cumulative decompression bounds, EOCD/CD
//! validation and local-header cross-checking for `audit-binary-canaries`.

use super::{AuditError, AuditResult, extract::write_member, io_fail};
use crate::binary_release::{
    MAX_DECOMPRESSED_BYTES, check_zip_cd_header, check_zip_extra, check_zip_flags,
};
use flate2::read::DeflateDecoder;
use std::io::Read;
use std::path::Path;

fn u16_le(raw: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([raw[off], raw[off + 1]])
}

fn u32_le(raw: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
}

fn checked_end(base: usize, len: usize, limit: usize, msg: &str) -> AuditResult<usize> {
    base.checked_add(len)
        .filter(|&e| e <= limit)
        .ok_or_else(|| AuditError::fail(msg))
}

struct ZipMeta<'a> {
    raw_name: &'a [u8],
    flags: u16,
    method: u16,
    crc: u32,
    comp_size: usize,
    uncomp_size: usize,
    local_off: usize,
}

struct Eocd {
    total: usize,
    cd_start: usize,
    cd_end: usize,
}

fn parse_eocd(raw: &[u8]) -> AuditResult<Eocd> {
    let search_start = raw.len().saturating_sub(22 + 0xFFFF);
    let eocd_rel = raw[search_start..]
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .filter(|&p| raw.len() - (search_start + p) >= 22)
        .ok_or_else(|| AuditError::fail("missing ZIP end of central directory"))?;
    let eocd = search_start + eocd_rel;
    if eocd >= 20 && &raw[eocd - 20..eocd - 16] == b"PK\x06\x07" {
        return Err(AuditError::fail("ZIP64 archives are not supported"));
    }
    let disk_num = u16_le(raw, eocd + 4);
    let cd_disk = u16_le(raw, eocd + 6);
    let on_disk = u16_le(raw, eocd + 8);
    let total = u16_le(raw, eocd + 10);
    let cd_size = u32_le(raw, eocd + 12);
    let cd_start = u32_le(raw, eocd + 16);
    // As in the release reader, the record must be the file's last 22 bytes:
    // a comment or appended bytes let readers pick different records.
    if u16_le(raw, eocd + 20) != 0 || eocd + 22 != raw.len() {
        return Err(AuditError::fail(
            "trailing bytes after ZIP end of central directory",
        ));
    }
    if disk_num != 0 || cd_disk != 0 || on_disk != total {
        return Err(AuditError::fail(
            "multi-disk ZIP archives are not supported",
        ));
    }
    if total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_start == 0xFFFF_FFFF {
        return Err(AuditError::fail("ZIP64 archives are not supported"));
    }
    let cd_start = cd_start as usize;
    if cd_start.checked_add(cd_size as usize) != Some(eocd) {
        return Err(AuditError::fail("malformed ZIP central directory bounds"));
    }
    Ok(Eocd {
        total: total as usize,
        cd_start,
        cd_end: eocd,
    })
}

fn check_local_header(raw: &[u8], meta: &ZipMeta<'_>, name: &str) -> AuditResult<(usize, usize)> {
    let off = meta.local_off;
    let hdr_end = checked_end(off, 30, raw.len(), "malformed ZIP local header")?;
    if &raw[off..off + 4] != b"PK\x03\x04" {
        return Err(AuditError::fail("malformed ZIP local header"));
    }
    let l_flags = u16_le(raw, off + 6);
    let l_method = u16_le(raw, off + 8);
    let local_sizes = (
        u32_le(raw, off + 14),
        u32_le(raw, off + 18) as usize,
        u32_le(raw, off + 22) as usize,
    );
    let l_name_len = u16_le(raw, off + 26) as usize;
    let l_extra_len = u16_le(raw, off + 28) as usize;
    let name_end = checked_end(hdr_end, l_name_len, raw.len(), "malformed ZIP local header")?;
    let data_start = checked_end(
        name_end,
        l_extra_len,
        raw.len(),
        "malformed ZIP local header",
    )?;
    let data_end = checked_end(
        data_start,
        meta.comp_size,
        raw.len(),
        "ZIP member exceeds archive bounds",
    )?;
    let descriptor = meta.flags & 0x0008 != 0;
    let expected_sizes = if descriptor {
        (0, 0, 0)
    } else {
        (meta.crc, meta.comp_size, meta.uncomp_size)
    };
    if &raw[hdr_end..name_end] != meta.raw_name
        || l_flags != meta.flags
        || l_method != meta.method
        || local_sizes != expected_sizes
    {
        return Err(AuditError::fail(
            "ZIP local header disagrees with central directory",
        ));
    }
    check_zip_extra(&raw[name_end..data_start], name, "canary archive").map_err(io_fail)?;
    check_entry_end(raw, meta, data_end, descriptor)?;
    Ok((data_start, data_end))
}

fn check_entry_end(
    raw: &[u8],
    meta: &ZipMeta<'_>,
    data_end: usize,
    descriptor: bool,
) -> AuditResult<()> {
    let entry_end = if descriptor {
        let end = checked_end(data_end, 16, raw.len(), "missing ZIP data descriptor")?;
        let field = &raw[data_end..end];
        if &field[..4] != b"PK\x07\x08"
            || u32_le(field, 4) != meta.crc
            || u32_le(field, 8) as usize != meta.comp_size
            || u32_le(field, 12) as usize != meta.uncomp_size
        {
            return Err(AuditError::fail(
                "ZIP data descriptor disagrees with central directory",
            ));
        }
        end
    } else {
        data_end
    };
    if entry_end != raw.len() {
        return Err(AuditError::fail(
            "bytes after ZIP member belong to no entry",
        ));
    }
    Ok(())
}

fn read_zip_local_data(
    raw: &[u8],
    meta: &ZipMeta<'_>,
    name: &str,
    remaining: &mut usize,
) -> AuditResult<Vec<u8>> {
    let (data_start, data_end) = check_local_header(raw, meta, name)?;
    if meta.uncomp_size > *remaining {
        return Err(AuditError::fail("ZIP archive exceeds decompression limit"));
    }
    let compressed = &raw[data_start..data_end];
    let data = match meta.method {
        0 => {
            if meta.comp_size != meta.uncomp_size {
                return Err(AuditError::fail("ZIP stored member size mismatch"));
            }
            compressed.to_vec()
        }
        8 => {
            let mut out = Vec::with_capacity(meta.uncomp_size.min(64 * 1024));
            let mut dec = DeflateDecoder::new(compressed);
            (&mut dec)
                .take((meta.uncomp_size + 1) as u64)
                .read_to_end(&mut out)
                .map_err(|e| AuditError::fail(format!("invalid ZIP deflate stream: {e}")))?;
            if dec.total_in() != meta.comp_size as u64 {
                return Err(AuditError::fail("ZIP deflate stream did not consume entry"));
            }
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
    *remaining -= data.len();
    Ok(data)
}

fn parse_cd_entry<'a>(
    raw: &'a [u8],
    cd_pos: &mut usize,
    cd_end: usize,
) -> AuditResult<(ZipMeta<'a>, &'a str, u32)> {
    let hdr_end = checked_end(*cd_pos, 46, cd_end, "malformed ZIP central directory entry")?;
    if &raw[*cd_pos..*cd_pos + 4] != b"PK\x01\x02" {
        return Err(AuditError::fail("malformed ZIP central directory entry"));
    }
    let flags = u16_le(raw, *cd_pos + 8);
    let method = u16_le(raw, *cd_pos + 10);
    let comp_u32 = u32_le(raw, *cd_pos + 20);
    let uncomp_u32 = u32_le(raw, *cd_pos + 24);
    let local_u32 = u32_le(raw, *cd_pos + 42);
    if comp_u32 == 0xFFFF_FFFF || uncomp_u32 == 0xFFFF_FFFF || local_u32 == 0xFFFF_FFFF {
        return Err(AuditError::fail("ZIP64 archives are not supported"));
    }
    let name_len = u16_le(raw, *cd_pos + 28) as usize;
    let extra_len = u16_le(raw, *cd_pos + 30) as usize;
    let comment_len = u16_le(raw, *cd_pos + 32) as usize;
    let ext_attr = u32_le(raw, *cd_pos + 38);
    let truncated = "truncated ZIP central directory entry";
    let name_end = checked_end(hdr_end, name_len, cd_end, truncated)?;
    let extra_end = checked_end(name_end, extra_len, cd_end, truncated)?;
    let entry_end = checked_end(extra_end, comment_len, cd_end, truncated)?;
    let raw_name = &raw[hdr_end..name_end];
    let name =
        std::str::from_utf8(raw_name).map_err(|_| AuditError::fail("non-UTF-8 ZIP member name"))?;
    check_zip_cd_header(&raw[*cd_pos..hdr_end], name).map_err(io_fail)?;
    check_zip_extra(&raw[name_end..extra_end], name, "canary archive").map_err(io_fail)?;
    check_zip_flags(flags, method, name).map_err(io_fail)?;
    let meta = ZipMeta {
        raw_name,
        flags,
        method,
        crc: u32_le(raw, *cd_pos + 16),
        comp_size: comp_u32 as usize,
        uncomp_size: uncomp_u32 as usize,
        local_off: local_u32 as usize,
    };
    *cd_pos = entry_end;
    Ok((meta, name, ext_attr))
}

fn extract_zip_entry(
    local: &[u8],
    meta: &ZipMeta<'_>,
    name: &str,
    ext_attr: u32,
    dest: &Path,
    remaining: &mut usize,
) -> AuditResult<()> {
    let unix_kind = (ext_attr >> 16) & 0o170000;
    if unix_kind == 0o120000 {
        return Err(AuditError::fail(format!("refusing ZIP symlink: {name}")));
    }
    let directory_name = name.ends_with('/');
    let directory_attr = unix_kind == 0o040000 || ext_attr & 0x10 != 0;
    if directory_attr && !directory_name
        || directory_name && (meta.uncomp_size != 0 || !matches!(unix_kind, 0 | 0o040000))
    {
        return Err(AuditError::fail(format!(
            "conflicting ZIP directory metadata: {name}"
        )));
    }
    let data = read_zip_local_data(local, meta, name, remaining)?;
    if directory_name {
        return Ok(());
    }
    let unix_mode = ext_attr >> 16;
    let mode = if unix_mode == 0 { 0o666 } else { unix_mode };
    write_member(dest, name, &data, mode)
}

pub fn extract_zip_bounded(archive: &Path, dest: &Path, max_bytes: usize) -> AuditResult<()> {
    extract_zip_with_limits(archive, dest, max_bytes, MAX_DECOMPRESSED_BYTES)
}

pub fn extract_zip_with_limits(
    archive: &Path,
    dest: &Path,
    max_archive_bytes: usize,
    max_decompressed_bytes: usize,
) -> AuditResult<()> {
    let size = std::fs::metadata(archive).map_err(io_fail)?.len();
    if size > max_archive_bytes as u64 {
        return Err(AuditError::fail("ZIP archive exceeds size limit"));
    }
    let raw = std::fs::read(archive).map_err(io_fail)?;
    let eocd = parse_eocd(&raw)?;
    let mut cd_pos = eocd.cd_start;
    let mut entries = (0..eocd.total)
        .map(|_| parse_cd_entry(&raw, &mut cd_pos, eocd.cd_end))
        .collect::<AuditResult<Vec<_>>>()?;
    if cd_pos != eocd.cd_end {
        return Err(AuditError::fail(
            "ZIP central directory entry count mismatch",
        ));
    }
    entries.sort_unstable_by_key(|(meta, _, _)| meta.local_off);
    if entries
        .first()
        .map_or(eocd.cd_start, |(meta, _, _)| meta.local_off)
        != 0
    {
        return Err(AuditError::fail(
            "bytes before ZIP members belong to no entry",
        ));
    }
    let mut entries = entries.into_iter().peekable();
    let mut remaining = max_decompressed_bytes;
    while let Some((meta, name, ext_attr)) = entries.next() {
        let end = entries.peek().map_or(eocd.cd_start, |(next, _, _)| {
            next.local_off.min(eocd.cd_start)
        });
        extract_zip_entry(&raw[..end], &meta, name, ext_attr, dest, &mut remaining)?;
    }
    Ok(())
}
