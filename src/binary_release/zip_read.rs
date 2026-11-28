// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Read and bound `.zip` release archives.

use super::*;

pub(super) fn archive_filename(archive: &Path) -> String {
    archive
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| archive.to_string_lossy().into_owned())
}

pub(super) fn u16_le(slice: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([slice[off], slice[off + 1]])
}

pub(super) fn u32_le(slice: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
}

pub(super) fn zip_directory_is_small(
    archive: &Path,
    archive_name: &str,
) -> Result<(u16, u32, u32, u64)> {
    let size = std::fs::metadata(archive)
        .map_err(|e| py::oserror_str(&e, &archive.to_string_lossy(), OsStyle::Native))?
        .len();
    let mut handle = File::open(archive)
        .map_err(|e| py::oserror_str(&e, &archive.to_string_lossy(), OsStyle::Native))?;
    let start = size.saturating_sub((ZIP_END_SEARCH + 20) as u64);
    handle
        .seek(SeekFrom::Start(start))
        .map_err(|e| e.to_string())?;
    let mut tail = Vec::new();
    handle.read_to_end(&mut tail).map_err(|e| e.to_string())?;

    let end = tail
        .windows(4)
        .rposition(|w| w == ZIP_END)
        .filter(|&pos| tail.len() - pos >= 22)
        .ok_or_else(|| format!("{archive_name} has no ZIP end of central directory record"))?;

    if end >= 20 && &tail[end - 20..end - 16] == ZIP64_LOCATOR {
        return Err(format!(
            "{archive_name} is a ZIP64 archive; release archives are not"
        ));
    }
    let eocd = &tail[end..end + 22];
    let disk_num = u16_le(eocd, 4);
    let cd_disk = u16_le(eocd, 6);
    let on_disk = u16_le(eocd, 8);
    let total = u16_le(eocd, 10);
    let directory = u32_le(eocd, 12);
    let cd_offset = u32_le(eocd, 16);
    let comment_len = u16_le(eocd, 20) as usize;
    if on_disk != total
        || total as usize > MAX_MEMBERS
        || directory as usize > MAX_ZIP_DIRECTORY_BYTES
    {
        return Err(format!(
            "{archive_name} lists {total} members in a {directory}-byte directory"
        ));
    }
    if disk_num != 0 || cd_disk != 0 || end + 22 + comment_len > tail.len() {
        return Err(format!(
            "{archive_name}: malformed ZIP end of central directory"
        ));
    }
    Ok((total, directory, cd_offset, size))
}

pub(super) struct ZipCdEntry {
    name: String,
    method: u16,
    crc: u32,
    comp_size: u32,
    uncomp_size: u32,
    ext_attr: u32,
    local_off: u32,
}

pub(super) fn check_zip_cd_flags(
    extra: &[u8],
    comp_size: u32,
    uncomp_size: u32,
    local_off: u32,
    flag: u16,
    name: &str,
    archive_name: &str,
) -> Result<()> {
    if has_zip64_extra(extra)
        || comp_size == u32::MAX
        || uncomp_size == u32::MAX
        || local_off == u32::MAX
    {
        return Err(format!(
            "{archive_name} is a ZIP64 archive; release archives are not"
        ));
    }
    if flag & 1 != 0 {
        return Err(format!("{name}: encrypted ZIP entries are unsupported"));
    }
    Ok(())
}

pub(super) fn parse_zip_cd_entry(
    cd: &[u8],
    pos: usize,
    archive_name: &str,
) -> Result<(ZipCdEntry, usize)> {
    if pos + 46 > cd.len() || &cd[pos..pos + 4] != b"PK\x01\x02" {
        return Err(format!(
            "{archive_name}: malformed ZIP central directory entry"
        ));
    }
    let flag = u16_le(cd, pos + 8);
    let name_len = u16_le(cd, pos + 28) as usize;
    let extra_len = u16_le(cd, pos + 30) as usize;
    let end = pos + 46 + name_len + extra_len + u16_le(cd, pos + 32) as usize;
    if end > cd.len() {
        return Err(format!(
            "{archive_name}: truncated ZIP central directory entry"
        ));
    }
    let name_raw = &cd[pos + 46..pos + 46 + name_len];
    let name = if flag & 0x800 != 0 {
        py::decode_utf8(name_raw).map_err(|e| e.to_string())?
    } else {
        String::from_utf8_lossy(name_raw).into_owned()
    };
    let comp_size = u32_le(cd, pos + 20);
    let uncomp_size = u32_le(cd, pos + 24);
    let local_off = u32_le(cd, pos + 42);
    let extra = &cd[pos + 46 + name_len..pos + 46 + name_len + extra_len];
    check_zip_cd_flags(
        extra,
        comp_size,
        uncomp_size,
        local_off,
        flag,
        &name,
        archive_name,
    )?;
    let entry = ZipCdEntry {
        name,
        method: u16_le(cd, pos + 10),
        crc: u32_le(cd, pos + 16),
        comp_size,
        uncomp_size,
        ext_attr: u32_le(cd, pos + 38),
        local_off,
    };
    Ok((entry, end))
}

pub(super) fn read_zip_central_dir(
    archive: &Path,
    archive_name: &str,
) -> Result<(File, u16, Vec<u8>, u64)> {
    let (total, cd_size, cd_offset, file_size) = zip_directory_is_small(archive, archive_name)?;
    if u64::from(cd_offset) + u64::from(cd_size) > file_size {
        return Err(format!(
            "{archive_name}: malformed ZIP central directory offset"
        ));
    }
    let mut file = File::open(archive)
        .map_err(|e| py::oserror_str(&e, &archive.to_string_lossy(), OsStyle::Native))?;
    file.seek(SeekFrom::Start(u64::from(cd_offset)))
        .map_err(|e| e.to_string())?;
    let mut cd = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd)
        .map_err(|_| format!("{archive_name}: truncated ZIP central directory"))?;
    Ok((file, total, cd, file_size))
}

pub(super) fn read_zip_members(archive: &Path) -> Result<BTreeMap<String, (Vec<u8>, u32)>> {
    let archive_name = archive_filename(archive);
    let (mut file, total, cd, file_size) = read_zip_central_dir(archive, &archive_name)?;
    let mut pos = 0usize;
    let mut members = BTreeMap::new();
    let mut remaining_decompressed = MAX_DECOMPRESSED_BYTES;
    for _ in 0..total {
        let (entry, next_pos) = parse_zip_cd_entry(&cd, pos, &archive_name)?;
        pos = next_pos;
        let mode = (entry.ext_attr >> 16) & 0o177_777;
        let kind = mode & 0o170_000;
        if entry.name.ends_with('/') || (kind != 0 && kind != 0o100_000) {
            return Err(format!("{} is not a regular file", entry.name));
        }
        admit(&members, &entry.name, entry.uncomp_size as usize)?;
        let data = extract_zip_entry(
            &mut file,
            &archive_name,
            &entry,
            file_size,
            remaining_decompressed,
        )?;
        remaining_decompressed =
            remaining_decompressed
                .checked_sub(data.len())
                .ok_or_else(|| {
                    format!("{archive_name}: the archive decompresses beyond the size limit")
                })?;
        members.insert(entry.name, (data, mode & 0o7777));
    }
    if pos != cd.len() {
        return Err(format!(
            "{archive_name}: trailing data in ZIP central directory"
        ));
    }
    Ok(members)
}

pub(super) fn has_zip64_extra(mut extra: &[u8]) -> bool {
    while extra.len() >= 4 {
        let tag = u16_le(extra, 0);
        let len = u16_le(extra, 2) as usize;
        if tag == 0x0001 {
            return true;
        }
        if 4 + len > extra.len() {
            break;
        }
        extra = &extra[4 + len..];
    }
    false
}

pub(super) fn decode_zip_payload(
    raw: Vec<u8>,
    entry: &ZipCdEntry,
    budget: usize,
) -> Result<Vec<u8>> {
    match entry.method {
        0 => {
            if raw.len() != entry.uncomp_size as usize || raw.len() > budget {
                return Err(format!("{}: uncompressed size mismatch", entry.name));
            }
            Ok(raw)
        }
        8 => {
            let cap = (entry.uncomp_size as usize).min(budget);
            let mut decoder = DeflateDecoder::new(&raw[..]);
            let mut out = Vec::new();
            (&mut decoder)
                .take((cap + 1) as u64)
                .read_to_end(&mut out)
                .map_err(|e| format!("{}: deflate decode failed: {e}", entry.name))?;
            if out.len() > cap || out.len() != entry.uncomp_size as usize {
                return Err(format!("{}: uncompressed size mismatch", entry.name));
            }
            Ok(out)
        }
        other => Err(format!(
            "{}: unsupported ZIP compression method {other}",
            entry.name
        )),
    }
}

pub(super) fn read_zip_payload_offset(
    file: &mut File,
    archive_name: &str,
    name: &str,
    local_off: u64,
    file_size: u64,
) -> Result<u64> {
    if local_off.checked_add(30).is_none_or(|end| end > file_size) {
        return Err(format!(
            "{archive_name}: truncated ZIP local header for {name}"
        ));
    }
    file.seek(SeekFrom::Start(local_off))
        .map_err(|e| e.to_string())?;
    let mut local = [0u8; 30];
    file.read_exact(&mut local)
        .map_err(|_| format!("{archive_name}: truncated ZIP local header for {name}"))?;
    if &local[0..4] != b"PK\x03\x04" {
        return Err(format!(
            "Bad magic number for file header in {archive_name}"
        ));
    }
    let skip = u64::from(u16_le(&local, 26)) + u64::from(u16_le(&local, 28));
    Ok(local_off + 30 + skip)
}

pub(super) fn extract_zip_entry(
    file: &mut File,
    archive_name: &str,
    entry: &ZipCdEntry,
    file_size: u64,
    budget: usize,
) -> Result<Vec<u8>> {
    let payload_off = read_zip_payload_offset(
        file,
        archive_name,
        &entry.name,
        u64::from(entry.local_off),
        file_size,
    )?;
    let comp = u64::from(entry.comp_size);
    if comp > MAX_ARCHIVE_BYTES as u64
        || payload_off
            .checked_add(comp)
            .is_none_or(|end| end > file_size)
    {
        return Err(format!(
            "{archive_name}: truncated ZIP payload for {}",
            entry.name
        ));
    }
    if entry.method == 0
        && (entry.comp_size != entry.uncomp_size || (entry.uncomp_size as usize) > budget)
    {
        return Err(format!("{}: uncompressed size mismatch", entry.name));
    }
    file.seek(SeekFrom::Start(payload_off))
        .map_err(|e| e.to_string())?;
    let mut raw = vec![0u8; entry.comp_size as usize];
    file.read_exact(&mut raw)
        .map_err(|_| format!("{archive_name}: truncated ZIP payload for {}", entry.name))?;
    let data = decode_zip_payload(raw, entry, budget)?;
    let mut hasher = Hasher::new();
    hasher.update(&data);
    if hasher.finalize() != entry.crc {
        return Err(format!("Bad CRC-32 for file '{}'", entry.name));
    }
    Ok(data)
}
