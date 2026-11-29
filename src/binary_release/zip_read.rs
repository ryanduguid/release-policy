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
) -> Result<(u16, u32, u32)> {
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
    // zipfile reads the directory that ends at this record, whatever its
    // offset field says, so the two must agree.
    if u64::from(cd_offset) + u64::from(directory) != start + end as u64 {
        return Err(format!(
            "{archive_name}: malformed ZIP central directory offset"
        ));
    }
    Ok((total, directory, cd_offset))
}

pub(super) struct ZipCdEntry {
    name: String,
    raw_name: Vec<u8>,
    method: u16,
    crc: u32,
    comp_size: u32,
    uncomp_size: u32,
    ext_attr: u32,
    local_off: u32,
}

/// Walk the extra fields as `ZipInfo._decodeExtra` does. A ZIP64 field or a
/// Unicode path field, which would replace the entry's name, is refused.
pub(super) fn check_zip_extra(mut extra: &[u8], name: &str, archive_name: &str) -> Result<()> {
    while extra.len() >= 4 {
        let tag = u16_le(extra, 0);
        let len = u16_le(extra, 2) as usize;
        if 4 + len > extra.len() {
            return Err(format!("Corrupt extra field {tag:04x} (size={len})"));
        }
        match tag {
            0x0001 => {
                return Err(format!(
                    "{archive_name} is a ZIP64 archive; release archives are not"
                ));
            }
            0x7075 => {
                return Err(format!("{name}: Unicode path extra fields are unsupported"));
            }
            _ => extra = &extra[4 + len..],
        }
    }
    Ok(())
}

/// Refuse what zipfile refuses in a central directory entry: a version it
/// cannot extract, flag bits 5 (patched data), 6 (strong encryption) and 0
/// (encryption), and ZIP64 sizes.
pub(super) fn check_zip_cd_entry(
    entry: &ZipCdEntry,
    header: &[u8],
    extra: &[u8],
    archive_name: &str,
) -> Result<()> {
    let version = header[6];
    if version > 63 {
        return Err(format!(
            "zip file version {}.{}",
            version / 10,
            version % 10
        ));
    }
    check_zip_extra(extra, &entry.name, archive_name)?;
    if [entry.comp_size, entry.uncomp_size, entry.local_off].contains(&u32::MAX) {
        return Err(format!(
            "{archive_name} is a ZIP64 archive; release archives are not"
        ));
    }
    let flag = u16_le(header, 8);
    for (mask, what) in [
        (0x20, "compressed patched data (flag bit 5)"),
        (0x40, "strong encryption (flag bit 6)"),
        (0x01, "encrypted ZIP entries are unsupported"),
    ] {
        if flag & mask != 0 {
            return Err(format!("{}: {what}", entry.name));
        }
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
    let header = &cd[pos..pos + 46];
    let name_len = u16_le(header, 28) as usize;
    let extra_len = u16_le(header, 30) as usize;
    let end = pos + 46 + name_len + extra_len + u16_le(header, 32) as usize;
    if end > cd.len() {
        return Err(format!(
            "{archive_name}: truncated ZIP central directory entry"
        ));
    }
    let raw_name = cd[pos + 46..pos + 46 + name_len].to_vec();
    let name = if u16_le(header, 8) & 0x800 != 0 {
        py::decode_utf8(&raw_name).map_err(|e| e.to_string())?
    } else {
        String::from_utf8_lossy(&raw_name).into_owned()
    };
    let entry = ZipCdEntry {
        name,
        raw_name,
        method: u16_le(header, 10),
        crc: u32_le(header, 16),
        comp_size: u32_le(header, 20),
        uncomp_size: u32_le(header, 24),
        ext_attr: u32_le(header, 38),
        local_off: u32_le(header, 42),
    };
    let extra = &cd[pos + 46 + name_len..pos + 46 + name_len + extra_len];
    check_zip_cd_entry(&entry, header, extra, archive_name)?;
    Ok((entry, end))
}

pub(super) fn read_zip_central_dir(
    archive: &Path,
    archive_name: &str,
) -> Result<(File, u16, Vec<u8>, u64)> {
    let (total, cd_size, cd_offset) = zip_directory_is_small(archive, archive_name)?;
    let mut file = File::open(archive)
        .map_err(|e| py::oserror_str(&e, &archive.to_string_lossy(), OsStyle::Native))?;
    file.seek(SeekFrom::Start(u64::from(cd_offset)))
        .map_err(|e| e.to_string())?;
    let mut cd = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd)
        .map_err(|_| format!("{archive_name}: truncated ZIP central directory"))?;
    Ok((file, total, cd, u64::from(cd_offset)))
}

pub(super) fn read_zip_members(archive: &Path) -> Result<BTreeMap<String, (Vec<u8>, u32)>> {
    let archive_name = archive_filename(archive);
    let (mut file, total, cd, cd_offset) = read_zip_central_dir(archive, &archive_name)?;
    let mut pos = 0usize;
    let mut entries = Vec::with_capacity(usize::from(total));
    for _ in 0..total {
        let (entry, next_pos) = parse_zip_cd_entry(&cd, pos, &archive_name)?;
        pos = next_pos;
        entries.push(entry);
    }
    if pos != cd.len() {
        return Err(format!(
            "{archive_name}: trailing data in ZIP central directory"
        ));
    }
    let starts: Vec<u64> = entries.iter().map(|e| u64::from(e.local_off)).collect();
    let mut members = BTreeMap::new();
    for entry in entries {
        let mode = (entry.ext_attr >> 16) & 0o177_777;
        let kind = mode & 0o170_000;
        if entry.name.ends_with('/') || (kind != 0 && kind != 0o100_000) {
            return Err(format!("{} is not a regular file", entry.name));
        }
        admit(&members, &entry.name, entry.uncomp_size as usize)?;
        // As zipfile does, an entry ends where the next one or the central
        // directory starts.
        let start = u64::from(entry.local_off);
        let end = starts
            .iter()
            .copied()
            .filter(|&s| s > start)
            .fold(cd_offset, u64::min);
        let data = extract_zip_entry(&mut file, &archive_name, &entry, end)?;
        members.insert(entry.name, (data, mode & 0o7777));
    }
    Ok(members)
}

/// Decode an entry that `admit` has bounded and whose stored sizes agree.
pub(super) fn decode_zip_payload(raw: Vec<u8>, entry: &ZipCdEntry) -> Result<Vec<u8>> {
    match entry.method {
        0 => Ok(raw),
        8 => {
            let size = entry.uncomp_size as usize;
            let mut decoder = DeflateDecoder::new(&raw[..]);
            let mut out = Vec::new();
            (&mut decoder)
                .take((size + 1) as u64)
                .read_to_end(&mut out)
                .map_err(|e| format!("{}: deflate decode failed: {e}", entry.name))?;
            if out.len() != size {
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

/// Read an entry's local header as `ZipFile.open` does: its name must be the
/// central directory's, and its data must end before `end`. Return where the
/// data starts.
pub(super) fn read_zip_local_header(
    file: &mut File,
    archive_name: &str,
    entry: &ZipCdEntry,
    end: u64,
) -> Result<u64> {
    let local_off = u64::from(entry.local_off);
    let truncated = || {
        format!(
            "{archive_name}: truncated ZIP local header for {}",
            entry.name
        )
    };
    if local_off + 30 > end {
        return Err(truncated());
    }
    file.seek(SeekFrom::Start(local_off))
        .map_err(|e| e.to_string())?;
    let mut local = [0u8; 30];
    file.read_exact(&mut local).map_err(|_| truncated())?;
    if &local[0..4] != b"PK\x03\x04" {
        return Err(format!(
            "Bad magic number for file header in {archive_name}"
        ));
    }
    let mut local_name = vec![0u8; usize::from(u16_le(&local, 26))];
    file.read_exact(&mut local_name).map_err(|_| truncated())?;
    if local_name != entry.raw_name {
        return Err(format!(
            "File name in directory {} and header b{} differ.",
            py::repr_str(&entry.name),
            py::repr_str(&String::from_utf8_lossy(&local_name))
        ));
    }
    let payload = local_off + 30 + local_name.len() as u64 + u64::from(u16_le(&local, 28));
    if payload + u64::from(entry.comp_size) > end {
        return Err(format!(
            "Overlapped entries: {} (possible zip bomb)",
            py::repr_str(&entry.name)
        ));
    }
    Ok(payload)
}

pub(super) fn extract_zip_entry(
    file: &mut File,
    archive_name: &str,
    entry: &ZipCdEntry,
    end: u64,
) -> Result<Vec<u8>> {
    let payload_off = read_zip_local_header(file, archive_name, entry, end)?;
    if entry.method == 0 && entry.comp_size != entry.uncomp_size {
        return Err(format!("{}: uncompressed size mismatch", entry.name));
    }
    file.seek(SeekFrom::Start(payload_off))
        .map_err(|e| e.to_string())?;
    let mut raw = vec![0u8; entry.comp_size as usize];
    // The data ends before the central directory, so it is in the file.
    file.read_exact(&mut raw).map_err(|e| e.to_string())?;
    let data = decode_zip_payload(raw, entry)?;
    let mut hasher = Hasher::new();
    hasher.update(&data);
    if hasher.finalize() != entry.crc {
        return Err(format!("Bad CRC-32 for file '{}'", entry.name));
    }
    Ok(data)
}
