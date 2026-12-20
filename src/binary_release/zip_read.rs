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
    let size = fault_point("zip::size", std::fs::metadata(archive))
        .map_err(|e| py::oserror_str(&e, &archive.to_string_lossy(), OsStyle::Native))?
        .len();
    let mut handle = File::open(archive)
        .map_err(|e| py::oserror_str(&e, &archive.to_string_lossy(), OsStyle::Native))?;
    let start = size.saturating_sub((ZIP_END_SEARCH + 20) as u64);
    fault_point("zip::tail_seek", handle.seek(SeekFrom::Start(start)))
        .map_err(|e| e.to_string())?;
    let mut tail = Vec::new();
    handle.read_to_end(&mut tail).map_err(|e| e.to_string())?;

    let end = tail
        .windows(4)
        .rposition(|w| w == ZIP_END)
        .filter(|&pos| tail.len() - pos >= 22)
        .ok_or_else(|| format!("{archive_name} has no ZIP end of central directory record"))?;
    // The record must be the file's last 22 bytes, where every reader looks
    // first: a comment or appended bytes let readers pick different records.
    if end + 22 != tail.len() {
        return Err(format!(
            "{archive_name}: bytes follow the ZIP end of central directory record"
        ));
    }
    // A ZIP64 locator would sit in the 20 bytes before the record; a file
    // shorter than 42 bytes has no room for one.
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
    flags: u16,
    method: u16,
    crc: u32,
    comp_size: u32,
    uncomp_size: u32,
    ext_attr: u32,
    local_off: u32,
}

/// Walk a central or local extra field as `ZipInfo._decodeExtra` does. Only
/// timestamp (0x5455, 0x000a) and Unix owner (0x7875) fields are read; a ZIP64
/// field, a Unicode path field (which renames the entry) and any other field,
/// which some extractor may act on, are refused, as are bytes left over.
pub(crate) fn check_zip_extra(mut extra: &[u8], name: &str, archive_name: &str) -> Result<()> {
    while !extra.is_empty() {
        if extra.len() < 4 {
            return Err(format!("{name}: trailing bytes in a ZIP extra field"));
        }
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
            // bsdtar refuses an extended timestamp without its flags byte.
            0x5455 if len == 0 => {
                return Err(format!("{name}: empty ZIP extended timestamp field"));
            }
            0x000a | 0x5455 | 0x7875 => extra = &extra[4 + len..],
            other => {
                return Err(format!(
                    "{name}: ZIP extra field {other:04x} is unsupported"
                ));
            }
        }
    }
    Ok(())
}

/// Refuse what zipfile refuses in a central directory entry, and what some
/// extractor reads differently: the fixed header fields `check_zip_cd_header`
/// refuses; flag bits 5 (patched data), 6 (strong encryption) and 0
/// (encryption); and ZIP64 sizes.
pub(super) fn check_zip_cd_entry(
    entry: &ZipCdEntry,
    header: &[u8],
    extra: &[u8],
    archive_name: &str,
) -> Result<()> {
    check_zip_cd_header(header, &entry.name)?;
    check_zip_extra(extra, &entry.name, archive_name)?;
    if [entry.comp_size, entry.uncomp_size, entry.local_off].contains(&u32::MAX) {
        return Err(format!(
            "{archive_name} is a ZIP64 archive; release archives are not"
        ));
    }
    check_zip_flags(entry.flags, entry.method, &entry.name)
}

/// Refuse, in a central directory entry's 46-byte fixed header, a made-by
/// host other than MS-DOS (0) or Unix (3), whose attributes 7-Zip reads by
/// that host's rules; a version needed above 2.0 (deflate), which UnZip skips
/// from 4.6 and which nothing accepted here needs; and a disk number other
/// than 0, which 7-Zip reads differently.
pub(crate) fn check_zip_cd_header(header: &[u8], name: &str) -> Result<()> {
    let host = header[5];
    if host != 0 && host != 3 {
        return Err(format!(
            "{name}: ZIP made-by host {host} is unsupported; release archives use 0 (MS-DOS) or 3 (Unix)"
        ));
    }
    if header[6] > 20 || header[7] != 0 {
        return Err(format!(
            "{name}: ZIP version needed {:#06x} is unsupported; release archives need 2.0 or lower",
            u16_le(header, 6)
        ));
    }
    if u16_le(header, 34) != 0 {
        return Err(format!("{name}: multi-disk ZIP entries are unsupported"));
    }
    Ok(())
}

pub(crate) fn check_zip_flags(flag: u16, method: u16, name: &str) -> Result<()> {
    for (mask, what) in [
        (0x20, "compressed patched data (flag bit 5)"),
        (0x40, "strong encryption (flag bit 6)"),
        (0x01, "encrypted ZIP entries are unsupported"),
    ] {
        if flag & mask != 0 {
            return Err(format!("{name}: {what}"));
        }
    }
    // Beyond those, only the deflate options (bits 1, 2), the data descriptor
    // (bit 3) and UTF-8 names (bit 11) are read. A streaming extractor finds
    // the end of a described entry from its deflate stream, which stored
    // data does not have.
    if flag & !0x080e != 0 || (flag & 0x08 != 0 && method != 8) {
        return Err(format!("{name}: ZIP flags {flag:#06x} are unsupported"));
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
        flags: u16_le(header, 8),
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
    let mut file = fault_point("zip::reopen", File::open(archive))
        .map_err(|e| py::oserror_str(&e, &archive.to_string_lossy(), OsStyle::Native))?;
    let seek = file.seek(SeekFrom::Start(u64::from(cd_offset)));
    fault_point("zip::directory_seek", seek).map_err(|e| e.to_string())?;
    let mut cd = vec![0u8; cd_size as usize];
    fault_point("zip::directory_read", file.read_exact(&mut cd))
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
        if entry.raw_name.contains(&0) {
            return Err(format!("unsafe member name {}", py::repr_str(&entry.name)));
        }
        let mode = (entry.ext_attr >> 16) & 0o177_777;
        let kind = mode & 0o170_000;
        // Of the MS-DOS attributes only read-only, archive and normal are a
        // plain file; extractors turn the directory bit into a directory.
        if entry.name.ends_with('/')
            || (kind != 0 && kind != 0o100_000)
            || entry.ext_attr & 0xff5e != 0
        {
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
    // Each entry ends where the next starts, so with the first at offset 0 the
    // entries, the directory and the end record account for every byte, and a
    // streaming extractor meets the listed entries and nothing else.
    if starts.iter().copied().min().unwrap_or(cd_offset) != 0 {
        return Err(format!(
            "{archive_name}: bytes before the first ZIP entry belong to no entry"
        ));
    }
    Ok(members)
}

/// Decode an entry that `admit` has bounded and whose stored sizes agree.
pub(super) fn decode_zip_payload(raw: Vec<u8>, entry: &ZipCdEntry) -> Result<Vec<u8>> {
    match entry.method {
        0 => Ok(raw),
        8 => {
            let size = entry.uncomp_size as usize;
            let mut inflate = Decompress::new(false);
            // One `Finish` call into room for the declared size (which `admit`
            // caps at 512 MiB) and 1 byte more, so longer output shows. Only
            // when the first call passes `Finish` does miniz_oxide 0.9 refuse
            // a match that points before the start of the output; otherwise
            // it reads a zeroed window (pinned by the archive corpus test
            // `deflate_matches_before_the_output_are_refused`).
            let mut out = Vec::with_capacity(size + 1);
            let status = inflate
                .decompress_vec(&raw, &mut out, FlushDecompress::Finish)
                .map_err(|e| format!("{}: deflate decode failed: {e}", entry.name))?;
            if out.len() != size {
                return Err(format!("{}: uncompressed size mismatch", entry.name));
            }
            // A stream that ends early or runs on would end elsewhere for a
            // streaming extractor.
            if status != Status::StreamEnd || inflate.total_in() != raw.len() as u64 {
                return Err(format!(
                    "{}: the deflate stream does not end at the entry's compressed size",
                    entry.name
                ));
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
    fault_point("zip::local_seek", file.seek(SeekFrom::Start(local_off)))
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
    let mut extra = vec![0u8; usize::from(u16_le(&local, 28))];
    let payload = local_off + 30 + local_name.len() as u64 + extra.len() as u64;
    let described = entry.flags & 0x08 != 0;
    let data_end = payload + u64::from(entry.comp_size);
    if data_end + if described { 16 } else { 0 } > end {
        return Err(format!(
            "Overlapped entries: {} (possible zip bomb)",
            py::repr_str(&entry.name)
        ));
    }
    file.read_exact(&mut extra).map_err(|_| truncated())?;
    // Extractors that read local headers take the method, sizes and extra
    // field from here. With a data descriptor (bit 3) the local CRC and sizes
    // are zero and the descriptor after the data holds them.
    let sums = [entry.crc, entry.comp_size, entry.uncomp_size];
    let local_sums = [u32_le(&local, 14), u32_le(&local, 18), u32_le(&local, 22)];
    if u16_le(&local, 6) != entry.flags
        || u16_le(&local, 8) != entry.method
        || local_sums != if described { [0; 3] } else { sums }
    {
        return Err(format!(
            "{}: the local header's flags, method, CRC or sizes differ from the central directory's",
            entry.name
        ));
    }
    check_zip_extra(&extra, &entry.name, archive_name)?;
    let mut entry_end = data_end;
    if described {
        let mut descriptor = [0u8; 16];
        fault_point("zip::descriptor_seek", file.seek(SeekFrom::Start(data_end)))
            .map_err(|e| e.to_string())?;
        fault_point("zip::descriptor_read", file.read_exact(&mut descriptor))
            .map_err(|e| e.to_string())?;
        let expected: Vec<u8> = sums.iter().flat_map(|v| v.to_le_bytes()).collect();
        if &descriptor[..4] != b"PK\x07\x08" || descriptor[4..] != expected[..] {
            return Err(format!(
                "{}: the data descriptor differs from the central directory",
                entry.name
            ));
        }
        entry_end += 16;
    }
    if entry_end != end {
        return Err(format!(
            "{archive_name}: bytes after ZIP entry {} belong to no entry",
            entry.name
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
    fault_point("zip::payload_seek", file.seek(SeekFrom::Start(payload_off)))
        .map_err(|e| e.to_string())?;
    let mut raw = vec![0u8; entry.comp_size as usize];
    // The data ends before the central directory, so it is in the file.
    fault_point("zip::payload_read", file.read_exact(&mut raw)).map_err(|e| e.to_string())?;
    let data = decode_zip_payload(raw, entry)?;
    if crc32fast::hash(&data) != entry.crc {
        return Err(format!("Bad CRC-32 for file '{}'", entry.name));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One deflated member `a` whose CRC and sizes follow it in a data descriptor.
    fn described_zip(path: &Path) {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"x").unwrap();
        let compressed = encoder.finish().unwrap();
        let sums: Vec<u8> = [crc32fast::hash(b"x"), compressed.len() as u32, 1]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let mut local = b"PK\x03\x04\x14\0\x08\0\x08\0\0\0\x21\0".to_vec();
        local.extend_from_slice(&[0; 12]);
        local.extend_from_slice(b"\x01\0\0\0a");
        local.extend_from_slice(&compressed);
        local.extend_from_slice(b"PK\x07\x08");
        local.extend_from_slice(&sums);
        let mut central = b"PK\x01\x02\x14\x03\x14\0\x08\0\x08\0\0\0\x21\0".to_vec();
        central.extend_from_slice(&sums);
        central.extend_from_slice(b"\x01\0");
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&(0o100_644u32 << 16).to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(b"a");
        let mut end = b"PK\x05\x06\0\0\0\0\x01\0\x01\0".to_vec();
        end.extend_from_slice(&(central.len() as u32).to_le_bytes());
        end.extend_from_slice(&(local.len() as u32).to_le_bytes());
        end.extend_from_slice(&[0, 0]);
        std::fs::write(path, [local, central, end].concat()).unwrap();
    }

    #[test]
    fn io_failures_after_the_checks_reach_the_caller() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.zip");
        described_zip(&path);
        assert_eq!(
            read_zip_members(&path).unwrap()["a"],
            (b"x".to_vec(), 0o644)
        );
        for site in [
            "zip::size",
            "zip::tail_seek",
            "zip::reopen",
            "zip::directory_seek",
            "zip::local_seek",
            "zip::descriptor_seek",
            "zip::descriptor_read",
            "zip::payload_seek",
            "zip::payload_read",
        ] {
            assert_eq!(
                with_fault(site, || read_zip_members(&path)).unwrap_err(),
                format!("injected fault at {site}")
            );
        }
        assert_eq!(
            with_fault("zip::directory_read", || read_zip_members(&path)).unwrap_err(),
            "a.zip: truncated ZIP central directory"
        );
    }
}
