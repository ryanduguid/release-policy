// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Write reproducible `.tar.gz` and `.zip` release archives.

use super::*;

pub(super) fn ustar_header(name: &str, size: usize, mode: u32, epoch: u64) -> Result<[u8; 512]> {
    let name_bytes = name.as_bytes();
    // Member names are single components, so no name needs the USTAR prefix field.
    if name_bytes.len() > 100 {
        return Err(format!("USTAR member name too long: {name}"));
    }
    // tarfile's USTAR mtime field holds 11 octal digits.
    if epoch >= 1 << 33 {
        return Err("overflow in number field".into());
    }
    let mut header = [0u8; 512];
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    write_octal(&mut header[100..108], mode as u64, 7);
    write_octal(&mut header[108..116], 0, 7);
    write_octal(&mut header[116..124], 0, 7);
    write_octal(&mut header[124..136], size as u64, 11);
    write_octal(&mut header[136..148], epoch, 11);
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let cksum = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum.as_bytes());
    Ok(header)
}

pub(super) fn write_octal(slot: &mut [u8], value: u64, digits: usize) {
    let formatted = format!("{value:0digits$o}");
    let bytes = formatted.as_bytes();
    let start = bytes.len().saturating_sub(digits);
    slot[..digits].copy_from_slice(&bytes[start..]);
    slot[digits] = 0;
}

pub(super) fn create_exclusive(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| py::oserror_str(&e, &path.to_string_lossy(), OsStyle::Native))
}

pub(super) fn write_tar_gz(
    output: &Path,
    members: &[(String, Vec<u8>, u32)],
    epoch: u64,
) -> Result<()> {
    let mut tar = Vec::new();
    for (name, data, mode) in members {
        tar.extend_from_slice(&ustar_header(name, data.len(), *mode, epoch)?);
        tar.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        tar.resize(tar.len() + pad, 0);
    }
    tar.resize(tar.len() + 1024, 0);

    let file = create_exclusive(output)?;
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .write(file, Compression::default());
    fault_point("write::tar_gz_data", encoder.write_all(&tar))
        .map_err(|e| py::oserror_str(&e, &output.to_string_lossy(), OsStyle::Native))?;
    fault_point("write::tar_gz_finish", encoder.finish())
        .map_err(|e| py::oserror_str(&e, &output.to_string_lossy(), OsStyle::Native))?;
    Ok(())
}

pub(super) fn dos_datetime(epoch: u64) -> (u16, u16) {
    let clamped = epoch.max(315_532_800);
    let days = (clamped / 86_400) as i64;
    let secs = clamped % 86_400;
    let hour = (secs / 3600) as u16;
    let minute = ((secs % 3600) / 60) as u16;
    let second = (secs % 60) as u16;
    // Civil date from Unix days (Howard Hinnant).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u16;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u16;
    let year = (y + if month <= 2 { 1 } else { 0 }) as u16;
    let dos_time = (hour << 11) | (minute << 5) | (second / 2);
    let dos_date = ((year.saturating_sub(1980)) << 9) | (month << 5) | day;
    (dos_time, dos_date)
}

pub(super) fn write_zip_local(
    buf: &mut Vec<u8>,
    name: &[u8],
    compressed: &[u8],
    uncomp_len: u32,
    crc: u32,
    dos: (u16, u16),
) {
    let flags: u16 = if name.is_ascii() { 0 } else { 0x800 };
    buf.extend_from_slice(b"PK\x03\x04");
    buf.extend_from_slice(&20u16.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&8u16.to_le_bytes());
    buf.extend_from_slice(&dos.0.to_le_bytes());
    buf.extend_from_slice(&dos.1.to_le_bytes());
    buf.extend_from_slice(&crc.to_le_bytes());
    buf.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    buf.extend_from_slice(&uncomp_len.to_le_bytes());
    buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(name);
    buf.extend_from_slice(compressed);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn write_zip_central(
    central: &mut Vec<u8>,
    name: &[u8],
    comp_len: u32,
    uncomp_len: u32,
    crc: u32,
    mode: u32,
    local_offset: u32,
    dos: (u16, u16),
) {
    let flags: u16 = if name.is_ascii() { 0 } else { 0x800 };
    let ext_attr: u32 = (0o100000 | mode) << 16;
    central.extend_from_slice(b"PK\x01\x02");
    central.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes());
    central.extend_from_slice(&20u16.to_le_bytes());
    central.extend_from_slice(&flags.to_le_bytes());
    central.extend_from_slice(&8u16.to_le_bytes());
    central.extend_from_slice(&dos.0.to_le_bytes());
    central.extend_from_slice(&dos.1.to_le_bytes());
    central.extend_from_slice(&crc.to_le_bytes());
    central.extend_from_slice(&comp_len.to_le_bytes());
    central.extend_from_slice(&uncomp_len.to_le_bytes());
    central.extend_from_slice(&(name.len() as u16).to_le_bytes());
    central.extend_from_slice(&[0u8; 8]);
    central.extend_from_slice(&ext_attr.to_le_bytes());
    central.extend_from_slice(&local_offset.to_le_bytes());
    central.extend_from_slice(name);
}

pub(super) fn write_zip_eocd(buf: &mut Vec<u8>, central: &[u8], count: u16) {
    let cd_offset = buf.len() as u32;
    let cd_size = central.len() as u32;
    buf.extend_from_slice(central);
    buf.extend_from_slice(ZIP_END);
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_offset.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
}

pub(super) fn write_zip(
    output: &Path,
    members: &[(String, Vec<u8>, u32)],
    epoch: u64,
) -> Result<()> {
    // A DOS date holds years up to 2107.
    if epoch >= 4_354_819_200 {
        return Err(format!(
            "epoch {epoch} is after 2107, the last year a ZIP holds"
        ));
    }
    let dos = dos_datetime(epoch);
    let mut out = create_exclusive(output)?;
    let mut buf = Vec::new();
    let mut central = Vec::new();
    for (name, data, mode) in members {
        let local_offset = buf.len() as u32;
        let mut hasher = Hasher::new();
        hasher.update(data);
        let crc = hasher.finalize();
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).map_err(|e| e.to_string())?;
        let compressed = encoder.finish().map_err(|e| e.to_string())?;
        let uncomp_len = data.len() as u32;
        write_zip_local(&mut buf, name.as_bytes(), &compressed, uncomp_len, crc, dos);
        write_zip_central(
            &mut central,
            name.as_bytes(),
            compressed.len() as u32,
            uncomp_len,
            crc,
            *mode,
            local_offset,
            dos,
        );
    }
    write_zip_eocd(&mut buf, &central, members.len() as u16);
    fault_point("write::zip", out.write_all(&buf))
        .map_err(|e| py::oserror_str(&e, &output.to_string_lossy(), OsStyle::Native))
}

#[allow(clippy::too_many_arguments)]
pub fn package(
    executables: &Path,
    binary: &str,
    triple: &str,
    stem: &str,
    version: &str,
    source: &Path,
    root: &Path,
    epoch: u64,
    output_dir: &Path,
    data_files: &str,
) -> Result<PathBuf> {
    let target = target_for(triple)?;
    let output = output_dir.join(asset_name(stem, version, triple)?);
    let docs = find_documents(source, root)?;
    let data = find_data_files(source, data_files)?;
    let mut files = BTreeMap::new();
    for (k, v) in docs {
        files.insert(k, v);
    }
    let doc_keys: Vec<String> = files.keys().cloned().collect();
    let doc_refs: Vec<&str> = doc_keys.iter().map(String::as_str).collect();
    let data_keys: Vec<String> = data.keys().cloned().collect();
    let data_refs: Vec<&str> = data_keys.iter().map(String::as_str).collect();
    for (k, v) in data {
        files.insert(k, v);
    }
    let names = member_names(binary, triple, &doc_refs, &data_refs)?;
    let count = binaries(binary)?.len();
    let mut members = Vec::with_capacity(names.len());
    for name in &names[..count] {
        members.push((name.clone(), read_bytes(&executables.join(name))?, 0o755));
    }
    for name in &names[count..] {
        members.push((name.clone(), read_bytes(&files[name])?, 0o644));
    }
    std::fs::create_dir_all(output_dir)
        .map_err(|e| py::oserror_str(&e, &output_dir.to_string_lossy(), OsStyle::Native))?;
    if target.suffix == ".zip" {
        write_zip(&output, &members, epoch)?;
    } else {
        write_tar_gz(&output, &members, epoch)?;
    }
    Ok(output)
}

pub(super) fn admit(
    members: &BTreeMap<String, (Vec<u8>, u32)>,
    name: &str,
    size: usize,
) -> Result<()> {
    if members.contains_key(name) {
        return Err(format!("duplicate member {name}"));
    }
    let existing: usize = members.values().map(|(d, _)| d.len()).sum();
    // size is checked first, so existing + size cannot overflow.
    if members.len() >= MAX_MEMBERS
        || size > MAX_MEMBER_BYTES
        || existing + size > MAX_DECOMPRESSED_BYTES
    {
        return Err(format!(
            "{name} exceeds the archive's member count or size limit"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_failures_reach_the_caller() {
        let dir = tempfile::tempdir().unwrap();
        let members = [("app".to_owned(), b"x".to_vec(), 0o755)];
        for (site, name) in [
            ("write::tar_gz_data", "a.tar.gz"),
            ("write::tar_gz_finish", "b.tar.gz"),
            ("write::zip", "c.zip"),
        ] {
            let output = dir.path().join(name);
            let written = with_fault(site, || {
                if name.ends_with(".zip") {
                    write_zip(&output, &members, 0)
                } else {
                    write_tar_gz(&output, &members, 0)
                }
            });
            assert_eq!(written.unwrap_err(), format!("injected fault at {site}"));
        }
    }
}
