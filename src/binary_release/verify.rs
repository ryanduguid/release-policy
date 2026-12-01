// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Read `.tar.gz` release archives and verify an archive's members.

use super::*;

pub(super) struct BoundedReader<R> {
    inner: R,
    left: usize,
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = buf.len().min(self.left + 1);
        let n = self.inner.read(&mut buf[..want])?;
        if n > self.left {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the archive decompresses beyond the size limit",
            ));
        }
        self.left -= n;
        Ok(n)
    }
}

pub(super) fn read_tar_exact(reader: &mut dyn Read, buf: &mut [u8]) -> Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(false);
                }
                return Err("truncated tar archive".into());
            }
            Ok(n) => filled += n,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(true)
}

/// Read a numeric header field the way GNU tar, bsdtar and tarfile all agree
/// on: ASCII spaces, octal digits, then spaces or NULs to the field's end. An
/// all-NUL field is 0. A sign, other white space, a leading NUL and base-256
/// are refused, as the readers disagree on them.
pub(super) fn parse_tar_octal(field: &[u8]) -> Result<u64> {
    if field.iter().all(|&b| b == 0) {
        return Ok(0);
    }
    let start = field.iter().take_while(|&&b| b == b' ').count();
    let digits = field[start..]
        .iter()
        .take_while(|b| (b'0'..=b'7').contains(b))
        .count();
    if digits == 0 || field[start + digits..].iter().any(|&b| b != b' ' && b != 0) {
        return Err(format!(
            "invalid tar octal header: {:?}",
            String::from_utf8_lossy(field)
        ));
    }
    // At most 12 digits, so 36 bits.
    Ok(field[start..start + digits]
        .iter()
        .fold(0, |n, &d| n * 8 + u64::from(d - b'0')))
}

pub(super) fn tar_header_str(field: &[u8]) -> Result<String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    py::decode_utf8(&field[..end]).map_err(|e| e.to_string())
}

pub(super) fn valid_tar_checksum(block: &[u8; 512]) -> Result<bool> {
    let expected = parse_tar_octal(&block[148..156])?;
    let mut unsigned: i64 = 0;
    let mut signed: i64 = 0;
    for (idx, &b) in block.iter().enumerate() {
        if (148..156).contains(&idx) {
            unsigned += 0x20;
            signed += 0x20;
        } else {
            unsigned += i64::from(b);
            signed += i64::from(b as i8);
        }
    }
    Ok(expected as i64 == unsigned || expected as i64 == signed)
}

pub(super) fn skip_pax_header(stream: &mut dyn Read, size: usize) -> Result<()> {
    // A size field holds at most 12 octal digits (36 bits), so this cannot overflow.
    let mut left = size.next_multiple_of(512);
    let mut trash = [0u8; 4096];
    while left > 0 {
        let chunk = left.min(trash.len());
        if !read_tar_exact(stream, &mut trash[..chunk])? {
            return Err("truncated PAX header in tar archive".into());
        }
        left -= chunk;
    }
    Ok(())
}

pub(super) fn read_tar_member_data(
    stream: &mut dyn Read,
    name: &str,
    size: usize,
) -> Result<Vec<u8>> {
    let mut data = Vec::with_capacity(size.min(64 * 1024));
    let read = stream
        .take(size as u64)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if read != size {
        return Err(format!("truncated tar member {name}"));
    }
    let pad = (512 - (size % 512)) % 512;
    if pad > 0 {
        let mut zeros = [0u8; 512];
        if !read_tar_exact(stream, &mut zeros[..pad])? {
            return Err(format!("truncated tar padding for {name}"));
        }
    }
    Ok(data)
}

pub(super) fn parse_tar_entry_meta(block: &[u8; 512]) -> Result<(u8, String, usize, u32)> {
    let typeflag = block[156];
    let base = tar_header_str(&block[0..100])?;
    let prefix = tar_header_str(&block[345..500])?;
    let raw_name = if prefix.is_empty() {
        base
    } else {
        format!("{prefix}/{base}")
    };
    let name = if typeflag == b'5' {
        raw_name.trim_end_matches('/').to_owned()
    } else {
        raw_name
    };
    // tarfile parses uid, gid, mtime and the device numbers too, and refuses
    // the archive when one does not parse.
    for (lo, hi) in [(108, 116), (116, 124), (136, 148), (329, 337), (337, 345)] {
        parse_tar_octal(&block[lo..hi])?;
    }
    // Readers treat GNU and old headers' fields differently.
    if &block[257..265] != b"ustar\x0000" {
        return Err(format!("{name} is not a USTAR header"));
    }
    let size_u64 = parse_tar_octal(&block[124..136])?;
    // At most 36 bits, and every release target is 64-bit.
    let size = usize::try_from(size_u64).expect("a tar size field fits in usize");
    let mode = (parse_tar_octal(&block[100..108])? as u32) & 0o7777;
    Ok((typeflag, name, size, mode))
}

pub(super) fn read_tar_gz_members(archive: &Path) -> Result<BTreeMap<String, (Vec<u8>, u32)>> {
    let file = File::open(archive)
        .map_err(|e| py::oserror_str(&e, &archive.to_string_lossy(), OsStyle::Native))?;
    let gz = MultiGzDecoder::new(BufReader::new(file));
    let mut stream = BufReader::new(BoundedReader {
        inner: gz,
        left: MAX_DECOMPRESSED_BYTES,
    });
    let mut members = BTreeMap::new();
    let mut saw_pax = false;
    let mut block = [0u8; 512];
    while read_tar_exact(&mut stream, &mut block)? {
        if block.iter().all(|&b| b == 0) {
            let mut sink = [0u8; 4096];
            while stream.read(&mut sink).map_err(|e| e.to_string())? > 0 {}
            break;
        }
        if !valid_tar_checksum(&block)? {
            return Err("invalid tar header checksum".into());
        }
        let (typeflag, name, size, mode) = parse_tar_entry_meta(&block)?;
        if matches!(typeflag, b'x' | b'X' | b'g') {
            skip_pax_header(&mut stream, size)?;
            saw_pax = true;
            continue;
        }
        if saw_pax {
            return Err(format!(
                "{name} uses PAX headers; release archives are USTAR"
            ));
        }
        if typeflag != b'0' && typeflag != 0 {
            return Err(format!("{name} is not a regular file"));
        }
        admit(&members, &name, size)?;
        let data = read_tar_member_data(&mut stream, &name, size)?;
        members.insert(name, (data, mode));
    }
    // tarfile reads the header a PAX header describes, so it fails on the end.
    if saw_pax {
        return Err("end of file header".into());
    }
    Ok(members)
}

pub(super) fn archive_members(
    archive: &Path,
    target: Target,
) -> Result<BTreeMap<String, (Vec<u8>, u32)>> {
    let archive_name = archive_filename(archive);
    let size = std::fs::metadata(archive)
        .map_err(|e| py::oserror_str(&e, &archive.to_string_lossy(), OsStyle::Native))?
        .len();
    if size > MAX_ARCHIVE_BYTES as u64 {
        return Err(format!("{archive_name} exceeds the archive size limit"));
    }
    if target.suffix == ".zip" {
        read_zip_members(archive)
    } else {
        read_tar_gz_members(archive)
    }
}

pub(super) fn create_dir_exclusive(dir: &Path) -> Result<()> {
    if dir.symlink_metadata().is_ok() {
        let e = io::Error::from(io::ErrorKind::AlreadyExists);
        return Err(py::oserror_str(&e, &dir.to_string_lossy(), OsStyle::Native));
    }
    let parent = dir.parent().unwrap_or(Path::new(""));
    std::fs::create_dir_all(parent)
        .map_err(|e| py::oserror_str(&e, &parent.to_string_lossy(), OsStyle::Native))?;
    std::fs::create_dir(dir)
        .map_err(|e| py::oserror_str(&e, &dir.to_string_lossy(), OsStyle::Native))
}

#[cfg(unix)]
pub(super) fn set_file_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let set = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    fault_point("verify::set_mode", set)
        .map_err(|e| py::oserror_str(&e, &path.to_string_lossy(), OsStyle::Native))
}

#[cfg(not(unix))]
pub(super) fn set_file_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

pub(super) fn check_verify_members(
    members: &BTreeMap<String, (Vec<u8>, u32)>,
    exec_names: &[String],
    data: &[String],
    doc_set: &BTreeSet<&str>,
    expected: &[String],
    target: Target,
) -> Result<()> {
    for name in members.keys() {
        let single = !name.is_empty()
            && !name.contains('/')
            && !name.contains('\\')
            && !name.contains(':')
            && !name.contains('\0')
            && name != "."
            && name != "..";
        if !single {
            return Err(format!("unsafe member name {}", py::repr_str(name)));
        }
    }
    for (kind, names) in [("executable", exec_names), ("data file", data)] {
        for name in names {
            if !members.contains_key(name.as_str()) {
                return Err(format!("the {kind} {name} is missing"));
            }
        }
    }
    let known_docs: HashSet<&str> = DOCUMENTS.into_iter().collect();
    if doc_set.iter().any(|d| !known_docs.contains(d))
        || REQUIRED_DOCUMENTS.iter().any(|r| !doc_set.contains(r))
    {
        let actual_refs: Vec<&str> = members.keys().map(String::as_str).collect();
        let expected_refs: Vec<&str> = expected.iter().map(String::as_str).collect();
        return Err(format!(
            "members are {}, expected {}",
            repr_list(actual_refs),
            repr_list(expected_refs)
        ));
    }
    for name in exec_names {
        if target.executable_suffix.is_empty() && members[name].1 & 0o100 == 0 {
            return Err(format!("{name} is not executable"));
        }
    }
    Ok(())
}

pub(super) fn extract_members(
    dir: &Path,
    expected: &[String],
    members: &BTreeMap<String, (Vec<u8>, u32)>,
) -> Result<()> {
    create_dir_exclusive(dir)?;
    for name in expected {
        let dest = dir.join(name);
        write_bytes(&dest, &members[name].0)?;
        let mode = if members[name].1 == 0 {
            0o644
        } else {
            members[name].1
        };
        set_file_mode(&dest, mode)?;
    }
    Ok(())
}

pub fn verify(
    archive: &Path,
    binary: &str,
    triple: &str,
    extract_dir: Option<&Path>,
    data_files: &str,
) -> Result<Vec<String>> {
    let target = target_for(triple)?;
    let members = archive_members(archive, target)?;
    let exec_names: Vec<String> = binaries(binary)?
        .into_iter()
        .map(|b| format!("{b}{}", target.executable_suffix))
        .collect();
    let exec_set: HashSet<&str> = exec_names.iter().map(String::as_str).collect();
    let data: Vec<String> = data_names(data_files)?
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    let data_set: HashSet<&str> = data.iter().map(String::as_str).collect();
    let doc_set: BTreeSet<&str> = members
        .keys()
        .map(String::as_str)
        .filter(|n| !exec_set.contains(n) && !data_set.contains(n))
        .collect();
    let documents: Vec<&str> = doc_set.iter().copied().collect();
    let data_refs: Vec<&str> = data.iter().map(String::as_str).collect();
    let expected = member_names(binary, triple, &documents, &data_refs)?;
    check_verify_members(&members, &exec_names, &data, &doc_set, &expected, target)?;
    if let Some(dir) = extract_dir {
        extract_members(dir, &expected, &members)?;
    }
    Ok(expected)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_mode_that_cannot_be_set_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app");
        std::fs::write(&path, b"x").unwrap();
        let set = with_fault("verify::set_mode", || set_file_mode(&path, 0o755));
        assert_eq!(set.unwrap_err(), "injected fault at verify::set_mode");
    }
}
