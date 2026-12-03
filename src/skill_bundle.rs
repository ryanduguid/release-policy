// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Store skill upload ZIPs in the byte format of the Python release builder.

use crate::{Result, common::io_error, py};
use jiff::{Timestamp, tz::Offset};
use std::fs::{self, File};
use std::io::{self, BufWriter, Seek, Write};
use std::path::{Path, PathBuf};

// CPython switches to ZIP64 at 2 GiB, before classic ZIP's 4 GiB limit.
const ZIP64_LIMIT: u64 = (1 << 31) - 1;
const ZIP_VERSION: u16 = 20;
const ZIP64_VERSION: u16 = 45;
const UNIX_MODE: u32 = 0o100644 << 16;

struct Entry<'a> {
    name: &'a str,
    offset: u64,
    size: u64,
    crc: u32,
}

impl Entry<'_> {
    fn local_zip64(&self) -> bool {
        // zipfile reserves space for possible compression expansion even for ZIP_STORED.
        self.size as f64 * 1.05 > ZIP64_LIMIT as f64
    }

    fn zip64_layout(&self, central: bool) -> (bool, bool, u16) {
        let large_size = if central {
            self.size > ZIP64_LIMIT
        } else {
            self.local_zip64()
        };
        let large_offset = central && self.offset > ZIP64_LIMIT;
        let extra_size = match (large_size, large_offset) {
            (true, true) => 28,
            (true, false) => 20,
            (false, true) => 12,
            (false, false) => 0,
        };
        (large_size, large_offset, extra_size)
    }

    fn write_header(
        &self,
        out: &mut impl Write,
        dos_time: &[u8; 4],
        central: bool,
    ) -> io::Result<()> {
        let (large_size, large_offset, extra_size) = self.zip64_layout(central);
        let version = if self.local_zip64() || large_offset {
            ZIP64_VERSION
        } else {
            ZIP_VERSION
        };
        let size = if large_size {
            u32::MAX
        } else {
            self.size as u32
        };
        let flags: u16 = if self.name.is_ascii() { 0 } else { 1 << 11 };
        let name_len = u16::try_from(self.name.len())
            .map_err(|_| io::Error::other("ZIP entry name exceeds 65535 bytes"))?;

        if central {
            out.write_all(b"PK\x01\x02")?;
            out.write_all(&(3 << 8 | version).to_le_bytes())?; // Unix creator
        } else {
            out.write_all(b"PK\x03\x04")?;
        }
        write_fields(
            out,
            &[
                &version.to_le_bytes(),
                &flags.to_le_bytes(),
                &[0; 2], // ZIP_STORED
                dos_time,
                &self.crc.to_le_bytes(),
                &size.to_le_bytes(),
                &size.to_le_bytes(),
                &name_len.to_le_bytes(),
                &extra_size.to_le_bytes(),
            ],
        )?;
        if central {
            self.write_central_fields(out, large_offset)?;
        }
        out.write_all(self.name.as_bytes())?;
        self.write_zip64_extra(out, extra_size, large_size, large_offset)
    }

    fn write_central_fields(&self, out: &mut impl Write, large_offset: bool) -> io::Result<()> {
        let offset = if large_offset {
            u32::MAX
        } else {
            self.offset as u32
        };
        write_fields(
            out,
            &[
                &[0; 6], // no comment, disk number or internal attributes
                &UNIX_MODE.to_le_bytes(),
                &offset.to_le_bytes(),
            ],
        )
    }

    fn write_zip64_extra(
        &self,
        out: &mut impl Write,
        extra_size: u16,
        large_size: bool,
        large_offset: bool,
    ) -> io::Result<()> {
        if extra_size != 0 {
            write_fields(
                out,
                &[&1_u16.to_le_bytes(), &(extra_size - 4).to_le_bytes()],
            )?;
            if large_size {
                write_fields(out, &[&self.size.to_le_bytes(), &self.size.to_le_bytes()])?;
            }
            if large_offset {
                out.write_all(&self.offset.to_le_bytes())?;
            }
        }
        Ok(())
    }
}

fn write_fields(out: &mut impl Write, fields: &[&[u8]]) -> io::Result<()> {
    for field in fields {
        out.write_all(field)?;
    }
    Ok(())
}

fn write_directory(
    out: &mut (impl Write + Seek),
    entries: &[Entry<'_>],
    dos_time: &[u8; 4],
) -> io::Result<()> {
    let start = out.stream_position()?;
    for entry in entries {
        entry.write_header(out, dos_time, true)?;
    }
    let end = out.stream_position()?;
    let size = end - start;
    let count = entries.len() as u64;
    if count > u64::from(u16::MAX) || size > ZIP64_LIMIT || start > ZIP64_LIMIT {
        write_fields(
            out,
            &[
                b"PK\x06\x06",
                &44_u64.to_le_bytes(), // length of the rest of the ZIP64 record
                &ZIP64_VERSION.to_le_bytes(),
                &ZIP64_VERSION.to_le_bytes(),
                &[0; 8], // both disk numbers
                &count.to_le_bytes(),
                &count.to_le_bytes(),
                &size.to_le_bytes(),
                &start.to_le_bytes(),
                b"PK\x06\x07",
                &[0; 4], // disk with the ZIP64 end record
                &end.to_le_bytes(),
                &1_u32.to_le_bytes(), // one disk
            ],
        )?;
    }
    let count = u16::try_from(count).unwrap_or(u16::MAX).to_le_bytes();
    let size = u32::try_from(size).unwrap_or(u32::MAX).to_le_bytes();
    let start = u32::try_from(start).unwrap_or(u32::MAX).to_le_bytes();
    write_fields(
        out,
        &[
            b"PK\x05\x06",
            &[0; 4],
            &count,
            &count,
            &size,
            &start,
            &[0; 2],
        ],
    )?;
    out.flush()
}

enum ZipTime {
    Before1980,
    After2107,
    Dos([u8; 4]),
}

impl ZipTime {
    fn dos(&self) -> Option<&[u8; 4]> {
        match self {
            Self::Dos(bytes) => Some(bytes),
            _ => None,
        }
    }
}

fn zip_time(seconds: i64) -> Result<ZipTime> {
    // Python 3.14 on Windows uses the CRT range, including its time zone margin.
    #[cfg(windows)]
    let utc_range = -43_200..32_536_850_400;
    // On 64-bit Unix, tm_year must fit in a C int after subtracting 1900.
    #[cfg(not(windows))]
    let utc_range = -67_768_040_609_740_800..67_768_036_191_676_800;
    if !utc_range.contains(&seconds) {
        return Err("timestamp is out of range for UTC conversion".into());
    }
    // CPython computes tm_year + 1900 in the C int width. The year wraps at
    // the start of 2147483648, making ZipInfo treat it as a pre-1980 date.
    if !(315_532_800..67_767_976_233_532_800).contains(&seconds) {
        return Ok(ZipTime::Before1980);
    }
    if seconds >= 4_354_819_200 {
        return Ok(ZipTime::After2107);
    }
    let timestamp = Timestamp::from_second(seconds).expect("DOS timestamps fit in Jiff's range");
    let utc = Offset::UTC.to_datetime(timestamp);
    let date = ((utc.year() as u16 - 1980) << 9) | ((utc.month() as u16) << 5) | utc.day() as u16;
    let time =
        ((utc.hour() as u16) << 11) | ((utc.minute() as u16) << 5) | (utc.second() as u16 / 2);
    let [t0, t1] = time.to_le_bytes();
    let [d0, d1] = date.to_le_bytes();
    Ok(ZipTime::Dos([t0, t1, d0, d1]))
}

fn normalized_path(path: PathBuf) -> PathBuf {
    match path.to_str() {
        Some(text) => py::PyPath::new(text).fs(),
        None => path.components().collect(),
    }
}

fn sorted_archives(archives: &[PathBuf]) -> Result<Vec<(&str, &Path)>> {
    let mut sorted = Vec::with_capacity(archives.len());
    for archive in archives {
        let name = match archive.file_name() {
            Some(name) => name
                .to_str()
                .ok_or("ZIP archive basename must be valid UTF-8")?,
            None if archive.ends_with("..") => "..",
            None => "",
        };
        sorted.push((name, archive.as_path()));
    }
    sorted.sort_by_key(|&(name, _)| name);
    Ok(sorted)
}

/// Create one stored ZIP, leaving completed entries readable even if a later input fails.
pub fn build_skill_bundle(
    output: PathBuf,
    archives: Vec<PathBuf>,
    mtime: i64,
    mut warn: impl FnMut(&str),
) -> Result<()> {
    let time = zip_time(mtime)?;
    let output = normalized_path(output);
    let output_error = |e: io::Error| io_error(e, &output);
    let mut out = BufWriter::new(File::create_new(&output).map_err(output_error)?);
    let archives: Vec<_> = archives.into_iter().map(normalized_path).collect();
    let mut entries: Vec<Entry<'_>> = Vec::with_capacity(archives.len());
    let result = (|| {
        let mut last_warned_name = None;
        for (name, archive) in sorted_archives(&archives)? {
            // ZipInfo rejects a pre-1980 date before reading the input.
            if matches!(time, ZipTime::Before1980) {
                return Err("ZIP does not support timestamps before 1980".into());
            }
            // Flush the completed entries before reading the next input. The
            // archive being written can itself be an input path.
            let offset = out.stream_position().map_err(output_error)?;
            let data = fs::read(archive).map_err(|e| io_error(e, archive))?;
            if entries.last().is_some_and(|entry| entry.name == name)
                && last_warned_name != Some(name)
            {
                warn(&format!("Duplicate name: {}", py::repr_str(name)));
                last_warned_name = Some(name);
            }
            let entry = Entry {
                name,
                offset,
                size: data.len() as u64,
                crc: crc32fast::hash(&data),
            };
            let dos = time
                .dos()
                .ok_or("ZIP does not support timestamps after 2107")?;
            entry
                .write_header(&mut out, dos, false)
                .map_err(output_error)?;
            out.write_all(&data).map_err(output_error)?;
            entries.push(entry);
        }
        Ok(())
    })();
    write_directory(&mut out, &entries, time.dos().unwrap_or(&[0; 4])).map_err(output_error)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::SeekFrom;

    const DOS_TIME: [u8; 4] = [0, 0, 0x21, 0]; // 1980-01-01 00:00:00

    #[test]
    fn zip64_central_header_can_promote_only_the_offset() {
        let entry = Entry {
            name: "a.zip",
            offset: ZIP64_LIMIT + 1,
            size: 1,
            crc: 0,
        };
        let mut bytes = Vec::new();
        entry.write_header(&mut bytes, &DOS_TIME, true).unwrap();
        assert_eq!(&bytes[20..28], &[1, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(&bytes[30..32], &[12, 0]);
        assert_eq!(&bytes[42..55], b"\xff\xff\xff\xffa.zip\x01\0\x08\0");
        assert_eq!(&bytes[55..], &entry.offset.to_le_bytes());
    }

    #[test]
    fn header_rejects_a_name_that_cannot_fit_its_length_field() {
        let name = "a".repeat(usize::from(u16::MAX) + 1);
        let entry = Entry {
            name: &name,
            offset: 0,
            size: 0,
            crc: 0,
        };
        let mut bytes = Vec::new();
        let error = entry
            .write_header(&mut bytes, &DOS_TIME, false)
            .unwrap_err();
        assert_eq!(error.to_string(), "ZIP entry name exceeds 65535 bytes");
        assert!(bytes.is_empty());
    }

    #[test]
    fn normalised_native_path_preserves_non_unicode_bytes() {
        #[cfg(unix)]
        let name =
            <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(b"a\xff".to_vec());
        #[cfg(windows)]
        let name =
            <std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(&[97, 0xd800]);
        let path = PathBuf::from(&name).join("");
        assert_eq!(normalized_path(path).into_os_string(), name);
    }

    #[test]
    fn root_style_paths_sort_with_an_empty_basename() {
        let paths = [PathBuf::from("a.zip"), PathBuf::from(".")];
        assert_eq!(
            sorted_archives(&paths).unwrap(),
            [("", paths[1].as_path()), ("a.zip", paths[0].as_path())]
        );
    }

    #[test]
    fn zip64_local_header_has_room_for_the_compression_margin() {
        // The last size for which CPython leaves the local header at version 20.
        let limit = 2_045_222_520;
        for size in [limit, limit + 1] {
            let entry = Entry {
                name: "a.zip",
                offset: 0,
                size,
                crc: 0,
            };
            let mut bytes = Vec::new();
            entry.write_header(&mut bytes, &DOS_TIME, false).unwrap();
            if size == limit {
                assert_eq!(&bytes[4..6], &20_u16.to_le_bytes());
                assert_eq!(&bytes[18..22], &(size as u32).to_le_bytes());
                assert_eq!(&bytes[22..26], &(size as u32).to_le_bytes());
                assert_eq!(&bytes[28..], b"\0\0a.zip");
            } else {
                assert_eq!(&bytes[4..6], &45_u16.to_le_bytes());
                assert_eq!(&bytes[18..26], &[0xff; 8]);
                assert_eq!(&bytes[28..39], b"\x14\0a.zip\x01\0\x10\0");
                assert_eq!(&bytes[39..47], &size.to_le_bytes());
                assert_eq!(&bytes[47..], &size.to_le_bytes());
            }
        }
    }

    struct DirectoryAt {
        start: u64,
        bytes: Vec<u8>,
    }

    impl Write for DirectoryAt {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.bytes.flush()
        }
    }

    impl Seek for DirectoryAt {
        fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
            assert_eq!(from, SeekFrom::Current(0));
            Ok(self.start + self.bytes.len() as u64)
        }
    }

    #[test]
    fn zip64_directory_records_use_the_uncompressed_sizes_and_offsets() {
        let limit = 2_147_483_647_u64;
        let mut out = DirectoryAt {
            start: limit,
            bytes: Vec::new(),
        };
        let mut entry = Entry {
            name: "a.zip",
            offset: limit,
            size: limit,
            crc: 0,
        };
        write_directory(&mut out, std::slice::from_ref(&entry), &DOS_TIME).unwrap();
        // Local promotion raises the version but does not widen either central field yet.
        assert_eq!(&out.bytes[..8], b"PK\x01\x02\x2d\x03\x2d\x00");
        assert_eq!(&out.bytes[20..28], b"\xff\xff\xff\x7f\xff\xff\xff\x7f");
        assert_eq!(
            &out.bytes[42..],
            b"\xff\xff\xff\x7fa.zipPK\x05\x06\0\0\0\0\x01\0\x01\x003\0\0\0\xff\xff\xff\x7f\0\0"
        );

        out.start += 2;
        out.bytes.clear();
        entry.offset += 1;
        entry.size += 1;
        write_directory(&mut out, &[entry], &DOS_TIME).unwrap();
        let bytes = out.bytes;
        assert_eq!(&bytes[20..28], &[0xff; 8]);
        assert_eq!(&bytes[30..32], &[28, 0]);
        assert_eq!(&bytes[42..55], b"\xff\xff\xff\xffa.zip\x01\0\x18\0");
        assert_eq!(
            &bytes[55..79],
            &[limit + 1; 3].map(u64::to_le_bytes).concat()
        );
        assert_eq!(&bytes[79..95], b"PK\x06\x06,\0\0\0\0\0\0\0\x2d\0\x2d\0");
        assert_eq!(&bytes[119..127], &79_u64.to_le_bytes());
        assert_eq!(&bytes[127..135], &out.start.to_le_bytes());
        assert_eq!(&bytes[135..143], b"PK\x06\x07\0\0\0\0");
        assert_eq!(&bytes[143..151], &(out.start + 79).to_le_bytes());
        assert_eq!(
            &bytes[151..],
            b"\x01\0\0\0PK\x05\x06\0\0\0\0\x01\0\x01\0O\0\0\0\x01\0\0\x80\0\0"
        );
    }
}
