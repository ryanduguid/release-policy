// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Smoke-test executables and check their linkage and toolchain.

use super::*;

pub fn smoke_with_timeout(executable: &Path, version: &str, timeout: Duration) -> Result<String> {
    let child = Command::new(executable)
        .arg("--version")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| py::oserror_str(&e, &executable.to_string_lossy(), OsStyle::Native))?;
    let expired = format!(
        "Command '{}' timed out after {} seconds",
        executable.display(),
        timeout.as_secs()
    );
    let (status, stdout_raw, _) = output_within(child, timeout, expired)?;
    let stdout = py::decode_utf8(&stdout_raw).map_err(|e| e.to_string())?;
    let first = py::splitlines(&stdout).into_iter().next().unwrap_or("");
    let code = status.code().unwrap_or(1);
    let expected_suffix = format!(" {version}");
    if code != 0 || !first.ends_with(&expected_suffix) {
        let name = archive_filename(executable);
        return Err(format!(
            "{name} --version exited {code} with {}; expected a first line ending in ' {version}'",
            py::repr_str(first)
        ));
    }
    Ok(first.to_owned())
}

pub fn smoke(executable: &Path, version: &str) -> Result<String> {
    smoke_with_timeout(executable, version, Duration::from_secs(60))
}

pub fn needed_libraries(readobj_output: &str) -> Result<Vec<String>> {
    let normalised = readobj_output.replace("\r\n", "\n");
    let Some(caps) = NEEDED_RE.captures(&normalised) else {
        return Err("llvm-readobj printed no NeededLibraries list".into());
    };
    let names = py::splitlines(&caps["names"])
        .into_iter()
        .map(|l| py::strip(l).to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    Ok(names)
}

pub(super) fn macho_load_commands(executable: &[u8], target: Target) -> Result<(u32, usize)> {
    if executable.get(..4) != Some(MACHO_MAGIC_64) {
        return Err("not a thin 64-bit little-endian Mach-O file".into());
    }
    if executable.len() < 32 {
        return Err(MACHO_MALFORMED.into());
    }
    let cputype = u32_le(executable, 4);
    let filetype = u32_le(executable, 12);
    let count = u32_le(executable, 16);
    let size = u32_le(executable, 20) as usize;
    let (expected, name) = if target.arch == "aarch64" {
        (0x0100_000C, "arm64")
    } else {
        (0x0100_0007, "x86_64")
    };
    if cputype != expected {
        return Err(format!("not an {name} Mach-O executable"));
    }
    if filetype != MACHO_EXECUTE {
        return Err("not a Mach-O executable file type".into());
    }
    let end = 32usize
        .checked_add(size)
        .filter(|&end| end <= executable.len())
        .ok_or_else(|| MACHO_MALFORMED.to_owned())?;
    Ok((count, end))
}

pub(super) fn macho_path(executable: &[u8], offset: usize, length: usize) -> Result<String> {
    let name_at = if length >= 12 {
        u32_le(executable, offset + 8) as usize
    } else {
        0
    };
    if !(12..length).contains(&name_at) {
        return Err(MACHO_MALFORMED.into());
    }
    let slice = &executable[offset + name_at..offset + length];
    let Some(nul) = slice.iter().position(|&b| b == 0) else {
        return Err(MACHO_MALFORMED.into());
    };
    py::decode_utf8(&slice[..nul]).map_err(|_| MACHO_MALFORMED.to_owned())
}

pub(super) fn scan_macho_commands(
    executable: &[u8],
    count: u32,
    end: usize,
) -> Result<Vec<String>> {
    let mut offset = 32usize;
    let mut needed = Vec::new();
    for _ in 0..count {
        if offset + 8 > end {
            return Err(MACHO_MALFORMED.into());
        }
        let command = u32_le(executable, offset);
        let length = u32_le(executable, offset + 4) as usize;
        if length < 8 || offset + length > end {
            return Err(MACHO_MALFORMED.into());
        }
        if command == 0x8000_001C {
            return Err("the executable adds a run-path search path".into());
        }
        if command == 0x27 {
            return Err("the executable sets dyld environment variables".into());
        }
        if matches!(
            command,
            0xC | 0x8000_0018 | 0x8000_001F | 0x20 | 0x8000_0023
        ) {
            needed.push(macho_path(executable, offset, length)?);
        } else if command == MACHO_LOAD_DYLINKER {
            let text = macho_path(executable, offset, length)?;
            if text != "/usr/lib/dyld" {
                return Err(format!(
                    "the executable names a dynamic linker other than /usr/lib/dyld: {text}"
                ));
            }
        }
        offset += length;
    }
    if offset != end {
        return Err(MACHO_MALFORMED.into());
    }
    Ok(needed)
}

pub fn macho_linkage(executable: &[u8], triple: &str) -> Result<Vec<String>> {
    let target = target_for(triple)?;
    if !target.object_format.starts_with("Mach-O") {
        return Err(format!(
            "only a macOS executable's linkage is read from it, not {triple}'s"
        ));
    }
    let (count, end) = macho_load_commands(executable, target)?;
    let needed = scan_macho_commands(executable, count, end)?;
    let foreign: Vec<&str> = needed
        .iter()
        .map(String::as_str)
        .filter(|name| !matches!(MACOS_SYSTEM_LIBRARY_RE.is_match(name), Ok(true)))
        .collect();
    if !foreign.is_empty() {
        return Err(format!(
            "loads libraries macOS does not ship: {}",
            repr_list(foreign)
        ));
    }
    Ok(needed)
}

pub(super) fn check_windows_dlls(needed: &[String]) -> Result<()> {
    let runtime: Vec<&str> = needed
        .iter()
        .map(String::as_str)
        .filter(|name| WINDOWS_RUNTIME_RE.is_match(name))
        .collect();
    if !runtime.is_empty() {
        return Err(format!("imports C runtime DLLs: {}", repr_list(runtime)));
    }
    let unsafe_dlls: Vec<&str> = needed
        .iter()
        .map(String::as_str)
        .filter(|name| !DLL_NAME_RE.is_match(name))
        .collect();
    if !unsafe_dlls.is_empty() {
        return Err(format!(
            "imports DLLs by path or with an unexpected name: {}",
            repr_list(unsafe_dlls)
        ));
    }
    let allowed: HashSet<&str> = WINDOWS_SYSTEM_DLLS.into_iter().collect();
    let foreign: Vec<&str> = needed
        .iter()
        .map(String::as_str)
        .filter(|name| {
            !API_SET_RE.is_match(name) && !allowed.contains(name.to_lowercase().as_str())
        })
        .collect();
    if !foreign.is_empty() {
        return Err(format!(
            "imports DLLs outside the pinned Windows system set: {}",
            repr_list(foreign)
        ));
    }
    Ok(())
}

pub(super) fn check_windows_hardening(lines: &HashSet<&str>) -> Result<()> {
    let missing: Vec<&str> = WINDOWS_HARDENING_FLAGS
        .into_iter()
        .filter(|flag| {
            !lines
                .iter()
                .any(|line| line.split_whitespace().next() == Some(*flag))
        })
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "missing Windows PE hardening flags: {}",
            repr_list(missing)
        ));
    }
    Ok(())
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let rest = &needle[1..];
    let lo = first.to_ascii_lowercase();
    let hi = first.to_ascii_uppercase();
    for i in 0..=haystack.len() - needle.len() {
        let byte = haystack[i];
        if (byte == lo || byte == hi)
            && haystack[i + 1..i + needle.len()].eq_ignore_ascii_case(rest)
        {
            return true;
        }
    }
    false
}

pub fn check_no_build_paths(executable: &[u8], forbidden: &[&str]) -> Result<()> {
    for &raw in forbidden {
        let trimmed = raw.trim_end_matches(['/', '\\']);
        if trimmed.len() < 4 {
            continue;
        }
        let alt = if trimmed.contains('\\') {
            trimmed.replace('\\', "/")
        } else {
            trimmed.replace('/', "\\")
        };
        if contains_ascii_ci(executable, trimmed.as_bytes())
            || contains_ascii_ci(executable, alt.as_bytes())
        {
            return Err(format!(
                "executable contains unremapped build path: {}",
                py::repr_str(trimmed)
            ));
        }
    }
    Ok(())
}

pub fn linkage(readobj_output: &str, triple: &str) -> Result<Vec<String>> {
    let target = target_for(triple)?;
    if target.object_format.starts_with("Mach-O") {
        return Err("a macOS executable's linkage is read from its load commands".into());
    }
    if readobj_output.matches("Format: ").count() != 1
        || readobj_output.matches("NeededLibraries [").count() > 1
    {
        return Err("llvm-readobj's output describes more than one object".into());
    }
    let lines: HashSet<&str> = py::splitlines(readobj_output)
        .into_iter()
        .map(py::strip)
        .collect();
    let expected_format = format!("Format: {}", target.object_format);
    let expected_arch = format!("Arch: {}", target.arch);
    if !lines.contains(expected_format.as_str()) || !lines.contains(expected_arch.as_str()) {
        return Err(format!(
            "not an {} {} executable",
            target.arch, target.object_format
        ));
    }
    let needed = needed_libraries(readobj_output)?;
    if target.object_format.starts_with("elf") {
        if !needed.is_empty() || readobj_output.contains("PT_INTERP") {
            let refs: Vec<&str> = needed.iter().map(String::as_str).collect();
            return Err(format!(
                "not a static executable: needs {} or an interpreter",
                repr_list(refs)
            ));
        }
        return Ok(needed);
    }
    check_windows_dlls(&needed)?;
    check_windows_hardening(&lines)?;
    Ok(needed)
}

pub(super) fn read_toolchain_channel(directory: &Path) -> Result<Option<String>> {
    let legacy = directory.join("rust-toolchain");
    let current = directory.join("rust-toolchain.toml");
    if legacy.exists() || symlink(&legacy) {
        return Err(format!(
            "{}: use rust-toolchain.toml with an exact channel",
            legacy.display()
        ));
    }
    if symlink(&current) || (current.exists() && !current.is_file()) {
        return Err(format!("{} must be a regular file", current.display()));
    }
    if !current.is_file() {
        return Ok(None);
    }
    let document = read_toml(
        &current,
        &format!("{} is not readable TOML", current.display()),
    )?;
    let channel = document
        .get("toolchain")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("channel"))
        .and_then(toml::Value::as_str);
    let Some(channel) = channel.filter(|c| TOOLCHAIN_CHANNEL_RE.is_match(c)) else {
        return Err(format!(
            "{} must pin an exact MAJOR.MINOR.PATCH channel",
            current.display()
        ));
    };
    Ok(Some(channel.to_owned()))
}

pub fn toolchain(source: &Path, root: &Path) -> Result<String> {
    let source = resolve_path(source);
    let root = resolve_path(root);
    if source != root && !is_relative_to(&source, &root) {
        return Err(format!(
            "{} is not inside {}",
            source.display(),
            root.display()
        ));
    }
    let mut cur = Some(source.as_path());
    while let Some(directory) = cur {
        if let Some(channel) = read_toolchain_channel(directory)? {
            return Ok(channel);
        }
        if path_equals(directory, &root) {
            break;
        }
        cur = directory.parent();
    }
    Err(format!(
        "no rust-toolchain.toml between {} and {}",
        source.display(),
        root.display()
    ))
}
