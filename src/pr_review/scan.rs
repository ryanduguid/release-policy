// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Secret-scanning contract for PR review snapshots via pinned Betterleaks + Gitleaks 8.30.1 rules
//! (translated to Betterleaks v2 syntax).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use fancy_regex::Regex as FancyRegex;
use serde_json::Value;

use super::{
    COPY_STRETCH_BYTES, GITLEAKS_RULES_SHA256, GITLEAKS_RULES_V2_SHA256, ReviewError, field,
    field_str, gitleaks_v2, require,
};
use crate::{common, py};

pub const SCANNER_TIMEOUT: Duration = Duration::from_secs(60);

// Betterleaks 2.0.3 reads these variables. Inherited, they could name an
// ignore file, key fingerprints or send a found secret to its provider; the
// scan sets what it needs by flag.
const BETTERLEAKS_ENV: [&str; 6] = [
    "BETTERLEAKS_IGNORE_FILE",
    "BETTERLEAKS_VALIDATE",
    "BETTERLEAKS_ANALYZE",
    "BETTERLEAKS_CONFIG",
    "BETTERLEAKS_CONFIG_TOML",
    "BETTERLEAKS_FINGERPRINT_HMAC_KEY",
];

// Gitleaks 8.30.1 decodes 32 or more hex digits even when other base64
// characters follow them; Betterleaks then reads the whole word as base64.
static HEX_BEFORE_BASE64: LazyLock<FancyRegex> = LazyLock::new(|| {
    FancyRegex::new(r"(?<![0-9A-Fa-f])(?>[0-9A-Fa-f]{32,})(?=[G-Zg-z_/+-])")
        .expect("valid hex-before-base64 regex")
});

// Both scanners end a chunk at the first blank line, or 25,000 bytes on when
// there is none, and miss a credential cut there. Each cuts at its own offsets.
static BLANK_LINES: LazyLock<FancyRegex> =
    LazyLock::new(|| FancyRegex::new(r"\n(?>[ \t\r]*)(?=\n)").expect("valid blank-lines regex"));

/// Neutral prefix through byte offset 32773 (ISO-9660 signature end), with a
/// newline at each end so Betterleaks stdin never sniffs binary signatures.
pub fn binary_sniff_padding() -> Vec<u8> {
    let mut pad = Vec::with_capacity(32_776);
    pad.push(b'\n');
    pad.resize(32_775, b' ');
    pad.push(b'\n');
    pad
}

fn splitlines_keepends(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let boundary = matches!(
            c,
            '\n' | '\r'
                | '\x0b'
                | '\x0c'
                | '\x1c'
                | '\x1d'
                | '\x1e'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if boundary {
            let mut end = i + c.len_utf8();
            if c == '\r'
                && let Some(&(j, '\n')) = chars.peek()
            {
                chars.next();
                end = j + 1;
            }
            out.push(&s[start..end]);
            start = end;
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// Produce the raw source plus up to 2 offset-shifted copies so Betterleaks
/// sees everything Gitleaks 8.30.1 saw without mid-line chunk cuts.
pub fn scanned_source(raw_source: &str) -> String {
    let broken = HEX_BEFORE_BASE64.replace_all(raw_source, "${0}\n");
    let stripped = BLANK_LINES.replace_all(&broken, "");
    let lines = splitlines_keepends(&stripped);
    let mut copies = Vec::with_capacity(2);
    for mut unbroken in [0usize, COPY_STRETCH_BYTES / 2] {
        let mut copy = String::new();
        for line in &lines {
            copy.push_str(line);
            unbroken += line.len();
            if unbroken >= COPY_STRETCH_BYTES {
                copy.push_str("\n\n");
                unbroken %= COPY_STRETCH_BYTES;
            }
        }
        copies.push(copy);
    }
    let mut parts: Vec<&str> = vec![raw_source];
    for copy in &copies {
        if copy != raw_source && !parts.contains(&copy.as_str()) {
            parts.push(copy.as_str());
        }
    }
    parts.join("\n\n")
}

fn scan_err() -> ReviewError {
    ReviewError::new("secret_scan_failed_or_unavailable")
}

fn io_scan(_: std::io::Error) -> ReviewError {
    scan_err()
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
}

#[cfg(unix)]
fn search_path(executable: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(executable);
        if is_executable_file(&candidate) {
            return Some(py::resolve(&candidate));
        }
    }
    None
}

#[cfg(windows)]
fn search_path(executable: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
    let exts: Vec<&str> = pathext.split(';').filter(|e| !e.is_empty()).collect();
    for dir in std::env::split_paths(&path_var) {
        let exact = dir.join(executable);
        if exact.is_file() {
            return Some(py::resolve(&exact));
        }
        for ext in &exts {
            let candidate = dir.join(format!("{executable}{ext}"));
            if candidate.is_file() {
                return Some(py::resolve(&candidate));
            }
        }
    }
    None
}

/// Resolve scanner executable path before cwd moves into the isolated tempdir.
pub fn resolve_scanner(executable: &str) -> Result<PathBuf, ReviewError> {
    require(!executable.is_empty(), "secret_scan_failed_or_unavailable")?;
    let has_dir = executable.contains('/') || (cfg!(windows) && executable.contains('\\'));
    if has_dir {
        return Ok(py::resolve(Path::new(executable)));
    }
    search_path(executable).ok_or_else(scan_err)
}

fn run_scanner_io(
    resolved_exe: &Path,
    config: &Path,
    empty_dir: &Path,
    payload: Arc<[u8]>,
    timeout: Duration,
) -> std::io::Result<bool> {
    let mut command = Command::new(resolved_exe);
    for name in BETTERLEAKS_ENV {
        command.env_remove(name);
    }
    let mut child = command
        .args(["stdin", "--config"])
        .arg(config)
        .args([
            "--no-allow-signatures",
            "--no-banner",
            "--redact",
            "--exit-code",
            "1",
        ])
        .current_dir(empty_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    std::thread::spawn(move || {
        let _ = stdin.write_all(&payload);
    });
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.code() == Some(0));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn run_both_scans(
    resolved_exe: &Path,
    rules_path: &Path,
    config_path: &Path,
    payload: Arc<[u8]>,
    timeout: Duration,
) -> std::io::Result<bool> {
    let empty_dir = tempfile::tempdir()?;
    for config in [rules_path, config_path] {
        if !run_scanner_io(
            resolved_exe,
            config,
            empty_dir.path(),
            Arc::clone(&payload),
            timeout,
        )? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Scan a frozen snapshot with the pinned Gitleaks 8.30.1 rules and Betterleaks config.
pub fn scan_context(
    snapshot: &Value,
    executable: &str,
    gitleaks_rules: &Path,
    betterleaks_config: &Path,
) -> Result<(), ReviewError> {
    scan_translated(
        snapshot,
        executable,
        gitleaks_rules,
        betterleaks_config,
        (GITLEAKS_RULES_SHA256, GITLEAKS_RULES_V2_SHA256),
        SCANNER_TIMEOUT,
    )
}

/// Check the Gitleaks rules against `sha256s.0`, translate them to Betterleaks
/// v2 syntax and scan with the translation, which must hash to `sha256s.1`.
pub fn scan_translated(
    snapshot: &Value,
    executable: &str,
    gitleaks_rules: &Path,
    betterleaks_config: &Path,
    sha256s: (&str, &str),
    timeout: Duration,
) -> Result<(), ReviewError> {
    let original = std::fs::read(py::resolve(gitleaks_rules)).map_err(io_scan)?;
    require(
        common::sha256(&original) == sha256s.0,
        "secret_scan_failed_or_unavailable",
    )?;
    let dir = tempfile::tempdir().map_err(io_scan)?;
    let translated = dir.path().join("gitleaks-v2.toml");
    std::fs::write(&translated, gitleaks_v2::translate(&original)?).map_err(io_scan)?;
    scan_context_with(
        snapshot,
        executable,
        &translated,
        betterleaks_config,
        sha256s.1,
        timeout,
    )
}

/// Scan with Gitleaks rules already in Betterleaks v2 syntax, used as given.
pub fn scan_context_with(
    snapshot: &Value,
    executable: &str,
    gitleaks_rules: &Path,
    betterleaks_config: &Path,
    expected_rules_sha256: &str,
    timeout: Duration,
) -> Result<(), ReviewError> {
    let rules_path = py::resolve(gitleaks_rules);
    let config_path = py::resolve(betterleaks_config);
    let rules_bytes = std::fs::read(&rules_path).map_err(io_scan)?;
    require(
        common::sha256(&rules_bytes) == expected_rules_sha256,
        "secret_scan_failed_or_unavailable",
    )?;
    let resolved_exe = resolve_scanner(executable)?;
    let files = field(snapshot, "files")?.as_array().ok_or_else(scan_err)?;
    let mut pieces = Vec::with_capacity(files.len() * 3);
    for entry in files {
        for key in ["before", "after", "patch"] {
            pieces.push(field_str(entry, key)?);
        }
    }
    let raw_source = pieces.join("\n");
    let mut payload = binary_sniff_padding();
    payload.extend_from_slice(scanned_source(&raw_source).as_bytes());
    let ok = run_both_scans(
        &resolved_exe,
        &rules_path,
        &config_path,
        Arc::from(payload),
        timeout,
    )
    .map_err(io_scan)?;
    require(ok, "secret_scan_failed_or_unavailable")
}
