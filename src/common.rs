// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::{Result, py};

pub const SEMVER: &str = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)";
pub const SHA: &str = "[0-9a-f]{40}";
pub const REPOSITORY: &str = "[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+";

pub fn full(pattern: &str, value: &str) -> bool {
    Regex::new(&format!("\\A(?:{pattern})\\z"))
        .unwrap()
        .is_match(value)
}

pub fn sha256(raw: &[u8]) -> String {
    Sha256::digest(raw)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn run(root: &Path, program: &str, args: &[&str]) -> Result<Output> {
    Command::new(program)
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| py::oserror_str(&e, program, py::OsStyle::Native))
}

pub fn checked(root: &Path, program: &str, args: &[&str]) -> Result<Output> {
    let out = run(root, program, args)?;
    if !out.status.success() {
        let command = std::iter::once(program)
            .chain(args.iter().copied())
            .map(py::repr_str)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "Command '[{command}]' returned non-zero exit status {}.",
            out.status.code().unwrap_or(1)
        ));
    }
    Ok(out)
}

pub fn git(root: &Path, args: &[&str]) -> Result<String> {
    let out = checked(root, "git", args)?;
    Ok(py::universal_newlines(
        &py::decode_utf8(&out.stdout).map_err(|e| e.to_string())?,
    ))
}

pub fn absolute(path: &Path) -> Result<PathBuf> {
    // Python resolve(strict=False) also resolves the existing prefix of missing paths.
    Ok(py::resolve(path))
}

pub fn io_error(error: std::io::Error, path: &Path) -> String {
    py::oserror_str(&error, &path.to_string_lossy(), py::OsStyle::Errno)
}

/// `result`, unless a unit test armed `site` with [`with_fault`]; then an
/// injected error. It reaches I/O failures only a race or a full disk causes.
/// Outside `cfg(test)` builds it returns `result` unchanged.
pub(crate) fn fault_point<T>(site: &str, result: std::io::Result<T>) -> std::io::Result<T> {
    #[cfg(test)]
    if FAULT.with(|armed| armed.get() == Some(site)) {
        return Err(std::io::Error::other(format!("injected fault at {site}")));
    }
    let _ = site;
    result
}

#[cfg(test)]
thread_local! {
    static FAULT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// Run `body` with the [`fault_point`] named `site` failing on this thread.
#[cfg(test)]
pub(crate) fn with_fault<R>(site: &'static str, body: impl FnOnce() -> R) -> R {
    FAULT.with(|armed| armed.set(Some(site)));
    let result = body();
    FAULT.with(|armed| armed.set(None));
    result
}

pub fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| io_error(e, path))
}

pub fn write_bytes(path: &Path, data: &[u8]) -> Result<()> {
    std::fs::write(path, data).map_err(|e| io_error(e, path))
}

pub fn text_bytes(text: &str) -> Vec<u8> {
    if cfg!(windows) {
        text.replace('\n', "\r\n").into_bytes()
    } else {
        text.as_bytes().to_vec()
    }
}

static UNBUFFERED: LazyLock<bool> = LazyLock::new(python_unbuffered);
static STDOUT: LazyLock<Mutex<Box<dyn Write + Send>>> =
    LazyLock::new(|| Mutex::new(python_stdout(*UNBUFFERED)));
/// A write to stderr failed. Buffered, its bytes stayed pending in Python's
/// stderr and failed again at exit.
static STDERR_FAILED: AtomicBool = AtomicBool::new(false);
/// A terminal write that clap failed (`usage_failed`), still pending at exit.
static STDOUT_PENDING: Mutex<Option<std::io::Error>> = Mutex::new(None);

/// `PYTHONUNBUFFERED` as CPython reads it: set and not an integer equal to 0.
fn python_unbuffered() -> bool {
    std::env::var("PYTHONUNBUFFERED").is_ok_and(|value| {
        !value.is_empty()
            && value
                .trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r'])
                .parse::<i32>()
                != Ok(0)
    })
}

/// stdout as the scripts had it: written straight to the handle with
/// `PYTHONUNBUFFERED`, line-buffered on a terminal, and otherwise held in a
/// `BUFFER_SIZE` buffer until it fills or the process exits.
#[cfg(unix)]
fn python_stdout(unbuffered: bool) -> Box<dyn Write + Send> {
    use std::io::IsTerminal;
    let stdout = std::io::stdout();
    // Rust's stdout treats EBADF as success, so a read-only descriptor would
    // print nothing; CPython reported it. A duplicate reports it.
    let Ok(fd) = std::os::fd::AsFd::as_fd(&stdout).try_clone_to_owned() else {
        // stdout is closed: CPython printed nothing, as Rust's stdout does.
        return Box::new(stdout);
    };
    let file = std::fs::File::from(fd);
    match (unbuffered, stdout.is_terminal()) {
        (true, _) => Box::new(file),
        (false, true) => Box::new(std::io::LineWriter::new(file)),
        (false, false) => Box::new(std::io::BufWriter::with_capacity(BUFFER_SIZE, file)),
    }
}

/// The Windows `python_stdout`, which keeps Rust's stdout for a console.
#[cfg(windows)]
fn python_stdout(unbuffered: bool) -> Box<dyn Write + Send> {
    use std::io::IsTerminal;
    let stdout = std::io::stdout();
    let terminal = stdout.is_terminal();
    if unbuffered && terminal {
        // Rust's stdout keeps a console's UTF-16 writes; a raw handle would not.
        return Box::new(Unbuffered(stdout));
    }
    if terminal {
        return Box::new(std::io::LineWriter::new(stdout));
    }
    if unbuffered
        && let Ok(handle) = std::os::windows::io::AsHandle::as_handle(&stdout).try_clone_to_owned()
    {
        return Box::new(std::fs::File::from(handle));
    }
    Box::new(std::io::BufWriter::with_capacity(BUFFER_SIZE, stdout))
}

/// CPython 3.15's `io.DEFAULT_BUFFER_SIZE`.
const BUFFER_SIZE: usize = 128 * 1024;

/// Flushes each write, so it reaches the handle before the write returns.
#[cfg(windows)]
struct Unbuffered(std::io::Stdout);

#[cfg(windows)]
impl Write for Unbuffered {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.0.write(buf)?;
        self.0.flush()?;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn stdout() -> MutexGuard<'static, Box<dyn Write + Send>> {
    STDOUT.lock().unwrap_or_else(PoisonError::into_inner)
}

fn write_stderr(raw: &[u8]) -> std::io::Result<()> {
    std::io::stderr()
        .lock()
        .write_all(raw)
        .inspect_err(|_| STDERR_FAILED.store(true, Ordering::SeqCst))
}

/// `(type(exc).__name__, str(exc))` for a failed write to a standard stream:
/// `OSError: [Errno 22] Invalid argument` for a closed pipe on Windows,
/// `BrokenPipeError: [Errno 32] Broken pipe` elsewhere.
fn stream_error(error: &std::io::Error) -> (&'static str, String) {
    let mut text = error.to_string();
    if let Some(at) = text.rfind(" (os error ") {
        text.truncate(at);
    }
    match error.raw_os_error() {
        Some(code) if cfg!(windows) => crt_error(code),
        Some(32) => ("BrokenPipeError", format!("[Errno 32] {text}")),
        Some(code) => ("OSError", format!("[Errno {code}] {text}")),
        None => ("OSError", text),
    }
}

/// The exception for a Windows error code. CPython wrote through the C
/// runtime's `_write`, which reports ERROR_ACCESS_DENIED as EBADF and maps the
/// rest as `__acrt_errno_from_os_error` does (UCRT misc/errno.cpp), worded
/// from `_sys_errlist`. A pipe with no reader (ERROR_NO_DATA) is EINVAL.
fn crt_error(code: i32) -> (&'static str, String) {
    let (errno, kind, message) = match code {
        5 | 6 | 114 | 130 => (9, "OSError", "Bad file descriptor"),
        2 | 3 | 15 | 18 | 53 | 67 | 161 | 206 => {
            (2, "FileNotFoundError", "No such file or directory")
        }
        4 => (24, "OSError", "Too many open files"),
        7..=9 | 1816 => (12, "OSError", "Not enough space"),
        10 => (7, "OSError", "Arg list too long"),
        11 | 188..=202 => (8, "OSError", "Exec format error"),
        16 | 19..=36 | 65 | 82 | 83 | 108 | 132 | 158 | 167 => {
            (13, "PermissionError", "Permission denied")
        }
        17 => (18, "OSError", "Improper link"),
        80 | 183 => (17, "FileExistsError", "File exists"),
        89 | 164 | 215 => (11, "BlockingIOError", "Resource temporarily unavailable"),
        109 => (32, "BrokenPipeError", "Broken pipe"),
        112 => (28, "OSError", "No space left on device"),
        128 | 129 => (10, "ChildProcessError", "No child processes"),
        145 => (41, "OSError", "Directory not empty"),
        1113 => (42, "OSError", "Illegal byte sequence"),
        _ => (22, "OSError", "Invalid argument"),
    };
    (kind, format!("[Errno {errno}] {message}"))
}

/// `print` to stdout, or to stderr when `error`. No script caught the OSError
/// a failed print raised: it ends the process as an uncaught exception does
/// (docs/rust-cli.md).
pub fn print(text: &str, error: bool) {
    let raw = text_bytes(text);
    let written = if error {
        write_stderr(&raw)
    } else {
        stdout().write_all(&raw)
    };
    if let Err(failure) = written {
        let message = format!("release-policy: {}\n", stream_error(&failure).1);
        let _ = write_stderr(&text_bytes(&message));
        std::process::exit(shutdown(1));
    }
}

/// argparse's help or usage message: argparse ignored its own write errors.
pub fn print_usage(text: &str, error: bool) {
    let raw = text_bytes(text);
    let _ = if error {
        write_stderr(&raw)
    } else {
        stdout().write_all(&raw)
    };
}

/// A help or usage message clap could not write to a terminal. argparse
/// ignored the error, but with buffering its bytes stayed pending and failed
/// again at exit.
pub fn usage_failed(error: std::io::Error, stderr: bool) {
    if stderr {
        STDERR_FAILED.store(true, Ordering::SeqCst);
    } else if !*UNBUFFERED {
        *STDOUT_PENDING
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(error);
    }
}

/// Interpreter shutdown: flush stdout, then stderr. Output still pending in
/// either fails there with exit status 120.
pub fn shutdown(code: i32) -> i32 {
    let mut code = code;
    let pending = STDOUT_PENDING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Err(error) = pending.map_or_else(|| stdout().flush(), Err) {
        let (kind, message) = match (error.kind(), error.raw_os_error()) {
            // BufferedWriter reports an incomplete flush rather than strerror.
            (std::io::ErrorKind::WouldBlock, Some(errno)) if !cfg!(windows) => (
                "BlockingIOError",
                format!("[Errno {errno}] write could not complete without blocking"),
            ),
            _ => stream_error(&error),
        };
        let text = format!("Exception ignored while flushing sys.stdout:\n{kind}: {message}\n");
        let _ = write_stderr(&text_bytes(&text));
        code = 120;
    }
    if STDERR_FAILED.load(Ordering::SeqCst) && !*UNBUFFERED {
        code = 120;
    }
    code
}

pub fn symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

pub fn repr_list<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    format!(
        "[{}]",
        items
            .into_iter()
            .map(py::repr_str)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Python JSON separators, escaping and float rendering.
pub fn dumps(
    value: &serde_json::Value,
    pretty: bool,
    sorted: bool,
    ascii: bool,
    compact: bool,
) -> String {
    fn quote(s: &str, ascii: bool) -> String {
        let mut out = String::from("\"");
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                c if c < ' ' || (ascii && !c.is_ascii()) => {
                    use std::fmt::Write;
                    for u in c.encode_utf16(&mut [0; 2]) {
                        let _ = write!(out, "\\u{u:04x}");
                    }
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
    fn render(
        v: &serde_json::Value,
        depth: usize,
        pretty: bool,
        sorted: bool,
        ascii: bool,
        compact: bool,
    ) -> String {
        use serde_json::Value;
        let sep = if compact { ":" } else { ": " };
        let comma = if compact || pretty { "," } else { ", " };
        match v {
            Value::Null => "null".into(),
            Value::Bool(b) => b.to_string(),
            Value::String(s) => quote(s, ascii),
            Value::Number(n) => {
                let s = n.to_string();
                if s.contains(['.', 'e', 'E']) {
                    py::float_repr(s.parse().unwrap_or(f64::INFINITY))
                } else {
                    s
                }
            }
            Value::Array(a) => {
                if a.is_empty() {
                    return "[]".into();
                }
                let parts = a
                    .iter()
                    .map(|x| render(x, depth + 1, pretty, sorted, ascii, compact))
                    .collect::<Vec<_>>();
                if pretty {
                    format!(
                        "[\n{}{}\n{}]",
                        "  ".repeat(depth + 1),
                        parts.join(&format!(",\n{}", "  ".repeat(depth + 1))),
                        "  ".repeat(depth)
                    )
                } else {
                    format!("[{}]", parts.join(comma))
                }
            }
            Value::Object(m) => {
                if m.is_empty() {
                    return "{}".into();
                }
                let mut pairs = m.iter().collect::<Vec<_>>();
                if sorted {
                    pairs.sort_by(|a, b| a.0.cmp(b.0));
                }
                let parts = pairs
                    .into_iter()
                    .map(|(k, v)| {
                        format!(
                            "{}{sep}{}",
                            quote(k, ascii),
                            render(v, depth + 1, pretty, sorted, ascii, compact)
                        )
                    })
                    .collect::<Vec<_>>();
                if pretty {
                    format!(
                        "{{\n{}{}\n{}}}",
                        "  ".repeat(depth + 1),
                        parts.join(&format!(",\n{}", "  ".repeat(depth + 1))),
                        "  ".repeat(depth)
                    )
                } else {
                    format!("{{{}}}", parts.join(comma))
                }
            }
        }
    }
    render(value, 0, pretty, sorted, ascii, compact)
}

fn drain<R: std::io::Read + Send + 'static>(mut pipe: R) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        let _ = sender.send(buf);
    });
    receiver
}

/// Wait at most `timeout` for a child spawned with piped stdout and stderr and
/// return its status and both streams; on expiry kill it and return `expired`.
/// A descendant that keeps a stream open past the deadline also expires it.
pub fn output_within(
    mut child: std::process::Child,
    timeout: std::time::Duration,
    expired: String,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    let out = drain(child.stdout.take().expect("piped stdout"));
    let err = drain(child.stderr.take().expect("piped stderr"));
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(expired);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let left = || deadline.saturating_duration_since(std::time::Instant::now());
    let out = out.recv_timeout(left()).map_err(|_| expired.clone())?;
    let err = err.recv_timeout(left()).map_err(|_| expired)?;
    Ok((status, out, err))
}

pub fn read_utf8(path: &Path, label: &str) -> Result<String> {
    let raw = read_bytes(path)?;
    if raw.starts_with(b"\xef\xbb\xbf") {
        return Err(format!("{label} must not contain a UTF-8 BOM"));
    }
    String::from_utf8(raw).map_err(|_| format!("{label} must be UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::process::Stdio;
    use std::time::Duration;

    fn piped(program: &str, args: &[&str]) -> std::process::Child {
        Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    #[test]
    fn output_within_returns_both_streams_and_kills_a_child_past_its_deadline() {
        let (status, out, err) = output_within(
            piped("git", &["--version"]),
            Duration::from_secs(60),
            "late".into(),
        )
        .unwrap();
        assert!(status.success());
        assert!(out.starts_with(b"git version "));
        assert!(err.is_empty());
        let started = std::time::Instant::now();
        let error = output_within(
            piped("git", &["hash-object", "--stdin"]),
            Duration::from_millis(100),
            "git outlived its deadline".into(),
        )
        .unwrap_err();
        assert_eq!(error, "git outlived its deadline");
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[cfg(unix)]
    #[test]
    fn output_within_expires_when_a_descendant_holds_a_stream_open() {
        let started = std::time::Instant::now();
        let error = output_within(
            piped("sh", &["-c", "sleep 5 &"]),
            Duration::from_millis(500),
            "late".into(),
        )
        .unwrap_err();
        assert_eq!(error, "late");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn windows_errors_read_as_the_c_runtime_reported_them() {
        for (code, kind, text) in [
            (
                2,
                "FileNotFoundError",
                "[Errno 2] No such file or directory",
            ),
            (4, "OSError", "[Errno 24] Too many open files"),
            (10, "OSError", "[Errno 7] Arg list too long"),
            (11, "OSError", "[Errno 8] Exec format error"),
            (17, "OSError", "[Errno 18] Improper link"),
            (80, "FileExistsError", "[Errno 17] File exists"),
            (
                89,
                "BlockingIOError",
                "[Errno 11] Resource temporarily unavailable",
            ),
            (128, "ChildProcessError", "[Errno 10] No child processes"),
            (145, "OSError", "[Errno 41] Directory not empty"),
            (1113, "OSError", "[Errno 42] Illegal byte sequence"),
        ] {
            assert_eq!(crt_error(code), (kind, text.into()), "Windows error {code}");
        }
        assert_eq!(
            crt_error(232),
            ("OSError", "[Errno 22] Invalid argument".into())
        );
        assert_eq!(
            crt_error(5),
            ("OSError", "[Errno 9] Bad file descriptor".into())
        );
        assert_eq!(
            crt_error(33),
            ("PermissionError", "[Errno 13] Permission denied".into())
        );
        assert_eq!(
            crt_error(132),
            ("PermissionError", "[Errno 13] Permission denied".into())
        );
        assert_eq!(
            crt_error(39),
            ("OSError", "[Errno 22] Invalid argument".into())
        );
        assert_eq!(
            crt_error(109),
            ("BrokenPipeError", "[Errno 32] Broken pipe".into())
        );
        assert_eq!(
            crt_error(112),
            ("OSError", "[Errno 28] No space left on device".into())
        );
        assert_eq!(
            crt_error(1816),
            ("OSError", "[Errno 12] Not enough space".into())
        );
    }

    #[test]
    fn a_stream_error_without_an_os_code_keeps_its_message() {
        assert_eq!(
            stream_error(&std::io::Error::other("synthetic stream failure")),
            ("OSError", "synthetic stream failure".into())
        );
    }

    #[test]
    fn a_failed_terminal_usage_message_fails_again_at_exit() {
        usage_failed(std::io::Error::from_raw_os_error(232), false);
        assert_eq!(shutdown(2), if *UNBUFFERED { 2 } else { 120 });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stdout_survives_descriptor_exhaustion() {
        use std::io::BufRead;
        use std::process::Stdio;

        const CHILD: &str = "RELEASE_POLICY_TEST_EXHAUSTED_DESCRIPTORS";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "common::tests::stdout_survives_descriptor_exhaustion",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(
                String::from_utf8(output.stdout)
                    .unwrap()
                    .contains("stdout survives")
            );
            return;
        }

        // Keep the descriptor limit local to this test process. The helper
        // restores it before any assertion and before LLVM writes its profile.
        let mut helper = Command::new("python3")
            .args([
                "-c",
                r#"import os, resource, select, sys
parent = os.getppid()
original = resource.prlimit(parent, resource.RLIMIT_NOFILE)
try:
    resource.prlimit(parent, resource.RLIMIT_NOFILE, (0, original[1]))
    print('ready', flush=True)
    select.select([sys.stdin], [], [], 10)
finally:
    resource.prlimit(parent, resource.RLIMIT_NOFILE, original)
"#,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        let readiness =
            std::io::BufReader::new(helper.stdout.take().unwrap()).read_line(&mut ready);
        let written = {
            let mut output = python_stdout(false);
            output
                .write_all(b"stdout survives\n")
                .and_then(|()| output.flush())
        };
        // EOF also restores the limit if a write or readiness check failed.
        drop(helper.stdin.take());
        let restored = helper.wait().unwrap();
        assert!(restored.success());
        readiness.unwrap();
        assert_eq!(ready, "ready\n");
        written.unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn stdout_wraps_a_hidden_windows_console() {
        use std::io::IsTerminal;
        use std::os::windows::process::CommandExt;

        const CHILD: &str = "RELEASE_POLICY_TEST_CONSOLE";
        const RECEIPT: &str = "RELEASE_POLICY_TEST_CONSOLE_RECEIPT";
        if std::env::var_os(CHILD).is_some() {
            assert!(std::io::stdout().is_terminal());
            for unbuffered in [false, true] {
                let mut output = python_stdout(unbuffered);
                output.write_all("console \u{2713}\n".as_bytes()).unwrap();
                output.flush().unwrap();
            }
            std::fs::write(
                std::env::var_os(RECEIPT).unwrap(),
                b"console writes flushed",
            )
            .unwrap();
            return;
        }

        let directory = tempfile::tempdir().unwrap();
        let script = directory.path().join("console.ps1");
        let receipt = directory.path().join("console.txt");
        std::fs::write(
            &script,
            r#"$ErrorActionPreference = 'Stop'
$child = Start-Process -FilePath $args[0] -ArgumentList @('--exact', 'common::tests::stdout_wraps_a_hidden_windows_console', '--nocapture') -WindowStyle Hidden -PassThru
if (-not $child.WaitForExit(10000)) {
    $child.Kill($true)
    throw 'Console test exceeded its deadline'
}
$child.Refresh()
if (-not $child.HasExited -or $null -eq $child.ExitCode) {
    throw 'Console test did not report an exit code'
}
exit $child.ExitCode
"#,
        )
        .unwrap();
        let output = Command::new("pwsh")
            .args(["-NoProfile", "-NonInteractive", "-File"])
            .arg(script)
            .arg(std::env::current_exe().unwrap())
            .env(CHILD, "1")
            .env(RECEIPT, &receipt)
            // Hide the launcher; Start-Process gives the child its own console.
            .creation_flags(0x0800_0000)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(std::fs::read(receipt).unwrap(), b"console writes flushed");
    }

    #[test]
    fn run_reports_spawn_failures() {
        let error = run(&std::env::temp_dir(), "release-policy-no-such-program", &[]).unwrap_err();
        assert!(!error.is_empty());
    }

    #[test]
    fn checked_reports_non_zero_exits_like_python() {
        let error =
            checked(&std::env::temp_dir(), "git", &["--release-policy-nonsense"]).unwrap_err();
        let repr = std::iter::once("git")
            .chain(["--release-policy-nonsense"])
            .map(py::repr_str)
            .collect::<Vec<_>>()
            .join(", ");
        assert!(
            error.starts_with(&format!(
                "Command '[{repr}]' returned non-zero exit status "
            )),
            "{error}"
        );
    }

    #[test]
    fn dumps_renders_python_separators_escapes_and_orderings() {
        let specials = "q\u{22}\u{5c}\u{8}\u{c}\u{a}\u{d}\u{9}\u{1}\u{e9}";
        let rendered =
            "q\u{5c}\u{22}\u{5c}\u{5c}\u{5c}b\u{5c}f\u{5c}n\u{5c}r\u{5c}t\u{5c}u0001\u{e9}";
        let rendered_ascii =
            "q\u{5c}\u{22}\u{5c}\u{5c}\u{5c}b\u{5c}f\u{5c}n\u{5c}r\u{5c}t\u{5c}u0001\u{5c}u00e9";
        let value = json!({
            "b": [1, 2.0, specials, [], {}],
            "a": 1,
        });
        assert_eq!(
            dumps(&value, false, false, false, false),
            format!(
                "{{\u{22}b\u{22}: [1, 2.0, \u{22}{rendered}\u{22}, [], {{}}], \u{22}a\u{22}: 1}}"
            )
        );
        assert_eq!(
            dumps(&value, false, false, false, true),
            format!("{{\u{22}b\u{22}:[1,2.0,\u{22}{rendered}\u{22},[],{{}}],\u{22}a\u{22}:1}}")
        );
        assert_eq!(
            dumps(&value, false, true, false, false),
            format!(
                "{{\u{22}a\u{22}: 1, \u{22}b\u{22}: [1, 2.0, \u{22}{rendered}\u{22}, [], {{}}]}}"
            )
        );
        assert_eq!(
            dumps(&value, false, false, true, false),
            format!(
                "{{\u{22}b\u{22}: [1, 2.0, \u{22}{rendered_ascii}\u{22}, [], {{}}], \u{22}a\u{22}: 1}}"
            )
        );
    }

    #[test]
    fn dumps_indents_nested_containers_like_python() {
        let value = json!({"a": [1, 2]});
        assert_eq!(
            dumps(&value, true, false, false, false),
            "{\n  \"a\": [\n    1,\n    2\n  ]\n}"
        );
    }

    #[test]
    fn dumps_writes_null_and_booleans_as_json_literals() {
        let value = json!([null, true, false]);
        assert_eq!(
            dumps(&value, false, false, false, false),
            "[null, true, false]"
        );
    }
}
