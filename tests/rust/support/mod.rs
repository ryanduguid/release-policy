// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Fixtures shared by the integration tests: temporary Git checkouts and the
//! binary itself.
#![allow(dead_code)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A temporary directory under the resolved system temp directory, as
/// pytest's `tmp_path` is. Windows runners spell TEMP with an 8.3 short name
/// (`RUNNER~1`), which the archive builder's resolved-parent check refuses.
pub fn tempdir() -> tempfile::TempDir {
    tempfile::tempdir_in(release_policy::py::resolve(&std::env::temp_dir())).unwrap()
}

/// A temporary Git checkout with a fixed identity and LF line endings.
pub struct Repo {
    pub dir: tempfile::TempDir,
}

impl Repo {
    pub fn new() -> Self {
        Self::init(tempdir())
    }

    /// A checkout inside `parent`, so a test can watch its surroundings.
    pub fn new_in(parent: &Path) -> Self {
        Self::init(tempfile::tempdir_in(parent).unwrap())
    }

    fn init(dir: tempfile::TempDir) -> Self {
        let repo = Repo { dir };
        repo.git(&["init", "-q", "-b", "main"]);
        for (key, value) in [
            ("user.name", "Fixture"),
            ("user.email", "fixture@example.invalid"),
            ("core.autocrlf", "false"),
            ("commit.gpgsign", "false"),
            ("tag.gpgSign", "false"),
            ("maintenance.auto", "false"),
        ] {
            repo.git(&["config", key, value]);
        }
        repo
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.root().join(relative)
    }

    /// Run git and return its trimmed stdout; a failure panics.
    pub fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(self.root())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    pub fn write(&self, relative: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, contents).unwrap();
        path
    }

    /// Stage everything and commit; returns the new HEAD.
    pub fn commit(&self, message: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
        self.git(&["rev-parse", "HEAD"])
    }

    /// Record an index entry of the given mode without a matching object.
    pub fn set_mode(&self, relative: &str, mode: &str) {
        self.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("{mode},{},{relative}", "1".repeat(40)),
        ]);
    }
}

/// What one run of the binary printed, with Windows line endings folded.
pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Run `release-policy` with the given arguments in `cwd`.
pub fn cli(cwd: &Path, args: &[&str], stdin: &str) -> Output {
    cli_env(cwd, args, stdin, &[])
}

pub fn cli_env(cwd: &Path, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .args(args)
        .current_dir(cwd)
        // An exported GH would send a gate past the fake gh.
        .env_remove("GH")
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), stdin.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let text = |raw: Vec<u8>| String::from_utf8(raw).unwrap().replace("\r\n", "\n");
    Output {
        code: out.status.code().unwrap_or(-1),
        stdout: text(out.stdout),
        stderr: text(out.stderr),
    }
}

/// The test double installed as `gh` first on PATH: it answers each call from
/// `rules` (`{"args": [...], "stdout", "stderr", "code", "files"}`) and logs it.
pub struct FakeGh {
    dir: tempfile::TempDir,
}

impl FakeGh {
    pub fn new(rules: serde_json::Value) -> Self {
        Self::program("gh", rules)
    }

    /// The same double installed under another program name.
    pub fn program(program: &str, rules: serde_json::Value) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let name = format!("{program}{}", std::env::consts::EXE_SUFFIX);
        std::fs::create_dir(dir.path().join("bin")).unwrap();
        let path = dir.path().join("bin").join(name);
        std::fs::copy(env!("CARGO_BIN_EXE_fake-gh"), &path).unwrap();
        // `fs::copy` opens the destination for writing. Another test's fork
        // can inherit that descriptor and keep it until the child reaches
        // exec, and Linux then refuses the new file with ETXTBSY. Wait until
        // an exec succeeds so callers observe this double's status, not that race.
        #[cfg(unix)]
        wait_until_executable(&path);
        let fake = FakeGh { dir };
        fake.set_rules(rules);
        fake
    }

    /// The directory holding the installed double.
    pub fn bin(&self) -> PathBuf {
        self.dir.path().join("bin")
    }

    pub fn set_rules(&self, rules: serde_json::Value) {
        let log = self.dir.path().join("calls.log");
        let scenario = serde_json::json!({"rules": rules, "log": log});
        std::fs::write(self.dir.path().join("scenario.json"), scenario.to_string()).unwrap();
    }

    /// As `set_rules`, also logging each call's stdin for `calls_with_stdin`.
    pub fn set_rules_logging_stdin(&self, rules: serde_json::Value) {
        let log = self.dir.path().join("calls.log");
        let stdin_log = self.dir.path().join("stdin.log");
        let scenario = serde_json::json!({"rules": rules, "log": log, "stdin_log": stdin_log});
        std::fs::write(self.dir.path().join("scenario.json"), scenario.to_string()).unwrap();
    }

    /// Every call so far as `{"args": [...], "stdin": "..."}`.
    pub fn calls_with_stdin(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.dir.path().join("stdin.log"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// PATH, GH and scenario variables for a run that should reach this `gh`.
    pub fn env(&self) -> Vec<(String, String)> {
        let program = std::fs::read_dir(self.bin())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let path = std::env::join_paths(std::iter::once(self.dir.path().join("bin")).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .unwrap();
        vec![
            ("PATH".into(), path.to_string_lossy().into_owned()),
            ("GH".into(), program.to_string_lossy().into_owned()),
            (
                "FAKE_GH_SCENARIO".into(),
                self.dir
                    .path()
                    .join("scenario.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
        ]
    }

    /// Every call so far, as argument lists.
    pub fn calls(&self) -> Vec<Vec<String>> {
        std::fs::read_to_string(self.dir.path().join("calls.log"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    pub fn run(&self, cwd: &Path, args: &[&str], stdin: &str) -> Output {
        let env = self.env();
        let env = env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect::<Vec<_>>();
        cli_env(cwd, args, stdin, &env)
    }

    /// Run `body` with this process's PATH pointing at the fake `gh`.
    pub fn with_env<T>(&self, body: impl FnOnce() -> T) -> T {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved = self
            .env()
            .into_iter()
            .map(|(key, value)| {
                let old = std::env::var_os(&key);
                // SAFETY: the lock serialises this test target's environment changes.
                unsafe { std::env::set_var(&key, value) };
                (key, old)
            })
            .collect::<Vec<_>>();
        let result = body();
        for (key, old) in saved {
            // SAFETY: as above.
            unsafe {
                match old {
                    Some(value) => std::env::set_var(&key, value),
                    None => std::env::remove_var(&key),
                }
            }
        }
        result
    }
}

/// Run `git` with a fixed author and committer date and no system or global configuration.
pub fn dated_git(dir: &Path, args: &[&str]) -> String {
    const FIXED_DATE: &str = "2026-01-01T00:00:00+0000";
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_DATE", FIXED_DATE)
        .env("GIT_COMMITTER_DATE", FIXED_DATE)
        .env_remove("GIT_AUTHOR_NAME")
        .env_remove("GIT_AUTHOR_EMAIL")
        .env_remove("GIT_COMMITTER_NAME")
        .env_remove("GIT_COMMITTER_EMAIL")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

pub fn refused<T: std::fmt::Debug>(result: Result<T, String>, fragment: &str) {
    let error = result.unwrap_err();
    assert!(error.contains(fragment), "{error:?} lacks {fragment:?}");
}

/// Block until `path` can be executed.
///
/// The busy window is the gap between another test's fork and that child's
/// exec. One second is far longer than that gap; a later failure is reported
/// here instead of as a mismatched status string.
#[cfg(unix)]
fn wait_until_executable(path: &Path) {
    for _ in 0..1_000 {
        match Command::new(path).env_remove("FAKE_GH_SCENARIO").output() {
            Ok(_) => return,
            Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(error) => panic!("the fake executable did not start: {error}"),
        }
    }
    panic!("the fake executable stayed busy");
}

/// Run the integration test `test` again in a child process whose PATH names
/// only an empty directory, so `git` and `gh` cannot start. True in that
/// child, which runs the test's body; false in the parent once the child passed.
/// The child, not this process, loses PATH, so concurrent tests keep theirs.
pub fn rerun_without_programs(test: &str) -> bool {
    const CHILD: &str = "RELEASE_POLICY_TEST_WITHOUT_PROGRAMS";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let empty = tempdir();
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(CHILD, "1")
        .env("PATH", empty.path())
        .output()
        .unwrap();
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "{out:?}"
    );
    false
}

/// One fake `gh` answer.
pub fn rule(args: &[&str], stdout: &str, stderr: &str, code: i32) -> serde_json::Value {
    serde_json::json!({"args": args, "stdout": stdout, "stderr": stderr, "code": code})
}

/// True where the platform let us make a symbolic link; Windows needs a privilege.
pub fn symlink(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        if target.is_dir() {
            std::os::windows::fs::symlink_dir(target, link).is_ok()
        } else {
            std::os::windows::fs::symlink_file(target, link).is_ok()
        }
    }
}

pub(super) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let val = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((val >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((val >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((val >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(val & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub(super) fn source_blob(text: &str) -> Value {
    let raw = text.as_bytes();
    json!({
        "type": "file",
        "encoding": "base64",
        "size": raw.len(),
        "content": encode_base64(raw)
    })
}

pub(super) fn clean_result() -> Value {
    json!({
        "key_issues_to_review": [],
        "security_concerns": "No",
        "merge_recommendation": "safe_to_merge",
        "risk_level": "low"
    })
}

pub(super) fn find_python() -> String {
    let candidates: &[&str] = if cfg!(windows) {
        &["python", "python3"]
    } else {
        &["python3", "python"]
    };
    for prog in candidates {
        if let Ok(out) = Command::new(prog).arg("--version").output()
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).starts_with("Python 3.")
        {
            return (*prog).to_owned();
        }
    }
    panic!("Python 3 interpreter not found on PATH");
}
