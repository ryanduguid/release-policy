// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Name the pin families a release-policy change moves, so consumers re-pin only those.
//!
//! Consumers pin a reusable workflow by commit. A family is that workflow and every file
//! it executes, found by following references from it: the workflows it calls, the
//! composite action it uses, and the scripts it names, directly or through the scripts it
//! sources and runs. A family whose files are identical at both commits keeps its pin, so an
//! attribution-only change moves the attribution pins and leaves every release caller alone,
//! and a change outside these families moves nothing. Comment lines are skipped, so a workflow
//! that only mentions another does not tie their pins together; a name in other prose, such
//! as a docstring, still counts, which errs towards one re-pin too many rather than one missed.

use crate::Result;
use crate::common::checked;
use crate::git_revision::resolve_commit;
use crate::py;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io::BufRead;
use std::io::BufReader;
use std::io::Write;
use std::path::Path;
use std::process::Child;
use std::process::ChildStdin;
use std::process::ChildStdout;
use std::process::Command;
use std::process::Stdio;

pub const FAMILIES: [(&str, &str); 8] = [
    ("release-python", ".github/workflows/release-python.yml"),
    ("release-archive", ".github/workflows/release-archive.yml"),
    ("release-binary", ".github/workflows/release-binary.yml"),
    ("release-skills", ".github/workflows/release-skills.yml"),
    ("verify-skills", ".github/workflows/verify-skills.yml"),
    ("attribution", ".github/workflows/attribution-policy.yml"),
    (
        "virustotal-release",
        ".github/workflows/virustotal-release.yml",
    ),
    ("docs-policy", ".github/workflows/docs-policy.yml"),
];

pub const USAGE: &str = "Usage: release-policy pin-families OLD_COMMIT NEW_COMMIT";

/// The git command runner, injected so tests can observe every call.
pub type Git<'a> = dyn FnMut(&[&str]) -> Result<String> + 'a;

/// The references one file's text makes, found with the script's patterns and
/// Python's `\w`, `\s` and `\b`: workflow paths, action paths, script names
/// and imported module names.
pub fn scan(text: &str) -> [Vec<String>; 4] {
    static PATTERNS: std::sync::LazyLock<[fancy_regex::Regex; 4]> =
        std::sync::LazyLock::new(|| {
            let w = &py::W[1..py::W.len() - 1];
            let s = &*py::S;
            let b = py::word_boundary();
            [
                format!(r"\.github/workflows/[{w}.-]+\.yml"),
                format!(r"\.github/actions/[{w}.-]+"),
                format!(r"{b}[{w}-]+\.(?:py|sh){b}"),
                format!(r"(?m)^{s}*(?:from|import){s}+([{w}]+){b}"),
            ]
            .map(|p| fancy_regex::Regex::new(&p).unwrap())
        });
    let found = |pattern: &fancy_regex::Regex, group: usize| {
        pattern
            .captures_iter(text)
            .filter_map(|c| c.ok().map(|c| c[group].to_owned()))
            .collect::<Vec<_>>()
    };
    [
        found(&PATTERNS[0], 0),
        found(&PATTERNS[1], 0),
        found(&PATTERNS[2], 0),
        found(&PATTERNS[3], 1),
    ]
}

/// Root-level requirements lockfiles referenced by a workflow or script.
fn scan_requirements(text: &str) -> Vec<String> {
    static PATTERN: std::sync::LazyLock<fancy_regex::Regex> = std::sync::LazyLock::new(|| {
        let w = &py::W[1..py::W.len() - 1];
        let b = py::word_boundary();
        fancy_regex::Regex::new(&format!(r"{b}requirements-[{w}.-]+\.txt{b}")).unwrap()
    });
    PATTERN
        .captures_iter(text)
        .filter_map(|c| c.ok().map(|c| c[0].to_owned()))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TreeEntry {
    mode: String,
    kind: String,
    oid: String,
}

struct Tree {
    entries: BTreeMap<String, TreeEntry>,
    scripts: BTreeMap<String, String>,
}

fn parse_tree(listing: &str) -> Result<Tree> {
    let mut entries = BTreeMap::new();
    for record in listing.split_terminator('\0') {
        let Some((meta, path)) = record.split_once('\t') else {
            return Err(format!("unexpected git ls-tree line: {record}"));
        };
        let mut parts = meta.split_ascii_whitespace();
        let (Some(mode), Some(kind), Some(oid), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!("unexpected git ls-tree metadata: {meta}"));
        };
        entries.insert(
            path.to_owned(),
            TreeEntry {
                mode: mode.to_owned(),
                kind: kind.to_owned(),
                oid: oid.to_owned(),
            },
        );
    }
    let scripts = entries
        .keys()
        .filter(|p| p.starts_with("scripts/"))
        .map(|p| {
            let name = p
                .rsplit('/')
                .next()
                .expect("scripts/ prefix contains slash");
            (name.to_owned(), p.clone())
        })
        .collect();
    Ok(Tree { entries, scripts })
}

fn list_tree(root: &Path, commit: &str) -> Result<Tree> {
    let out = checked(root, "git", &["ls-tree", "-r", "-z", commit])?;
    let listing = py::decode_utf8(&out.stdout).map_err(|e| e.to_string())?;
    parse_tree(&listing)
}

fn ensure_blob(entry: &TreeEntry, commit: &str, path: &str) -> Result<()> {
    if entry.kind != "blob" {
        return Err(format!(
            "expected blob for '{commit}:{path}', got {}",
            entry.kind
        ));
    }
    Ok(())
}

enum BatchError {
    Process(String),
    Content(String),
}

fn batch_exit_error(code: i32) -> String {
    format!("Command '['git', 'cat-file', '--batch']' returned non-zero exit status {code}.")
}

struct BatchChild {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<BufReader<ChildStdout>>,
}

impl BatchChild {
    fn finish(mut self) -> Result<()> {
        drop(self.stdin.take());
        drop(self.stdout.take());
        let mut child = self.child.take().expect("batch child active");
        let status = child.wait().map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(batch_exit_error(status.code().unwrap_or(1)));
        }
        Ok(())
    }
}

fn finish_process_error(proc: BatchChild, msg: String) -> Result<String> {
    proc.finish()?;
    Err(msg)
}

impl Drop for BatchChild {
    fn drop(&mut self) {
        drop(self.stdin.take());
        drop(self.stdout.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct BatchReader<'repo> {
    root: &'repo Path,
    proc: Option<BatchChild>,
    cache: BTreeMap<String, String>,
}

impl<'repo> BatchReader<'repo> {
    fn new(root: &'repo Path) -> Self {
        Self {
            root,
            proc: None,
            cache: BTreeMap::new(),
        }
    }

    fn read_blob(&mut self, entry: &TreeEntry, commit: &str, path: &str) -> Result<String> {
        ensure_blob(entry, commit, path)?;
        if let Some(text) = self.cache.get(&entry.oid) {
            return Ok(text.clone());
        }
        let proc = match &mut self.proc {
            Some(existing) => existing,
            None => self.proc.insert(spawn_batch(self.root)?),
        };
        match query_batch(proc, &entry.oid, commit, path) {
            Ok(text) => {
                self.cache.insert(entry.oid.clone(), text.clone());
                Ok(text)
            }
            Err(BatchError::Process(msg)) => {
                let proc = self.proc.take().expect("batch child active");
                finish_process_error(proc, msg)
            }
            Err(BatchError::Content(msg)) => {
                // Kill and reap immediately so an unread large blob cannot deadlock wait().
                drop(self.proc.take());
                Err(msg)
            }
        }
    }

    fn finish(mut self) -> Result<()> {
        if let Some(proc) = self.proc.take() {
            proc.finish()?;
        }
        Ok(())
    }
}

fn spawn_batch(root: &Path) -> Result<BatchChild> {
    let mut child = Command::new("git")
        .args(["cat-file", "--batch"])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| py::oserror_str(&e, "git", py::OsStyle::Native))?;
    let stdin = child.stdin.take().expect("git cat-file --batch stdin pipe");
    let stdout = child
        .stdout
        .take()
        .expect("git cat-file --batch stdout pipe");
    Ok(BatchChild {
        child: Some(child),
        stdin: Some(stdin),
        stdout: Some(BufReader::new(stdout)),
    })
}

fn write_batch_oid<W: Write>(writer: &mut W, oid: &str) -> std::result::Result<(), BatchError> {
    writeln!(writer, "{oid}")
        .and_then(|()| writer.flush())
        .map_err(|e| BatchError::Process(e.to_string()))
}

fn query_batch(
    proc: &mut BatchChild,
    oid: &str,
    commit: &str,
    path: &str,
) -> std::result::Result<String, BatchError> {
    let stdin = proc
        .stdin
        .as_mut()
        .expect("git cat-file --batch stdin open while active");
    write_batch_oid(stdin, oid)?;
    let stdout = proc
        .stdout
        .as_mut()
        .expect("git cat-file --batch stdout open while active");
    read_batch_blob(stdout, oid, commit, path)
}

fn parse_batch_header(
    line: &str,
    expected_oid: &str,
    commit: &str,
    path: &str,
) -> std::result::Result<u64, BatchError> {
    let Some((oid, rest)) = line.split_once(' ') else {
        return Err(BatchError::Content(format!(
            "unexpected git cat-file header for '{commit}:{path}': {line}"
        )));
    };
    if oid != expected_oid {
        return Err(BatchError::Content(format!(
            "unexpected git cat-file object for '{commit}:{path}': expected {expected_oid}, got {oid}"
        )));
    }
    if rest == "missing" {
        return Err(BatchError::Content(format!(
            "missing git object {oid} for '{commit}:{path}'"
        )));
    }
    let parts: Vec<&str> = rest.split_ascii_whitespace().collect();
    let [kind, size_str] = parts.as_slice() else {
        return Err(BatchError::Content(format!(
            "unexpected git cat-file header for '{commit}:{path}': {line}"
        )));
    };
    if *kind != "blob" {
        return Err(BatchError::Content(format!(
            "expected blob for '{commit}:{path}', got {kind}"
        )));
    }
    size_str
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| size_str.parse::<u64>().ok())
        .flatten()
        .ok_or_else(|| {
            BatchError::Content(format!(
                "invalid git cat-file size for '{commit}:{path}': {size_str}"
            ))
        })
}

fn read_batch_blob<R: BufRead>(
    reader: &mut R,
    expected_oid: &str,
    commit: &str,
    path: &str,
) -> std::result::Result<String, BatchError> {
    let mut header_bytes = Vec::new();
    let n = reader
        .read_until(b'\n', &mut header_bytes)
        .map_err(|e| BatchError::Process(e.to_string()))?;
    if n == 0 {
        return Err(BatchError::Process(format!(
            "git cat-file --batch ended before '{commit}:{path}'"
        )));
    }
    let header = std::str::from_utf8(&header_bytes).map_err(|e| {
        BatchError::Content(format!(
            "invalid UTF-8 in git cat-file header for '{commit}:{path}': {e}"
        ))
    })?;
    let line = header.trim_end_matches(['\r', '\n']);
    let size = parse_batch_header(line, expected_oid, commit, path)?;
    let mut raw = Vec::new();
    let read = {
        let mut limited = std::io::Read::take(&mut *reader, size);
        std::io::Read::read_to_end(&mut limited, &mut raw)
    }
    .map_err(|e| BatchError::Process(e.to_string()))?;
    if (read as u64) != size {
        return Err(BatchError::Process(format!(
            "git cat-file --batch ended before '{commit}:{path}'"
        )));
    }
    let mut trailing = [0u8; 1];
    reader
        .read_exact(&mut trailing)
        .map_err(|e| BatchError::Process(e.to_string()))?;
    if trailing != *b"\n" {
        return Err(BatchError::Content(format!(
            "missing newline after git cat-file blob for '{commit}:{path}'"
        )));
    }
    let decoded = py::decode_utf8(&raw).map_err(|e| BatchError::Content(e.to_string()))?;
    Ok(py::universal_newlines(&decoded))
}

fn inputs_from_tree(
    entry: &str,
    commit: &str,
    tree: &Tree,
    read_blob: &mut dyn FnMut(&TreeEntry, &str, &str) -> Result<String>,
) -> Result<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    let mut queue = vec![entry.to_owned()];
    while let Some(path) = queue.pop() {
        let Some(meta) = tree.entries.get(&path) else {
            continue;
        };
        if !found.insert(path.clone()) {
            continue;
        }
        let raw = read_blob(meta, commit, &path)?;
        let text = py::splitlines(&raw)
            .into_iter()
            .filter(|line| !line.trim_start_matches(py::is_space).starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        let [workflows, actions, names, imports] = scan(&text);
        queue.extend(workflows);
        for action in actions {
            let prefix = format!("{action}/");
            queue.extend(
                tree.entries
                    .keys()
                    .filter(|p| p.starts_with(&prefix))
                    .cloned(),
            );
        }
        for name in names {
            if let Some(script) = tree.scripts.get(&name) {
                queue.push(script.clone());
            }
        }
        for req in scan_requirements(&text) {
            if tree.entries.contains_key(&req) {
                queue.push(req);
            }
        }
        if path.ends_with(".py") {
            for module in imports {
                if let Some(script) = tree.scripts.get(&format!("{module}.py")) {
                    queue.push(script.clone());
                }
            }
        }
    }
    Ok(found)
}

fn diff_families(
    old: &str,
    new: &str,
    old_tree: &Tree,
    new_tree: &Tree,
    read_blob: &mut dyn FnMut(&TreeEntry, &str, &str) -> Result<String>,
) -> Result<Vec<(String, Vec<String>)>> {
    let mut result = Vec::with_capacity(FAMILIES.len());
    for (family, entry) in FAMILIES {
        let mut paths = inputs_from_tree(entry, old, old_tree, read_blob)?;
        if old != new {
            paths.extend(inputs_from_tree(entry, new, new_tree, read_blob)?);
        }
        let changed = if old == new {
            Vec::new()
        } else {
            paths
                .into_iter()
                .filter(|path| old_tree.entries.get(path) != new_tree.entries.get(path))
                .collect()
        };
        result.push((family.to_owned(), changed));
    }
    Ok(result)
}

/// Every file the family rooted at `entry` executes at `commit`.
pub fn inputs(entry: &str, commit: &str, root: &Path) -> Result<BTreeSet<String>> {
    let commit = resolve_commit(root, commit)?;
    let tree = list_tree(root, &commit)?;
    let mut reader = BatchReader::new(root);
    let found = inputs_from_tree(entry, &commit, &tree, &mut |meta, c, p| {
        reader.read_blob(meta, c, p)
    })?;
    reader.finish()?;
    Ok(found)
}

/// For each family, the files it executes that differ between the 2 commits.
pub fn changed(old: &str, new: &str, root: &Path) -> Result<Vec<(String, Vec<String>)>> {
    let old = resolve_commit(root, old)?;
    let new = resolve_commit(root, new)?;
    let old_tree = list_tree(root, &old)?;
    let new_tree = if old == new {
        None
    } else {
        Some(list_tree(root, &new)?)
    };
    let mut reader = BatchReader::new(root);
    let result = diff_families(
        &old,
        &new,
        &old_tree,
        new_tree.as_ref().unwrap_or(&old_tree),
        &mut |meta, c, p| reader.read_blob(meta, c, p),
    )?;
    reader.finish()?;
    Ok(result)
}

/// `changed`, with the git runner supplied.
pub fn changed_with(
    old: &str,
    new: &str,
    root: &Path,
    git: &mut Git,
) -> Result<Vec<(String, Vec<String>)>> {
    let old = resolve_commit(root, old)?;
    let new = resolve_commit(root, new)?;
    let old_tree = parse_tree(&git(&["ls-tree", "-r", "-z", &old])?)?;
    let new_tree = if old == new {
        None
    } else {
        Some(parse_tree(&git(&["ls-tree", "-r", "-z", &new])?)?)
    };
    let mut cache: BTreeMap<String, String> = BTreeMap::new();
    diff_families(
        &old,
        &new,
        &old_tree,
        new_tree.as_ref().unwrap_or(&old_tree),
        &mut |meta, commit, path| {
            ensure_blob(meta, commit, path)?;
            if let Some(text) = cache.get(&meta.oid) {
                return Ok(text.clone());
            }
            let text = git(&["show", &format!("{commit}:{path}")])?;
            cache.insert(meta.oid.clone(), text.clone());
            Ok(text)
        },
    )
}

/// One verdict line per family.
pub fn report(families: &[(String, Vec<String>)]) -> String {
    families
        .iter()
        .map(|(family, paths)| {
            if paths.is_empty() {
                format!("{family}: keep the pin\n")
            } else {
                format!("{family}: re-pin ({})\n", paths.join(", "))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::io::Cursor;
    use std::io::Read;

    fn batch_err(res: std::result::Result<String, BatchError>) -> String {
        match res.expect_err("expected batch error") {
            BatchError::Process(msg) | BatchError::Content(msg) => msg,
        }
    }

    fn blob_entry(oid: &str) -> TreeEntry {
        TreeEntry {
            mode: "100644".to_owned(),
            kind: "blob".to_owned(),
            oid: oid.to_owned(),
        }
    }

    struct FailingIo {
        fail_write: bool,
        header_once: Option<Cursor<&'static [u8]>>,
    }

    impl Read for FailingIo {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if let Some(mut header) = self.header_once.take() {
                return header.read(buf);
            }
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "read failed"))
        }
    }

    impl Write for FailingIo {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_write {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "write failed"));
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush failed"))
        }
    }

    #[test]
    fn parse_tree_extracts_entries_and_scripts() {
        let tree = parse_tree(
            "100644 blob aaa\t.github/workflows/a.yml\x00100755 blob bbb\tscripts/run.sh\0\
             100644 blob ccc\tscripts/a b\tc.py\0",
        )
        .expect("valid NUL-delimited ls-tree output");
        assert_eq!(tree.entries.len(), 3);
        assert_eq!(tree.entries["scripts/run.sh"].mode, "100755");
        assert_eq!(tree.entries["scripts/run.sh"].oid, "bbb");
        assert_eq!(tree.scripts["run.sh"], "scripts/run.sh");
        assert_eq!(tree.scripts["a b\tc.py"], "scripts/a b\tc.py");
        assert!(parse_tree("").expect("empty tree").entries.is_empty());
        assert!(parse_tree("no-tab-here\0").is_err());
        assert!(parse_tree("100644 blob\tscripts/run.sh\0").is_err());
    }

    #[test]
    fn read_batch_blob_parses_valid_streams() {
        let mut ok = Cursor::new(b"abc blob 6\r\na\r\nb\nc\n");
        assert_eq!(
            read_batch_blob(&mut ok, "abc", "c", "p").ok().as_deref(),
            Some("a\nb\nc")
        );

        let mut empty = Cursor::new(b"abc blob 0\n\n");
        assert_eq!(
            read_batch_blob(&mut empty, "abc", "c", "p").ok().as_deref(),
            Some("")
        );

        let mut with_nul = Cursor::new(&b"abc blob 3\na\0b\n"[..]);
        assert_eq!(
            read_batch_blob(&mut with_nul, "abc", "c", "p")
                .ok()
                .as_deref(),
            Some("a\0b")
        );
    }

    #[test]
    fn read_batch_blob_rejects_malformed_headers() {
        let mut eof = Cursor::new(b"");
        assert!(batch_err(read_batch_blob(&mut eof, "abc", "c", "p")).contains("ended before"));

        let mut missing = Cursor::new(b"deadbeef missing\n");
        assert!(
            batch_err(read_batch_blob(&mut missing, "deadbeef", "c", "p"))
                .contains("missing git object deadbeef")
        );

        let mut bad_header = Cursor::new(b"onlyone\n");
        assert!(
            batch_err(read_batch_blob(&mut bad_header, "abc", "c", "p"))
                .contains("unexpected git cat-file header")
        );

        let mut bad_fields = Cursor::new(b"abc blob 0 extra\n");
        assert!(
            batch_err(read_batch_blob(&mut bad_fields, "abc", "c", "p"))
                .contains("unexpected git cat-file header")
        );

        let mut bad_header_utf8 = Cursor::new(&b"abc \xff 0\n"[..]);
        assert!(matches!(
            read_batch_blob(&mut bad_header_utf8, "abc", "c", "p"),
            Err(BatchError::Content(msg)) if msg.contains("invalid UTF-8 in git cat-file header")
        ));

        let mut wrong_oid = Cursor::new(b"zzz blob 0\n\n");
        assert!(
            batch_err(read_batch_blob(&mut wrong_oid, "abc", "c", "p"))
                .contains("expected abc, got zzz")
        );

        let mut desync_missing = Cursor::new(b"otheroid missing\n");
        assert!(
            batch_err(read_batch_blob(&mut desync_missing, "abc", "c", "p"))
                .contains("expected abc, got otheroid")
        );

        let mut non_blob = Cursor::new(b"abc commit 0\n\n");
        assert!(batch_err(read_batch_blob(&mut non_blob, "abc", "c", "p")).contains("got commit"));
    }

    #[test]
    fn read_batch_blob_rejects_bad_sizes_and_payloads() {
        let mut bad_size = Cursor::new(b"abc blob nope\n");
        assert!(
            batch_err(read_batch_blob(&mut bad_size, "abc", "c", "p"))
                .contains("invalid git cat-file size")
        );

        let mut plus_size = Cursor::new(b"abc blob +5\n");
        assert!(
            batch_err(read_batch_blob(&mut plus_size, "abc", "c", "p"))
                .contains("invalid git cat-file size")
        );

        let mut huge_size = Cursor::new(b"abc blob 999999999999999\nhi");
        assert!(matches!(
            read_batch_blob(&mut huge_size, "abc", "c", "p"),
            Err(BatchError::Process(msg)) if msg.contains("ended before")
        ));

        let mut short_body = Cursor::new(b"abc blob 5\nhi");
        assert!(matches!(
            read_batch_blob(&mut short_body, "abc", "c", "p"),
            Err(BatchError::Process(_))
        ));

        let mut short_nl = Cursor::new(b"abc blob 2\nhi");
        assert!(matches!(
            read_batch_blob(&mut short_nl, "abc", "c", "p"),
            Err(BatchError::Process(_))
        ));

        let mut no_nl = Cursor::new(b"abc blob 2\nhix");
        assert!(
            batch_err(read_batch_blob(&mut no_nl, "abc", "c", "p")).contains("missing newline")
        );

        let mut bad_utf8 = Cursor::new(&b"abc blob 2\n\xff\xfe\n"[..]);
        assert!(matches!(
            read_batch_blob(&mut bad_utf8, "abc", "c", "p"),
            Err(BatchError::Content(_))
        ));
    }

    #[test]
    fn batch_io_and_process_failures_preserve_context() {
        let mut failing = BufReader::new(FailingIo {
            fail_write: true,
            header_once: None,
        });
        assert!(batch_err(read_batch_blob(&mut failing, "abc", "c", "p")).contains("read failed"));
        let mut failing_body = BufReader::new(FailingIo {
            fail_write: true,
            header_once: Some(Cursor::new(b"abc blob 2\n")),
        });
        assert!(
            batch_err(read_batch_blob(&mut failing_body, "abc", "c", "p")).contains("read failed")
        );
        assert!(matches!(
            write_batch_oid(&mut FailingIo { fail_write: true, header_once: None }, "abc"),
            Err(BatchError::Process(msg)) if msg.contains("write failed")
        ));
        assert!(matches!(
            write_batch_oid(&mut FailingIo { fail_write: false, header_once: None }, "abc"),
            Err(BatchError::Process(msg)) if msg.contains("flush failed")
        ));
        let clean_child = spawn_batch(Path::new(env!("CARGO_MANIFEST_DIR"))).expect("spawn batch");
        assert_eq!(
            finish_process_error(clean_child, "truncated".to_owned()),
            Err("truncated".to_owned())
        );

        let mut reader = BatchReader::new(Path::new("."));
        let commit_entry = TreeEntry {
            mode: "160000".to_owned(),
            kind: "commit".to_owned(),
            oid: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        };
        assert!(
            reader
                .read_blob(&commit_entry, "HEAD", "sub")
                .expect_err("non-blob entry rejected")
                .contains("got commit")
        );
        reader.finish().expect("idle reader finishes cleanly");

        let non_git = tempfile::tempdir().expect("temp dir");
        let mut non_git_reader = BatchReader::new(non_git.path());
        let err = non_git_reader
            .read_blob(
                &blob_entry("0123456789abcdef0123456789abcdef01234567"),
                "HEAD",
                "a.yml",
            )
            .expect_err("non-git dir fails");
        assert!(
            err.contains("Command '['git', 'cat-file', '--batch']' returned non-zero exit status"),
            "unexpected error: {err}"
        );

        let missing_dir = non_git.path().join("does-not-exist");
        let mut missing_reader = BatchReader::new(&missing_dir);
        assert!(
            missing_reader
                .read_blob(
                    &blob_entry("0123456789abcdef0123456789abcdef01234567"),
                    "HEAD",
                    "a.yml",
                )
                .is_err()
        );
    }
}
