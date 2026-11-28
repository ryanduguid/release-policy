// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Python-compatible path resolution and the trusted directories release files must live in.

use super::*;

/// Resolve a path cleanly even when trailing components do not yet exist (`Path.resolve(strict=False)`).
pub fn resolve_path(path: &Path) -> PathBuf {
    resolve_with_depth(path, 0)
}

pub(super) fn resolve_with_depth(path: &Path, depth: u8) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut resolved = PathBuf::new();
    let mut unresolved_tail = false;
    for comp in abs.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => resolved.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(seg) => {
                resolved.push(seg);
                if unresolved_tail {
                    continue;
                }
                if let Ok(canon) = std::fs::canonicalize(&resolved) {
                    resolved = py::without_verbatim_prefix(canon);
                } else if depth < 40
                    && let Ok(target) = std::fs::read_link(&resolved)
                {
                    let base = resolved.parent().unwrap_or(&resolved);
                    let next = if target.is_absolute() {
                        target
                    } else {
                        base.join(target)
                    };
                    resolved = resolve_with_depth(&next, depth + 1);
                } else {
                    unresolved_tail = true;
                }
            }
        }
    }
    resolved
}

pub(super) fn path_equals(a: &Path, b: &Path) -> bool {
    py::path_normcase(a) == py::path_normcase(b)
}

pub(super) fn is_relative_to(path: &Path, base: &Path) -> bool {
    let path_str = py::path_normcase(path);
    let base_str = py::path_normcase(base);
    let p_norm = Path::new(&path_str);
    let b_norm = Path::new(&base_str);
    p_norm.starts_with(b_norm)
}

pub fn find_data_files(source: &Path, data_files: &str) -> Result<BTreeMap<String, PathBuf>> {
    let mut found = BTreeMap::new();
    let resolved_source = resolve_path(source);
    for (name, entry) in data_names(data_files)? {
        let mut path = source.to_path_buf();
        let mut expected = resolved_source.clone();
        for part in entry.split('/') {
            path.push(part);
            expected.push(part);
        }
        if !path_equals(&resolve_path(&path), &expected) || !path.is_file() {
            return Err(format!(
                "data file {entry} is not a regular file in {}",
                source.display()
            ));
        }
        found.insert(name, path);
    }
    Ok(found)
}

/// `tempfile.gettempdir()`'s candidate order: the environment, the platform's
/// usual folders, then the working directory.
pub(super) fn python_tempdir() -> PathBuf {
    let mut candidates: Vec<PathBuf> = ["TMPDIR", "TEMP", "TMP"]
        .into_iter()
        .filter_map(std::env::var_os)
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
        .collect();
    #[cfg(windows)]
    {
        candidates.extend(std::env::var_os("USERPROFILE").map(|home| {
            PathBuf::from(home)
                .join("AppData")
                .join("Local")
                .join("Temp")
        }));
        candidates
            .extend(std::env::var_os("SYSTEMROOT").map(|root| PathBuf::from(root).join("Temp")));
        candidates.extend([r"c:\temp", r"c:\tmp", r"\temp", r"\tmp"].map(PathBuf::from));
    }
    #[cfg(not(windows))]
    candidates.extend(["/tmp", "/var/tmp", "/usr/tmp"].map(PathBuf::from));
    candidates.extend(std::env::current_dir());
    candidates
        .into_iter()
        .find(|p| p.is_dir())
        .unwrap_or_default()
}

pub fn trusted_bases() -> Vec<PathBuf> {
    let mut bases = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        bases.push(resolve_path(&cwd));
    }
    bases.push(resolve_path(&python_tempdir()));
    for var in RUNNER_DIRECTORIES {
        if let Some(val) = std::env::var_os(var)
            && !val.is_empty()
        {
            bases.push(resolve_path(&PathBuf::from(val)));
        }
    }
    bases
}

pub fn confined_path(raw: &str) -> Result<PathBuf> {
    let py_path = PyPath::new(raw);
    let fs_path = py_path.fs();
    if symlink(&fs_path) {
        return Err(format!("{py_path} must not be a symbolic link"));
    }
    let resolved = resolve_path(&fs_path);
    for base in trusted_bases() {
        if is_relative_to(&resolved, &base) {
            return Ok(resolved);
        }
    }
    Err(format!(
        "{py_path} is outside the working, workspace and temporary directories"
    ))
}
