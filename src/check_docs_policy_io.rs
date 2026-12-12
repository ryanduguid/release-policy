// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Strict JSON loading and canonical repository path helpers for `check-docs-policy`.

use crate::Result;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

struct StrictJson(Value);

impl<'de> de::Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJson;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON without duplicate keys")
            }
            fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::Bool(v)))
            }
            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::from(v)))
            }
            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::from(v)))
            }
            fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::from(v)))
            }
            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::String(v.to_owned())))
            }
            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(StrictJson(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut vec = Vec::new();
                while let Some(StrictJson(elem)) = seq.next_element()? {
                    vec.push(elem);
                }
                Ok(StrictJson(Value::Array(vec)))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut obj = Map::new();
                while let Some((key, StrictJson(val))) = map.next_entry::<String, StrictJson>()? {
                    if obj.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate JSON key: {key}")));
                    }
                    obj.insert(key, val);
                }
                Ok(StrictJson(Value::Object(obj)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}

#[cfg(windows)]
fn strip_verbatim(path: PathBuf) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let wide: Vec<_> = path.as_os_str().encode_wide().collect();
    let prefix: Vec<_> = "\\\\?\\UNC\\".encode_utf16().collect();
    if wide.starts_with(&prefix) {
        let mut unc = OsString::from("\\\\");
        unc.push(OsString::from_wide(&wide[prefix.len()..]));
        return PathBuf::from(unc);
    }
    if wide.starts_with(&prefix[..4]) {
        return PathBuf::from(OsString::from_wide(&wide[4..]));
    }
    path
}

#[cfg(not(windows))]
fn strip_verbatim(path: PathBuf) -> PathBuf {
    path
}

pub(crate) fn io_err(e: std::io::Error) -> String {
    e.to_string()
}

pub(crate) fn canonical_path(path: &Path) -> Result<PathBuf> {
    resolve_path(path, 40)
}

fn resolve_path(path: &Path, links_left: u8) -> Result<PathBuf> {
    if path.try_exists().map_err(io_err)? {
        return fs::canonicalize(path).map(strip_verbatim).map_err(io_err);
    }
    // Anchor parents at the working directory even if the full path is absent.
    let path = std::env::current_dir().map_err(io_err)?.join(path);
    let mut base = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                base.pop();
            }
            Component::Normal(name) => {
                base.push(name);
                if base.try_exists().map_err(io_err)? {
                    base = strip_verbatim(fs::canonicalize(&base).map_err(io_err)?);
                } else if base.is_symlink() {
                    // A dangling link still changes the meaning of subsequent parents.
                    let target = fs::read_link(&base).map_err(io_err)?;
                    base.pop();
                    let remaining = links_left.checked_sub(1).ok_or("too many symbolic links")?;
                    base = resolve_path(&base.join(target), remaining)?;
                }
            }
            _ => base.push(part),
        }
    }
    Ok(base)
}

// A native unit without a Unicode scalar can match a wildcard, but never a
// literal U+FFFD. NUL cannot occur in a filename. Use it only for matching.
fn glob_component(name: &std::ffi::OsStr) -> String {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        char::decode_utf16(name.encode_wide())
            .map(|c| c.unwrap_or('\0'))
            .collect()
    }
    #[cfg(not(windows))]
    {
        let mut key = String::new();
        for chunk in name.as_encoded_bytes().utf8_chunks() {
            key.push_str(chunk.valid());
            key.extend(chunk.invalid().iter().map(|_| '\0'));
        }
        key
    }
}

pub(crate) fn glob_path(path: &Path, repo_root: &Path) -> Result<String> {
    let rel = path
        .strip_prefix(repo_root)
        .map_err(|_| format!("path escapes repository: {}", path.display()))?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| glob_component(c.as_os_str()))
        .collect();
    Ok(parts.join("/"))
}

pub(crate) fn to_posix_rel(path: &Path, repo_root: &Path) -> Result<String> {
    Ok(glob_path(path, repo_root)?.replace('\0', "\u{fffd}"))
}

pub(crate) fn reject_link(path: &Path) -> Result<()> {
    #[cfg(windows)]
    let linked = {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        path.symlink_metadata()
            .is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    };
    #[cfg(not(windows))]
    let linked = crate::common::symlink(path);
    if linked {
        return Err("documentation paths must not traverse symbolic links".into());
    }
    Ok(())
}

pub(crate) fn resolve_within_repo(
    repo_root: &Path,
    relative: impl AsRef<Path>,
    label: &str,
) -> Result<PathBuf> {
    let p = relative.as_ref();
    let rel_path = p.to_string_lossy();
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(format!("{label} must be a non-empty relative path"));
    }
    let mut current = repo_root.to_path_buf();
    for part in p.components() {
        match part {
            Component::CurDir => continue,
            Component::Normal(name) if !rel_path.starts_with('\\') => current.push(name),
            _ => return Err(format!("{label} must stay within repository: {rel_path}")),
        }
        reject_link(&current)?;
    }
    let candidate = canonical_path(&current)?;
    if !candidate.starts_with(repo_root) {
        return Err(format!("{label} must stay within repository: {rel_path}"));
    }
    Ok(candidate)
}

pub(crate) fn load_json_strict(path: &Path, missing_msg: &str, invalid_msg: &str) -> Result<Value> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(missing_msg.to_owned()),
        Err(e) => return Err(e.to_string()),
    };
    let parsed: StrictJson =
        serde_json::from_str(&text).map_err(|e| format!("{invalid_msg}: {e}"))?;
    Ok(parsed.0)
}

pub(crate) fn reject_unknown_keys(
    map: &Map<String, Value>,
    allowed: &[&str],
    label: &str,
) -> Result<()> {
    let mut unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        return Err(format!(
            "unknown field(s) in {label}: {}",
            unknown.join(", ")
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[test]
    fn reject_destination_when_repository_root_is_not_canonical() {
        let tmp = tempfile::tempdir().unwrap();
        let child = tmp.path().join("child");
        fs::create_dir(&child).unwrap();
        let root = child.join("..");
        assert_eq!(
            resolve_within_repo(&root, "docs", "docs_root").unwrap_err(),
            "docs_root must stay within repository: docs"
        );
    }

    #[test]
    #[cfg(unix)]
    fn dangling_links_have_a_resolution_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("link");
        std::os::unix::fs::symlink("missing", &path).unwrap();
        assert_eq!(
            resolve_path(&path, 0).unwrap_err(),
            "too many symbolic links"
        );
    }

    #[test]
    fn strict_json_and_path_helpers_cover_edge_cases() {
        let f = StrictJson::deserialize(
            serde::de::value::F64Deserializer::<serde::de::value::Error>::new(1.5),
        )
        .unwrap();
        assert_eq!(f.0, Value::from(1.5));
        let bad_de = serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(b"x");
        assert!(StrictJson::deserialize(bad_de).is_err());

        let tmp = tempfile::tempdir().unwrap();
        let root = canonical_path(tmp.path()).unwrap();
        assert_eq!(
            canonical_path(&root.join("a/b/../c")).unwrap(),
            root.join("a/c")
        );
        assert_eq!(
            canonical_path(Path::new("")).unwrap(),
            canonical_path(Path::new(".")).unwrap()
        );
        assert!(to_posix_rel(Path::new("/outside"), Path::new("/repo")).is_err());

        assert!(load_json_strict(tmp.path(), "missing", "invalid").is_err());

        #[cfg(windows)]
        {
            assert_eq!(
                strip_verbatim(PathBuf::from("\\\\?\\UNC\\srv\\share")),
                PathBuf::from("\\\\srv\\share")
            );
            assert_eq!(
                strip_verbatim(PathBuf::from("C:\\plain")),
                PathBuf::from("C:\\plain")
            );
        }
    }
}
