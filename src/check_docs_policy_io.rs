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
    let s = path.to_string_lossy();
    if let Some(unc) = s.strip_prefix("\\\\?\\UNC\\") {
        return PathBuf::from(format!("\\\\{unc}"));
    }
    if let Some(rest) = s.strip_prefix("\\\\?\\") {
        return PathBuf::from(rest);
    }
    path
}

#[cfg(not(windows))]
fn strip_verbatim(path: PathBuf) -> PathBuf {
    path
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn io_err(e: std::io::Error) -> String {
    e.to_string()
}

pub(crate) fn canonical_path(path: &Path) -> Result<PathBuf> {
    let mut existing = path.to_path_buf();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let _ = existing.pop();
    }
    let mut base = if existing.exists() {
        strip_verbatim(fs::canonicalize(&existing).map_err(|e| e.to_string())?)
    } else {
        existing
    };
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    Ok(normalize_lexical(&base))
}

pub(crate) fn to_posix_rel(path: &Path, repo_root: &Path) -> Result<String> {
    let rel = path
        .strip_prefix(repo_root)
        .map_err(|_| format!("path escapes repository: {}", path.display()))?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Ok(parts.join("/"))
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
    rel_path: &str,
    label: &str,
) -> Result<PathBuf> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(format!("{label} must be a non-empty relative path"));
    }
    let p = Path::new(rel_path);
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
    fn strict_json_and_path_helpers_cover_edge_cases() {
        let f = StrictJson::deserialize(
            serde::de::value::F64Deserializer::<serde::de::value::Error>::new(1.5),
        )
        .unwrap();
        assert_eq!(f.0, Value::from(1.5));
        let bad_de = serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(b"x");
        assert!(StrictJson::deserialize(bad_de).is_err());

        assert_eq!(
            normalize_lexical(Path::new("./a/b/../c")),
            PathBuf::from("a/c")
        );
        assert_eq!(canonical_path(Path::new("")).unwrap(), PathBuf::new());
        assert!(to_posix_rel(Path::new("/outside"), Path::new("/repo")).is_err());

        let tmp = tempfile::tempdir().unwrap();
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
