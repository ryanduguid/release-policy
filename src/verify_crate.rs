// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use serde::Deserialize;
use ureq::Agent;

use crate::{
    Result,
    common::{SEMVER, full},
};

const CRATES_IO: &str = "https://index.crates.io";
const MAX_INDEX_BYTES: u64 = 16 * 1024 * 1024;

pub struct CratesIndex {
    origin: String,
    agent: Agent,
}

impl CratesIndex {
    pub fn crates_io() -> Self {
        Self {
            origin: CRATES_IO.into(),
            agent: index_agent(true),
        }
    }

    pub fn verify(&self, name: &str, version: &str, checksum: &str) -> Result<String> {
        if !full(r"[A-Za-z0-9_-]{1,64}", name) {
            return Err("invalid crates.io package name".into());
        }
        if !full(SEMVER, version) {
            return Err("version must be canonical MAJOR.MINOR.PATCH".into());
        }
        if !full(r"[0-9A-Fa-f]{64}", checksum) {
            return Err("expected a 64-hex SHA-256 checksum".into());
        }

        let url = format!("{}/{}", self.origin, index_path(name));
        let index = self.read(&url)?;
        require_checksum(&index, name, version, checksum)?;
        Ok(format!(
            "Verified {name} {version} in the crates.io index\n"
        ))
    }

    fn read(&self, url: &str) -> Result<String> {
        let response = self
            .agent
            .get(url)
            .header("Cache-Control", "no-cache")
            .call()
            .map_err(|error| format!("could not read {url}: {error}"))?;
        if response.status().as_u16() != 200 {
            return Err(format!("{url} answered HTTP {}", response.status()));
        }
        let bytes = response
            .into_body()
            .into_with_config()
            .limit(MAX_INDEX_BYTES)
            .read_to_vec()
            .map_err(|error| format!("could not read {url}: {error}"))?;
        String::from_utf8(bytes).map_err(|_| format!("{url} did not return UTF-8"))
    }
}

fn index_agent(https_only: bool) -> Agent {
    Agent::config_builder()
        .https_only(https_only)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .new_agent()
}

// The Cargo sparse index uses paths based on the lower-case ASCII name.
fn index_path(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    match name.len() {
        1 | 2 => format!("{}/{name}", name.len()),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    }
}

#[derive(Deserialize)]
struct IndexEntry {
    name: String,
    #[serde(rename = "vers")]
    version: String,
    #[serde(rename = "cksum")]
    checksum: String,
    yanked: bool,
}

fn require_checksum(index: &str, name: &str, version: &str, checksum: &str) -> Result<()> {
    let mut matching = None;
    for line in index.lines() {
        if !line.starts_with('{') {
            return Err(format!(
                "invalid Cargo index for {name}: expected a JSON object"
            ));
        }
        let entry: IndexEntry = serde_json::from_str(line)
            .map_err(|error| format!("invalid Cargo index for {name}: {error}"))?;
        if entry.version == version && matching.replace(entry).is_some() {
            return Err(format!(
                "duplicate Cargo index entries for {name} {version}"
            ));
        }
    }
    let entry =
        matching.ok_or_else(|| format!("{name} {version} is absent from the Cargo index"))?;
    if entry.name != name {
        return Err(format!("Cargo index package name does not match {name}"));
    }
    if entry.yanked {
        return Err(format!("{name} {version} is yanked"));
    }
    if !entry.checksum.eq_ignore_ascii_case(checksum) {
        return Err(format!("Cargo index checksum differs for {name} {version}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::io::{BufRead, BufReader, ErrorKind, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Instant;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn entry() -> Value {
        json!({"name": "my-crate", "vers": "1.0.0", "cksum": DIGEST, "yanked": false})
    }

    #[test]
    fn cargo_uses_lower_case_paths_for_each_name_length() {
        for (name, path) in [
            ("X", "1/x"),
            ("AB", "2/ab"),
            ("mId", "3/m/mid"),
            ("My_Crate", "my/_c/my_crate"),
        ] {
            assert_eq!(index_path(name), path);
        }
    }

    #[test]
    fn validates_inputs_before_network_access() {
        let registry = CratesIndex::crates_io();
        assert_eq!(registry.origin, "https://index.crates.io");
        for (name, version, digest, expected) in [
            ("", "1.0.0", DIGEST, "package name"),
            ("a/b", "1.0.0", DIGEST, "package name"),
            ("name?other", "1.0.0", DIGEST, "package name"),
            ("mý", "1.0.0", DIGEST, "package name"),
            ("my-crate", "1.00.0", DIGEST, "canonical"),
            ("my-crate", "1.0.0-rc.1", DIGEST, "canonical"),
            ("my-crate", "1.0.0", "bad checksum", "SHA-256"),
        ] {
            assert!(
                registry
                    .verify(name, version, digest)
                    .unwrap_err()
                    .contains(expected)
            );
        }
    }

    #[test]
    fn reads_the_exact_entry_and_rejects_ambiguous_or_incorrect_data() {
        let chosen = entry();
        let mut other = chosen.clone();
        other["vers"] = json!("0.9.0");
        let history = format!("{other}\n{chosen}\n");
        require_checksum(&history, "my-crate", "1.0.0", &DIGEST.to_ascii_uppercase()).unwrap();

        let verify =
            |index: &str| require_checksum(index, "my-crate", "1.0.0", DIGEST).unwrap_err();
        assert!(verify(&other.to_string()).contains("absent"));
        assert!(verify(&format!("{chosen}\n{chosen}")).contains("duplicate"));
        assert!(verify("unauthoritative text").contains("invalid Cargo index"));
        assert!(verify("{}").contains("invalid Cargo index"));
        let positional_entry = json!(["my-crate", "1.0.0", DIGEST, false]);
        assert!(verify(&positional_entry.to_string()).contains("expected a JSON object"));
        for prefix in [" ", "\u{b}"] {
            assert!(verify(&format!("{prefix}{chosen}")).contains("expected a JSON object"));
        }
        let duplicate = chosen
            .to_string()
            .replace("\"yanked\":false", "\"yanked\":true,\"yanked\":false");
        assert!(verify(&duplicate).contains("duplicate field `yanked`"));
        for (field, value, expected) in [
            ("name", json!("other"), "package name"),
            ("yanked", json!(true), "is yanked"),
            ("yanked", Value::Null, "invalid Cargo index"),
            ("cksum", json!("f".repeat(64)), "checksum differs"),
            ("cksum", json!("bad"), "checksum differs"),
            ("cksum", Value::Null, "invalid Cargo index"),
        ] {
            let mut changed = chosen.clone();
            changed[field] = value;
            assert!(verify(&changed.to_string()).contains(expected));
        }
    }

    fn serve(status: &str, body: &[u8], size: usize) -> Result<String> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {size}\r\nLocation: /other\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        response.extend_from_slice(body);
        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let (mut stream, _) = loop {
                match listener.accept() {
                    Err(error)
                        if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5))
                    }
                    result => break result,
                }
            }
            .expect("the test client did not connect");
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "GET /my/-c/my-crate HTTP/1.1\r\n");
            while !line.trim().is_empty() {
                line.clear();
                reader.read_line(&mut line).unwrap();
            }
            stream.write_all(&response).unwrap();
        });
        let result = CratesIndex {
            origin,
            agent: index_agent(false),
        }
        .verify("my-crate", "1.0.0", DIGEST);
        server.join().unwrap();
        result
    }

    #[test]
    fn checks_registry_http_responses() {
        let correct = entry().to_string();
        assert_eq!(
            serve("200 OK", correct.as_bytes(), correct.len()).unwrap(),
            "Verified my-crate 1.0.0 in the crates.io index\n"
        );
        assert!(
            serve("404 Not Found", b"", 0)
                .unwrap_err()
                .contains("HTTP 404")
        );
        assert!(serve("302 Found", b"", 0).unwrap_err().contains("HTTP 302"));
        assert!(serve("200 OK", &[0xff], 1).unwrap_err().contains("UTF-8"));
        assert!(
            serve("200 OK", b"x", 10)
                .unwrap_err()
                .contains("could not read")
        );
    }

    #[test]
    fn crates_io_agent_refuses_cleartext_without_connecting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut registry = CratesIndex::crates_io();
        registry.origin = format!("http://{}", listener.local_addr().unwrap());
        assert!(registry.verify("my-crate", "1.0.0", DIGEST).is_err());
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }
}
