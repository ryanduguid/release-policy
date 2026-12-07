// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! A stand-in `gh` for differential and integration tests.
//!
//! `FAKE_GH_SCENARIO` names a JSON file `{"rules": [...], "log": "path"}`.
//! Each call's arguments are normalised (a `release download --dir` target
//! becomes `<dir>`, an `attestation verify` subject becomes its file name),
//! appended to the log as one JSON line and answered by the first rule whose
//! `args` equal them: `stdout`, `stderr` and `code`, and for a download the
//! `files` it writes into the target directory. An unmatched call exits 99.
//! A `stdin_log` path also gets `{"args": [...], "stdin": "..."}` per call.
use serde_json::Value;
use std::io::Write;
use std::path::Path;

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut target = None;
    if args.starts_with(&["release".into(), "download".into()])
        && let Some(i) = args.iter().position(|a| a == "--dir")
        && let Some(dir) = args.get_mut(i + 1)
    {
        target = Some(std::mem::replace(dir, "<dir>".into()));
    }
    if args.starts_with(&["attestation".into(), "verify".into()]) && args.len() > 2 {
        let name = Path::new(&args[2])
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        args[2] = name;
    }
    let mut input_payload: Option<String> = None;
    if args.first().map(String::as_str) == Some("api")
        && let Some(i) = args.iter().position(|a| a == "--input")
        && let Some(path) = args.get_mut(i + 1)
        && Path::new(path).file_name().and_then(|n| n.to_str()) == Some("create-release.json")
    {
        if let Ok(raw) = std::fs::read(&*path) {
            input_payload = Some(String::from_utf8_lossy(&raw).into_owned());
        }
        *path = "<create-release.json>".into();
    }
    let scenario: Value = std::env::var("FAKE_GH_SCENARIO")
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or(Value::Null);
    if let Some(log) = scenario["log"].as_str() {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .expect("the fake gh log");
        writeln!(file, "{}", serde_json::to_string(&args).unwrap()).unwrap();
    }
    // `stdin_log`, when set, also records each call's arguments with its stdin.
    if let Some(log) = scenario["stdin_log"].as_str() {
        let mut stdin = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut stdin).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .expect("the fake gh stdin log");
        let call = serde_json::json!({"args": args, "stdin": stdin});
        writeln!(file, "{call}").unwrap();
    }
    if let Some(log) = scenario["input_log"].as_str()
        && let Some(body) = &input_payload
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .expect("the fake gh input log");
        let entry = serde_json::json!({"args": args, "body": body});
        writeln!(file, "{entry}").unwrap();
    }
    let rules = scenario["rules"].as_array().cloned().unwrap_or_default();
    let found = rules.iter().position(|r| {
        r["args"].as_array().is_some_and(|a| {
            a.iter()
                .map(|v| v.as_str())
                .eq(args.iter().map(|s| Some(s.as_str())))
        })
    });
    let Some(index) = found else {
        eprintln!("fake gh: no rule for {args:?}");
        std::process::exit(99);
    };
    // A rule with a `sequence` answers its nth call with the nth entry, then
    // repeats the last; the counts live beside the log.
    let mut rule = rules[index].clone();
    if let (Some(sequence), Some(log)) = (
        rule["sequence"].as_array().cloned(),
        scenario["log"].as_str(),
    ) {
        let state = format!("{log}.state.json");
        let mut counts: Value = std::fs::read(&state)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_else(|| serde_json::json!({}));
        let count = counts[index.to_string()].as_u64().unwrap_or(0) as usize;
        counts[index.to_string()] = (count + 1).into();
        std::fs::write(&state, serde_json::to_vec(&counts).unwrap()).unwrap();
        rule = sequence[count.min(sequence.len() - 1)].clone();
    }
    let rule = &rule;
    if let (Some(dir), Some(files)) = (&target, rule["files"].as_object()) {
        for (name, content) in files {
            std::fs::write(Path::new(dir).join(name), content.as_str().unwrap_or("")).unwrap();
        }
    }
    // `stdout_bytes` gives output that is not UTF-8.
    let stdout: Vec<u8> = match rule["stdout_bytes"].as_array() {
        Some(bytes) => bytes.iter().map(|b| b.as_u64().unwrap() as u8).collect(),
        None => rule["stdout"].as_str().unwrap_or("").as_bytes().to_vec(),
    };
    std::io::stdout().write_all(&stdout).unwrap();
    std::io::stderr()
        .write_all(rule["stderr"].as_str().unwrap_or("").as_bytes())
        .unwrap();
    std::process::exit(rule["code"].as_i64().unwrap_or(0) as i32);
}
