// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Shell-step tests for `.github/workflows/virustotal-release.yml`.
//!
//! Replaces `tests/test_virustotal_workflow.py`.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;
use std::process::Stdio;
use std::thread;
use std::time::Duration;
use std::time::Instant;

use regex::Regex;
use serde_json::json;
use tempfile::TempDir;

const MIB: u64 = 1_048_576;
const DIRECT: &str = "https://www.virustotal.com/api/v3/files";
const LARGE: &str = "https://www.virustotal.com/_ah/upload/fixture";
const BIGFILES: &str = "https://bigfiles.virustotal.com/upload/fixture";
const STEP_TIMEOUT: Duration = Duration::from_secs(15);

const STUBS: &str = r#"
if [[ $OSTYPE == msys* || $OSTYPE == cygwin* ]]; then
  jq() { MSYS2_ARG_CONV_EXCL='*' command jq --binary "$@"; }
fi
if [[ $OSTYPE == darwin* ]]; then
  stat() {
    if [[ ${1:-} == -c && ${2:-} == %s ]]; then
      shift 2
      command stat -f %z "$@"
    elif [[ ${1:-} == -c%s ]]; then
      shift 1
      command stat -f %z "$@"
    else
      command stat "$@"
    fi
  }
fi
sleep() { echo "sleep $1" >> calls; }
gh() {
  case "$*" in
    *--jq*) printf '%s\n' "$VISIBILITY" ;;
    *releases/tags/*) cat fixture.json ;;
    *"release download"*)
      echo download >> calls
      [[ -f payload ]] && cp payload assets/fixture ;;
    *"-X PATCH"*) echo annotate >> calls ;;
    *) return 1 ;;
  esac
}
curl() {
  local url= output= config= key_cfg= arg
  for arg in "$@"; do
    [[ $arg != *"$VT_API_KEY"* ]] || return 98
  done
  while (( $# )); do
    case "$1" in
      --output|-o) output=$2; shift 2 ;;
      --config)
        config=$2
        if [[ $config == *vt-upload.curl ]]; then
          url=$(sed -n 's/^url = "\(.*\)"$/\1/p' "$config")
        elif [[ $config == *vt.curl ]]; then
          key_cfg=$config
        fi
        shift 2 ;;
      https://*) url=$1; shift ;;
      *) shift ;;
    esac
  done
  [[ -n $key_cfg ]] && grep -Fxq "header = \"x-apikey: $VT_API_KEY\"" "$key_cfg" || return 99
  printf '%s\n' "$url" >> calls
  printf '%s\n' "$url" >> key-configs
  case "$url" in
    */upload_url) printf '%s' "$LOOKUP" > "$output" ;;
    *) [[ $REFUSE != yes ]] || return 22; printf '%s' "$ANALYSIS" > "$output" ;;
  esac
}
"#;

fn find_bash() -> Option<PathBuf> {
    if cfg!(windows)
        && let Ok(out) = Command::new("where").arg("git").output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            for parent in Path::new(line.trim()).ancestors().skip(1) {
                let candidate = parent.join("bin/bash.exe");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    Command::new("bash")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|_| PathBuf::from("bash"))
}

fn has_jq(bash: &Path) -> bool {
    Command::new(bash)
        .args(["-c", "command -v jq >/dev/null"])
        .status()
        .is_ok_and(|s| s.success())
}

fn step_script(name: &str) -> String {
    let text = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows/virustotal-release.yml"),
    )
    .expect("virustotal-release.yml")
    .replace("\r\n", "\n");
    let pat = format!(
        r"(?m)^      - name: {}\n(?:        .*\n)*?        run: \|\n((?:          .*\n|\n)*)",
        regex::escape(name)
    );
    let cap = Regex::new(&pat)
        .expect("valid step regex")
        .captures(&text)
        .unwrap_or_else(|| panic!("missing step {name}"));
    let mut out = String::new();
    for line in cap[1].lines() {
        out.push_str(line.strip_prefix("          ").unwrap_or(line));
        out.push('\n');
    }
    out
}

fn run_step(bash: &Path, root: &Path, name: &str, extra: &[(&str, &str)]) -> Output {
    let script = format!("{STUBS}{}", step_script(name));
    let mut cmd = Command::new(bash);
    cmd.args(["-c", &script])
        .current_dir(root)
        .env("RUNNER_TEMP", ".")
        .env("GITHUB_REPOSITORY", "example/fixture")
        .env("TAG", "v1")
        .env("VT_API_KEY", "a".repeat(64))
        .env("VISIBILITY", "public")
        .env("REFUSE", "no")
        .env("GITHUB_OUTPUT", "step-output")
        .env("LOOKUP", json!({"data": LARGE}).to_string())
        .env(
            "ANALYSIS",
            json!({"data": {"id": "fixture", "type": "analysis"}}).to_string(),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn bash");
    let mut stdout_pipe = child.stdout.take().expect("stdout pipe");
    let mut stderr_pipe = child.stderr.take().expect("stderr pipe");
    let out_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let err_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });
    let start = Instant::now();
    let status = loop {
        if let Some(done) = child.try_wait().expect("poll bash") {
            break done;
        }
        if start.elapsed() >= STEP_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("virustotal step {name:?} timed out after {STEP_TIMEOUT:?}");
        }
        thread::sleep(Duration::from_millis(25));
    };
    Output {
        status,
        stdout: out_reader.join().expect("stdout thread"),
        stderr: err_reader.join().expect("stderr thread"),
    }
}

fn read_calls(root: &Path) -> Vec<String> {
    fs::read_to_string(root.join("calls"))
        .expect("read calls log")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn make_asset(root: &Path, name: &str, size: u64) {
    let assets = root.join("assets");
    fs::create_dir_all(&assets).expect("assets dir");
    let file = fs::File::create(assets.join(name)).expect("create asset");
    file.set_len(size).expect("truncate asset");
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    use std::fmt::Write as _;
    let mut digest = String::with_capacity(64);
    for byte in sha2::Sha256::digest(data) {
        let _ = write!(digest, "{byte:02x}");
    }
    digest
}

fn assert_no_vt_temp_files(dir: &Path) {
    assert!(
        !dir.join("vt-upload.curl").exists(),
        "vt-upload.curl remained"
    );
    for entry in fs::read_dir(dir).expect("read temp dir") {
        let name = entry.expect("dir entry").file_name();
        let text = name.to_string_lossy();
        assert!(
            !text.starts_with("vt."),
            "stray VirusTotal temp file: {text}"
        );
    }
}

#[test]
fn boundary_and_large_file_share_one_request_budget() {
    let Some(bash) = find_bash().filter(|b| has_jq(b)) else {
        return;
    };
    let temp = TempDir::new().expect("tempdir");
    fs::write(temp.path().join("calls"), "").expect("init calls");
    make_asset(temp.path(), "a", 32 * MIB);
    make_asset(temp.path(), "b", 32 * MIB + 1);
    let lookup = json!({"data": LARGE.replace("https:", "http:")}).to_string();
    let res = run_step(
        &bash,
        temp.path(),
        "Upload each asset to VirusTotal",
        &[("LOOKUP", &lookup)],
    );
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(
        read_calls(temp.path()),
        vec![
            DIRECT,
            "sleep 16",
            &format!("{DIRECT}/upload_url"),
            "sleep 16",
            LARGE
        ]
    );
    assert_no_vt_temp_files(temp.path());
}

#[test]
fn large_file_upload_accepts_bigfiles_host() {
    let Some(bash) = find_bash().filter(|b| has_jq(b)) else {
        return;
    };
    let temp = TempDir::new().expect("tempdir");
    fs::write(temp.path().join("calls"), "").expect("init calls");
    make_asset(temp.path(), "a", 32 * MIB + 1);
    let big = json!({"data": BIGFILES}).to_string();
    let res = run_step(
        &bash,
        temp.path(),
        "Upload each asset to VirusTotal",
        &[("LOOKUP", &big)],
    );
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(
        read_calls(temp.path()),
        vec![&format!("{DIRECT}/upload_url"), "sleep 16", BIGFILES]
    );
    let key_configs: Vec<String> = fs::read_to_string(temp.path().join("key-configs"))
        .expect("read key-configs log")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        key_configs,
        vec![format!("{DIRECT}/upload_url"), BIGFILES.to_owned()]
    );
    assert_no_vt_temp_files(temp.path());
}

#[test]
fn upload_rejects_unexpected_destinations_and_refusals() {
    let Some(bash) = find_bash().filter(|b| has_jq(b)) else {
        return;
    };
    let temp = TempDir::new().expect("tempdir");
    make_asset(temp.path(), "a", 650_000_000);
    for dest in [
        "https://example.invalid/upload",
        "https://bigfiles.virustotal.com.example.invalid/upload",
        "https://other.virustotal.com/upload",
        "https://bigfiles.virustotal.com@example.invalid/upload",
    ] {
        fs::write(temp.path().join("calls"), "").expect("init calls");
        let lookup = json!({"data": dest}).to_string();
        let out = run_step(
            &bash,
            temp.path(),
            "Upload each asset to VirusTotal",
            &[("LOOKUP", &lookup)],
        );
        assert!(!out.status.success(), "{dest}");
        assert_eq!(
            read_calls(temp.path()),
            vec![format!("{DIRECT}/upload_url")]
        );
    }
    let temp2 = TempDir::new().expect("tempdir");
    fs::write(temp2.path().join("calls"), "").expect("init calls");
    make_asset(temp2.path(), "a", 2);
    assert!(
        !run_step(
            &bash,
            temp2.path(),
            "Upload each asset to VirusTotal",
            &[("REFUSE", "yes")]
        )
        .status
        .success()
    );
    assert!(
        !run_step(
            &bash,
            temp2.path(),
            "Upload each asset to VirusTotal",
            &[("ANALYSIS", r#"{"data":{"type":"analysis","id":""}}"#)]
        )
        .status
        .success()
    );
}

#[test]
fn download_enforces_visibility_draft_and_size_limits() {
    let Some(bash) = find_bash().filter(|b| has_jq(b)) else {
        return;
    };
    let temp = TempDir::new().expect("tempdir");
    let dl = "Download the release assets and check their digests";
    let dummy = format!("sha256:{}", "a".repeat(64));
    for (vis, draft, size) in [
        ("private", false, 1u64),
        ("internal", false, 1),
        ("public", true, 1),
        ("public", false, 650_000_001),
    ] {
        fs::write(temp.path().join("calls"), "").expect("init calls");
        let fix = json!({
            "draft": draft,
            "assets": [{"name": "fixture", "size": size, "digest": dummy}]
        });
        fs::write(temp.path().join("fixture.json"), fix.to_string()).expect("write fixture");
        let out = run_step(&bash, temp.path(), dl, &[("VISIBILITY", vis)]);
        assert!(!out.status.success());
        assert!(read_calls(temp.path()).is_empty());
    }
    fs::write(temp.path().join("calls"), "").expect("init calls");
    let max_fix = json!({
        "draft": false,
        "assets": [{"name": "fixture", "size": 650_000_000u64, "digest": dummy}]
    });
    fs::write(temp.path().join("fixture.json"), max_fix.to_string()).expect("write max fixture");
    let _ = run_step(&bash, temp.path(), dl, &[]);
    assert_eq!(read_calls(temp.path()), vec!["download"]);
}

#[test]
fn release_notes_replacement_enforces_manifest_binding() {
    let Some(bash) = find_bash().filter(|b| has_jq(b)) else {
        return;
    };
    let temp = TempDir::new().expect("tempdir");
    let dl = "Download the release assets and check their digests";
    fs::write(temp.path().join("calls"), "").expect("init calls");
    let payload = b"fixture";
    let digest = sha256_hex(payload);
    fs::write(temp.path().join("payload"), payload).expect("write payload");
    let prior = "Release notes\n<!-- virustotal:start -->\nold report\n<!-- virustotal:end -->\n";
    let mut fixture = json!({
        "id": 1, "draft": false, "body": prior,
        "assets": [{
            "name": "fixture",
            "size": payload.len(),
            "digest": format!("sha256:{digest}")
        }]
    });
    fs::write(temp.path().join("fixture.json"), fixture.to_string()).expect("write fixture");
    let prep = run_step(&bash, temp.path(), dl, &[]);
    assert!(
        prep.status.success(),
        "{}",
        String::from_utf8_lossy(&prep.stderr)
    );
    let output_txt = fs::read_to_string(temp.path().join("step-output")).expect("read step-output");
    let sig = output_txt
        .trim()
        .strip_prefix("manifest=")
        .expect("manifest output prefix")
        .to_owned();
    let replace = "Replace the VirusTotal section of the release notes";
    let res = run_step(&bash, temp.path(), replace, &[("SCANNED_MANIFEST", &sig)]);
    assert!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    let notes = fs::read_to_string(temp.path().join("notes.md")).expect("read notes.md");
    assert!(notes.contains(&format!("https://www.virustotal.com/gui/file/{digest}")));
    assert_eq!(notes.matches("<!-- virustotal:start -->").count(), 1);
    assert!(!notes.contains("old report"));
    assert!(notes.contains("Release notes"));

    fixture["assets"][0]["name"] = json!("replacement");
    fs::write(temp.path().join("fixture.json"), fixture.to_string()).expect("rewrite fixture");
    assert!(
        !run_step(&bash, temp.path(), replace, &[("SCANNED_MANIFEST", &sig)])
            .status
            .success()
    );
    assert_eq!(read_calls(temp.path()), vec!["download", "annotate"]);
}
