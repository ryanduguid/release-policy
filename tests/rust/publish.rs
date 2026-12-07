// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! CLI and integration tests for `publish-archives`,
//! `publish-binaries` and `publish-python`.
mod support;

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use support::FakeGh;

const VERSION: &str = "X-GitHub-Api-Version: 2026-03-10";
const REPO: &str = "example/fixture";
const SHA1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHA3: &str = "cccccccccccccccccccccccccccccccccccccccc";
const TAG: &str = "v1.2.3";
const WORKFLOW_REF: &str = "example/fixture/.github/workflows/release.yml@refs/tags/v1.2.3";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Archives,
    Binaries,
    Python,
}

impl Family {
    fn command(self) -> &'static str {
        match self {
            Self::Archives => "publish-archives",
            Self::Binaries => "publish-binaries",
            Self::Python => "publish-python",
        }
    }

    fn workflow(self) -> &'static str {
        match self {
            Self::Archives => "publish-archives",
            Self::Binaries => "release-binary",
            Self::Python => "release-python",
        }
    }

    fn asset_names(self) -> &'static [&'static str] {
        match self {
            Self::Archives => &[
                "example-1.2.3.zip",
                "example-1.2.3.tar.gz",
                "example-1.2.3.spdx.json",
                "SHA256SUMS",
                "example-1.2.3.intoto.jsonl",
                "example-1.2.3-example-skill.zip",
                "example-1.2.3-skills.bundle.zip",
            ],
            Self::Binaries => &[
                "example-1.2.3.zip",
                "example-1.2.3.tar.gz",
                "example-1.2.3.spdx.json",
                "example-1.2.3-x86_64-unknown-linux-musl.tar.gz",
                "example-1.2.3-x86_64-unknown-linux-musl.spdx.json",
                "example-1.2.3-aarch64-unknown-linux-musl.tar.gz",
                "example-1.2.3-aarch64-unknown-linux-musl.spdx.json",
                "example-1.2.3-x86_64-apple-darwin.tar.gz",
                "example-1.2.3-x86_64-apple-darwin.spdx.json",
                "example-1.2.3-aarch64-apple-darwin.tar.gz",
                "example-1.2.3-aarch64-apple-darwin.spdx.json",
                "example-1.2.3-x86_64-pc-windows-msvc.zip",
                "example-1.2.3-x86_64-pc-windows-msvc.spdx.json",
                "example-1.2.3-aarch64-pc-windows-msvc.zip",
                "example-1.2.3-aarch64-pc-windows-msvc.spdx.json",
                "SHA256SUMS",
                "example-1.2.3.intoto.jsonl",
            ],
            Self::Python => &[
                "example-1.2.3-py3-none-any.whl",
                "example-1.2.3.tar.gz",
                "example-1.2.3.spdx.json",
                "release-manifest.json",
                "SHA256SUMS",
                "example-1.2.3.intoto.jsonl",
            ],
        }
    }

    fn upload_spec(self, name: &str) -> (&'static str, Option<String>) {
        match self {
            Self::Python => {
                let media = match name {
                    n if n.ends_with(".whl") => "application/zip",
                    n if n.ends_with(".tar.gz") => "application/gzip",
                    n if n.ends_with(".spdx.json") => "application/spdx+json",
                    "release-manifest.json" => "application/json",
                    "SHA256SUMS" => "text/plain",
                    _ => "application/jsonl",
                };
                (media, None)
            }
            Self::Archives => {
                let (media, label) = match name {
                    "example-1.2.3.zip" => {
                        ("application/zip", "Deterministic%20source%20ZIP".into())
                    }
                    "example-1.2.3.tar.gz" => (
                        "application/gzip",
                        "Deterministic%20source%20tar%20archive".into(),
                    ),
                    "example-1.2.3.spdx.json" => {
                        ("application/spdx+json", "SPDX%202.3%20SBOM".into())
                    }
                    "SHA256SUMS" => ("text/plain", "SHA-256%20checksums".into()),
                    "example-1.2.3.intoto.jsonl" => {
                        ("application/jsonl", "SLSA%20provenance%20bundle".into())
                    }
                    "example-1.2.3-skills.bundle.zip" => (
                        "application/zip",
                        "Bundle%20of%20skill%20upload%20ZIPs".into(),
                    ),
                    other => {
                        let short = other
                            .strip_prefix("example-1.2.3-")
                            .and_then(|s| s.strip_suffix(".zip"))
                            .unwrap();
                        (
                            "application/zip",
                            format!("Upload%20ZIP%20for%20skill%20{short}"),
                        )
                    }
                };
                (media, Some(label))
            }
            Self::Binaries => {
                let (media, label) = match name {
                    "example-1.2.3.zip" => ("application/zip", "Deterministic%20source%20ZIP"),
                    "example-1.2.3.tar.gz" => {
                        ("application/gzip", "Deterministic%20source%20tar%20archive")
                    }
                    "example-1.2.3.spdx.json" => {
                        ("application/spdx+json", "SPDX%202.3%20source%20SBOM")
                    }
                    "example-1.2.3-x86_64-unknown-linux-musl.tar.gz" => {
                        ("application/gzip", "Linux%20x86_64%20musl%20executable")
                    }
                    "example-1.2.3-x86_64-unknown-linux-musl.spdx.json" => (
                        "application/spdx+json",
                        "SPDX%202.3%20Linux%20executable%20SBOM",
                    ),
                    "example-1.2.3-aarch64-unknown-linux-musl.tar.gz" => {
                        ("application/gzip", "Linux%20arm64%20musl%20executable")
                    }
                    "example-1.2.3-aarch64-unknown-linux-musl.spdx.json" => (
                        "application/spdx+json",
                        "SPDX%202.3%20Linux%20arm64%20executable%20SBOM",
                    ),
                    "example-1.2.3-x86_64-apple-darwin.tar.gz" => {
                        ("application/gzip", "macOS%20x86_64%20executable")
                    }
                    "example-1.2.3-x86_64-apple-darwin.spdx.json" => (
                        "application/spdx+json",
                        "SPDX%202.3%20macOS%20x86_64%20executable%20SBOM",
                    ),
                    "example-1.2.3-aarch64-apple-darwin.tar.gz" => {
                        ("application/gzip", "macOS%20arm64%20executable")
                    }
                    "example-1.2.3-aarch64-apple-darwin.spdx.json" => (
                        "application/spdx+json",
                        "SPDX%202.3%20macOS%20arm64%20executable%20SBOM",
                    ),
                    "example-1.2.3-x86_64-pc-windows-msvc.zip" => {
                        ("application/zip", "Windows%20x86_64%20executable")
                    }
                    "example-1.2.3-x86_64-pc-windows-msvc.spdx.json" => (
                        "application/spdx+json",
                        "SPDX%202.3%20Windows%20executable%20SBOM",
                    ),
                    "example-1.2.3-aarch64-pc-windows-msvc.zip" => {
                        ("application/zip", "Windows%20arm64%20executable")
                    }
                    "example-1.2.3-aarch64-pc-windows-msvc.spdx.json" => (
                        "application/spdx+json",
                        "SPDX%202.3%20Windows%20arm64%20executable%20SBOM",
                    ),
                    "SHA256SUMS" => ("text/plain", "SHA-256%20checksums"),
                    _ => ("application/jsonl", "SLSA%20provenance%20bundle"),
                };
                (media, Some(label.to_owned()))
            }
        }
    }
}

struct Harness {
    dir: tempfile::TempDir,
    fake: FakeGh,
    extra_bin: PathBuf,
    consumer: PathBuf,
    workspace: PathBuf,
    scripts_dir: PathBuf,
    summary: PathBuf,
    assets_json: Value,
    family: Family,
}

impl Harness {
    fn new(family: Family) -> Self {
        let dir = support::tempdir();
        let fake = FakeGh::new(json!([]));
        let extra_bin = dir.path().join("extra-bin");
        std::fs::create_dir(&extra_bin).unwrap();
        let git_bin = extra_bin.join(format!("git{}", std::env::consts::EXE_SUFFIX));
        std::fs::copy(env!("CARGO_BIN_EXE_fake-gh"), &git_bin).unwrap();
        let consumer = dir.path().join("consumer");
        let dist = consumer.join("dist");
        let workspace = dir.path().join("workspace");
        let scripts_dir = workspace.join("policy").join("scripts");
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::create_dir_all(&scripts_dir).unwrap();
        std::fs::write(consumer.join("RELEASE_NOTES.md"), b"Release notes.\n").unwrap();
        let mut assets = Vec::new();
        for &name in family.asset_names() {
            let p = dist.join(name);
            let body = format!("{name}\n");
            std::fs::write(&p, &body).unwrap();
            let digest = format!("sha256:{}", release_policy::common::sha256(body.as_bytes()));
            assets.push(json!({"name": name, "digest": digest}));
        }
        if family == Family::Python {
            // `publish_python.sh` reads `candidate/` in cwd, matching CI.
            #[cfg(unix)]
            std::os::unix::fs::symlink(&dist, consumer.join("candidate")).unwrap();
            #[cfg(windows)]
            {
                let cand = consumer.join("candidate");
                std::fs::create_dir_all(&cand).unwrap();
                for &name in family.asset_names() {
                    std::fs::copy(dist.join(name), cand.join(name)).unwrap();
                }
            }
        }
        let summary = dir.path().join("summary.md");
        Self {
            dir,
            fake,
            extra_bin,
            consumer,
            workspace,
            scripts_dir,
            summary,
            assets_json: Value::Array(assets),
            family,
        }
    }

    fn env(&self) -> Vec<(String, String)> {
        let mut vars = self.fake.env();
        for (k, v) in &mut vars {
            if k == "PATH" {
                let paths = std::env::join_paths(
                    std::iter::once(self.extra_bin.clone())
                        .chain(std::env::split_paths(std::ffi::OsStr::new(v))),
                )
                .unwrap();
                *v = paths.to_string_lossy().into_owned();
            }
        }
        vars
    }

    fn rules(&self, case: &str, source_notes: &str) -> Value {
        let assets = &self.assets_json;
        let url = format!("https://github.com/{REPO}.git");
        let refspec = format!("refs/tags/{TAG}^{{}}");
        let tag_out = match case {
            "missing-tag" => String::new(),
            "moved-tag" => format!("{SHA2}\t{refspec}\n"),
            _ => format!("{SHA1}\t{refspec}\n"),
        };
        let post_tag = match case {
            "settles" | "never-settles" => "untagged-pending",
            "changed-tag" => "v9.9.9",
            _ => TAG,
        };
        let created_notes = match case {
            "notes-created" => "Changed notes.\n",
            "notes-drop-cr" => "Release notes.\n\nEnd.",
            _ => source_notes,
        };
        let draft_notes = if case == "notes-draft" {
            "Changed notes.\n"
        } else {
            source_notes
        };
        let pub_notes = if case == "notes-published" {
            "Changed notes.\n"
        } else {
            source_notes
        };

        let mut rules = vec![
            json!({"args": ["ls-remote", url, refspec], "stdout": tag_out, "stderr": "", "code": 0}),
            json!({"args": ["-C", self.scripts_dir.to_string_lossy(), "rev-parse", "HEAD"], "stdout": format!("{SHA3}\n"), "stderr": "", "code": 0}),
        ];

        let create_rule = if case == "create-fails" {
            json!({"args": ["api", "--method", "POST", "-H", VERSION, format!("repos/{REPO}/releases"), "--input", "<create-release.json>"], "stdout": "", "stderr": "create refused\n", "code": 1})
        } else {
            json!({
                "args": ["api", "--method", "POST", "-H", VERSION, format!("repos/{REPO}/releases"), "--input", "<create-release.json>"],
                "stdout": json!({"id": 7, "tag_name": post_tag, "name": TAG, "draft": true, "prerelease": false, "body": created_notes}).to_string(),
                "stderr": "",
                "code": 0,
            })
        };
        rules.push(create_rule);

        for &name in self.family.asset_names() {
            let (media, label) = self.family.upload_spec(name);
            let query = match label {
                Some(l) => format!("name={name}&label={l}"),
                None => format!("name={name}"),
            };
            let asset_path = if self.family == Family::Python {
                Path::new("candidate")
                    .join(name)
                    .to_string_lossy()
                    .into_owned()
            } else {
                self.consumer
                    .join("dist")
                    .join(name)
                    .to_string_lossy()
                    .into_owned()
            };
            let code = i32::from(matches!(
                case,
                "upload-fails" | "wrong-identity" | "unsettled-tag"
            ));
            rules.push(json!({
                "args": [
                    "api", "--method", "POST",
                    "-H", format!("Content-Type: {media}"),
                    format!("https://uploads.github.com/repos/{REPO}/releases/7/assets?{query}"),
                    "--input", asset_path,
                ],
                "stdout": "",
                "stderr": "",
                "code": code,
            }));
        }

        let rel_endpoint = format!("repos/{REPO}/releases/7");
        let get_seq = match case {
            "settles" => vec![
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false, "body": draft_notes, "assets": [{"name": "SHA256SUMS", "digest": null}]}).to_string(), "stderr": "", "code": 0}),
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false, "body": draft_notes, "assets": [{"name": "SHA256SUMS", "digest": null}]}).to_string(), "stderr": "", "code": 0}),
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false, "body": draft_notes, "assets": assets}).to_string(), "stderr": "", "code": 0}),
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": false, "prerelease": false, "immutable": true, "body": pub_notes, "assets": assets}).to_string(), "stderr": "", "code": 0}),
            ],
            "never-settles" => vec![
                json!({"stdout": json!({"id": 7, "tag_name": "untagged-pending", "name": TAG, "draft": true, "prerelease": false}).to_string(), "stderr": "", "code": 0}),
            ],
            "changed-tag" => vec![
                json!({"stdout": json!({"id": 7, "tag_name": "v9.9.9", "name": TAG, "draft": true, "prerelease": false}).to_string(), "stderr": "", "code": 0}),
            ],
            "already-published" => vec![
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": false, "prerelease": false, "body": draft_notes, "assets": assets}).to_string(), "stderr": "", "code": 0}),
            ],
            "upload-fails" => vec![
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false}).to_string(), "stderr": "", "code": 0}),
            ],
            "main-moved-component" | "main-moved-caller" | "notes-draft" => vec![
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false, "body": draft_notes, "assets": assets}).to_string(), "stderr": "", "code": 0}),
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false}).to_string(), "stderr": "", "code": 0}),
            ],
            "draft-assets-timeout" => {
                let pending = json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false, "body": draft_notes, "assets": [{"name": "SHA256SUMS", "digest": null}]}).to_string();
                let cleanup = json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false}).to_string();
                vec![
                    json!({"stdout": pending, "stderr": "", "code": 0}),
                    json!({"stdout": pending, "stderr": "", "code": 0}),
                    json!({"stdout": pending, "stderr": "", "code": 0}),
                    json!({"stdout": pending, "stderr": "", "code": 0}),
                    json!({"stdout": pending, "stderr": "", "code": 0}),
                    json!({"stdout": cleanup, "stderr": "", "code": 0}),
                ]
            }
            "wrong-identity" => vec![
                json!({"stdout": json!({"id": 8, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false}).to_string(), "stderr": "", "code": 0}),
            ],
            "unsettled-tag" => vec![
                json!({"stdout": json!({"id": 7, "tag_name": "untagged-pending", "name": TAG, "draft": true, "prerelease": false}).to_string(), "stderr": "", "code": 0}),
            ],
            "notes-created" | "notes-drop-cr" => vec![
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false}).to_string(), "stderr": "", "code": 0}),
            ],
            "published-mutable" => vec![
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false, "body": draft_notes, "assets": assets}).to_string(), "stderr": "", "code": 0}),
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": false, "prerelease": false, "immutable": false, "body": pub_notes, "assets": assets}).to_string(), "stderr": "", "code": 0}),
            ],
            "published-identity" => vec![
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false, "body": draft_notes, "assets": assets}).to_string(), "stderr": "", "code": 0}),
                json!({"stdout": json!({"id": 8, "tag_name": TAG, "name": TAG, "draft": false, "prerelease": false, "immutable": true, "body": pub_notes, "assets": assets}).to_string(), "stderr": "", "code": 0}),
            ],
            "published-digest" => {
                let mut bad_assets = assets.as_array().unwrap().clone();
                bad_assets[0]["digest"] = json!("sha256:wrong");
                vec![
                    json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false, "body": draft_notes, "assets": assets}).to_string(), "stderr": "", "code": 0}),
                    json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": false, "prerelease": false, "immutable": true, "body": pub_notes, "assets": bad_assets}).to_string(), "stderr": "", "code": 0}),
                ]
            }
            _ => vec![
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": true, "prerelease": false, "body": draft_notes, "assets": assets}).to_string(), "stderr": "", "code": 0}),
                json!({"stdout": json!({"id": 7, "tag_name": TAG, "name": TAG, "draft": false, "prerelease": false, "immutable": true, "body": pub_notes, "assets": assets}).to_string(), "stderr": "", "code": 0}),
            ],
        };
        rules.push(json!({"args": ["api", "-H", VERSION, rel_endpoint], "sequence": get_seq}));
        rules.push(json!({"args": ["api", "--method", "DELETE", "-H", VERSION, rel_endpoint], "stdout": "", "stderr": "", "code": 0}));
        rules.push(json!({
            "args": ["api", "--paginate", "-H", VERSION, format!("repos/{REPO}/releases?per_page=100"), "--jq", format!(".[] | select(.tag_name == \"{TAG}\") | .id")],
            "stdout": "7\n",
            "stderr": "",
            "code": 0,
        }));
        rules.push(json!({
            "args": ["api", "--method", "PATCH", "-H", VERSION, rel_endpoint, "-F", "draft=false", "-f", "make_latest=true"],
            "stdout": "",
            "stderr": "",
            "code": 0,
        }));
        let main_sha = if case.starts_with("main-moved-") {
            SHA3
        } else {
            SHA1
        };
        rules.push(json!({
            "args": [
                "api", "-H", VERSION, format!("repos/{REPO}/git/ref/heads/main"),
                "--jq", r#"select(.ref == "refs/heads/main" and .object.type == "commit") | .object.sha"#
            ],
            "stdout": format!("{main_sha}\n"),
            "stderr": "",
            "code": 0,
        }));
        let changed = match case {
            "main-moved-component" => "packages/example/source.py",
            "main-moved-caller" => ".github/workflows/release.yml",
            _ => "packages/other/source.py",
        };
        rules.push(json!({
            "args": ["api", "-H", VERSION, format!("repos/{REPO}/compare/{SHA1}...{SHA3}")],
            "stdout": json!({
                "status": "ahead",
                "base_commit": {"sha": SHA1},
                "merge_base_commit": {"sha": SHA1},
                "files": [{"filename": changed, "status": "modified"}],
            }).to_string(),
            "stderr": "",
            "code": 0,
        }));
        rules.push(json!({
            "args": ["release", "verify", TAG, "--repo", REPO],
            "stdout": "",
            "stderr": "",
            "code": i32::from(case == "verification-fails"),
        }));
        for &name in self.family.asset_names() {
            let asset_path = if self.family == Family::Python {
                Path::new("candidate")
                    .join(name)
                    .to_string_lossy()
                    .into_owned()
            } else {
                self.consumer
                    .join("dist")
                    .join(name)
                    .to_string_lossy()
                    .into_owned()
            };
            rules.push(json!({
                "args": ["release", "verify-asset", TAG, asset_path, "--repo", REPO],
                "stdout": "",
                "stderr": "",
                "code": i32::from(case == "asset-verification-fails"),
            }));
        }
        Value::Array(rules)
    }

    fn run_binary(
        &self,
        case: &str,
        delay_ms: Option<u64>,
        source_dir: &str,
        summary: Option<&Path>,
    ) -> support::Output {
        let notes = std::fs::read_to_string(self.consumer.join("RELEASE_NOTES.md")).unwrap();
        self.fake.set_rules(self.rules(case, &notes));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_release-policy"));
        cmd.arg(self.family.command()).args([
            TAG,
            SHA1,
            "example",
            "1.2.3",
            &self.consumer.to_string_lossy(),
            source_dir,
        ]);
        if let Some(ms) = delay_ms {
            cmd.arg("--delay-ms").arg(ms.to_string());
        }
        cmd.current_dir(&self.consumer)
            .envs(self.env())
            .env("GITHUB_REPOSITORY", REPO)
            .env("GITHUB_SHA", SHA1)
            .env("GITHUB_WORKFLOW_REF", WORKFLOW_REF)
            .env("GITHUB_WORKSPACE", &self.workspace);
        match summary {
            Some(p) => {
                cmd.env("GITHUB_STEP_SUMMARY", p);
            }
            None => {
                cmd.env_remove("GITHUB_STEP_SUMMARY");
            }
        }
        let out = cmd.output().unwrap();
        support::Output {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"),
            stderr: String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n"),
        }
    }
}

#[test]
fn cli_usage_errors_exit_2_and_help_exits_0() {
    let dir = support::tempdir();
    for cmd in ["publish-archives", "publish-binaries", "publish-python"] {
        let help = support::cli(dir.path(), &[cmd, "--help"], "");
        assert_eq!(help.code, 0, "{cmd}");
        assert!(help.stdout.contains("EXPECTED_COMMIT"), "{cmd}");

        let missing = support::cli(dir.path(), &[cmd, TAG], "");
        assert_eq!(missing.code, 2, "{cmd}");

        let unknown = support::cli(dir.path(), &[cmd, "--bogus"], "");
        assert_eq!(unknown.code, 2, "{cmd}");
    }
}

#[test]
fn binary_handles_every_family_cleanup_and_failure_mode() {
    for family in [Family::Archives, Family::Binaries, Family::Python] {
        let h = Harness::new(family);
        let out = h.run_binary("success", None, ".", Some(&h.summary));
        assert_eq!(
            (out.code, out.stdout.as_str(), out.stderr.as_str()),
            (0, "", "")
        );
        let summary = std::fs::read_to_string(&h.summary).unwrap();
        assert!(summary.contains(&format!("## Release {TAG}")));
        assert!(summary.contains(&format!(
            "--signer-workflow ryanduguid/release-policy/.github/workflows/{}.yml",
            family.workflow()
        )));
        assert!(summary.contains(&format!("--signer-digest {SHA3}")));
    }

    let h = Harness::new(Family::Archives);
    // Retries with 1ms sleep (`std::thread::sleep` covered!) and succeeds without summary env.
    let settles = h.run_binary("settles", Some(1), ".", None);
    assert_eq!((settles.code, settles.stderr.as_str()), (0, ""));

    // Unwritable summary warns without failing.
    let h = Harness::new(Family::Archives);
    let bad_summary = h.dir.path().join("missing-dir").join("summary.md");
    let warn = h.run_binary("success", Some(0), ".", Some(&bad_summary));
    assert_eq!(warn.code, 0);
    assert!(
        warn.stderr.contains("could not write the job summary"),
        "{}",
        warn.stderr
    );

    // Failures and cleanup identity rules.
    for (case, expect_delete, expect_refuse_cleanup) in [
        ("missing-tag", false, false),
        ("moved-tag", false, false),
        ("create-fails", false, false),
        ("upload-fails", true, false),
        ("already-published", false, true),
        ("wrong-identity", false, true),
        ("changed-tag", false, true),
        ("unsettled-tag", false, true),
        ("never-settles", false, true),
        ("notes-created", true, false),
        ("notes-draft", true, false),
        ("draft-assets-timeout", true, false),
        ("notes-published", false, false),
        ("published-mutable", false, false),
        ("published-identity", false, false),
        ("published-digest", false, false),
        ("verification-fails", false, false),
        ("asset-verification-fails", false, false),
        ("main-moved-component", true, false),
        ("main-moved-caller", true, false),
    ] {
        let h = Harness::new(Family::Archives);
        let out = h.run_binary(case, Some(0), "packages/example", Some(&h.summary));
        assert_eq!(out.code, 1, "{case}: {}", out.stderr);
        let deleted = h
            .fake
            .calls()
            .iter()
            .any(|c| c.iter().any(|a| a == "DELETE"));
        assert_eq!(deleted, expect_delete, "{case}: calls={:?}", h.fake.calls());
        assert_eq!(
            out.stderr.contains(
                "refusing cleanup because the exact current draft identity was not proven"
            ),
            expect_refuse_cleanup,
            "{case}: {}",
            out.stderr
        );
    }

    // Main moved unrelated succeeds.
    let h = Harness::new(Family::Archives);
    let unrelated = h.run_binary(
        "main-moved-unrelated",
        Some(0),
        "packages/example",
        Some(&h.summary),
    );
    assert_eq!(unrelated.code, 0, "{}", unrelated.stderr);
}

#[test]
fn non_utf8_stdout_and_missing_programs_fail_cleanly() {
    if support::rerun_without_programs("non_utf8_stdout_and_missing_programs_fail_cleanly") {
        let h = Harness::new(Family::Archives);
        let out = Command::new(env!("CARGO_BIN_EXE_release-policy"))
            .args([
                "publish-archives",
                TAG,
                SHA1,
                "example",
                "1.2.3",
                &h.consumer.to_string_lossy(),
                ".",
            ])
            .current_dir(&h.consumer)
            .env_remove("GH")
            .env("GITHUB_REPOSITORY", REPO)
            .env("GITHUB_SHA", SHA1)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(!out.stderr.is_empty());
        return;
    }

    let h = Harness::new(Family::Archives);
    let url = format!("https://github.com/{REPO}.git");
    let refspec = format!("refs/tags/{TAG}^{{}}");
    h.fake.set_rules(json!([
        {"args": ["ls-remote", url, refspec], "stdout_bytes": [0xff, 0x0a], "stderr": "", "code": 0}
    ]));
    let out = Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .args([
            "publish-archives",
            TAG,
            SHA1,
            "example",
            "1.2.3",
            &h.consumer.to_string_lossy(),
            ".",
        ])
        .current_dir(&h.consumer)
        .envs(h.env())
        .env("GITHUB_REPOSITORY", REPO)
        .env("GITHUB_SHA", SHA1)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    // An empty GH environment variable falls back to resolving `gh` from PATH.
    let h = Harness::new(Family::Archives);
    let notes = std::fs::read_to_string(h.consumer.join("RELEASE_NOTES.md")).unwrap();
    h.fake.set_rules(h.rules("create-fails", &notes));
    let fallback = Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .args([
            "publish-archives",
            TAG,
            SHA1,
            "example",
            "1.2.3",
            &h.consumer.to_string_lossy(),
            ".",
        ])
        .current_dir(&h.consumer)
        .envs(h.env())
        .env("GH", "")
        .env("GITHUB_REPOSITORY", REPO)
        .env("GITHUB_SHA", SHA1)
        .output()
        .unwrap();
    assert_eq!(fallback.status.code(), Some(1));
    assert!(
        h.fake
            .calls()
            .iter()
            .any(|c| c.first().map(String::as_str) == Some("api")),
        "calls={:?}",
        h.fake.calls()
    );
}

#[test]
fn failed_draft_delete_warns_and_preserves_original_error() {
    let h = Harness::new(Family::Archives);
    let notes = std::fs::read_to_string(h.consumer.join("RELEASE_NOTES.md")).unwrap();
    let mut rules = h.rules("upload-fails", &notes);
    for rule in rules.as_array_mut().unwrap() {
        if rule["args"]
            .as_array()
            .is_some_and(|args| args.iter().any(|a| a == "DELETE"))
        {
            rule["code"] = json!(1);
            rule["stderr"] = json!("delete denied\n");
        }
    }
    h.fake.set_rules(rules);
    let out = Command::new(env!("CARGO_BIN_EXE_release-policy"))
        .args([
            "publish-archives",
            TAG,
            SHA1,
            "example",
            "1.2.3",
            &h.consumer.to_string_lossy(),
            ".",
        ])
        .current_dir(&h.consumer)
        .envs(h.env())
        .env("GITHUB_REPOSITORY", REPO)
        .env("GITHUB_SHA", SHA1)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("failed to delete draft release 7"),
        "{stderr}"
    );
    assert!(
        stderr.contains("release-policy: gh exited with status 1"),
        "{stderr}"
    );
    assert!(
        h.fake
            .calls()
            .iter()
            .any(|c| c.iter().any(|a| a == "DELETE")),
        "calls={:?}",
        h.fake.calls()
    );
}
