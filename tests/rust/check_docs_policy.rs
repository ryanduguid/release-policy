// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Tests and frozen Python parity checks for `release-policy check-docs-policy`.
mod support;

use release_policy::check_docs_policy::{SCHEMA, glob_match, parse_markdown};
use serde_json::{Value, json};
use std::path::Path;
#[cfg(unix)]
use std::process::Command;
use support::{Repo, cli};

const PARITY: &str = include_str!("data/check_docs_policy_parity.json");

fn valid_doc(title: &str, extra: &str) -> String {
    format!(
        "# {title}\n\n\
         ## Purpose\nText.\n\n\
         ## **Overview**\nText.\n\n\
         ## `Related` _docs_\nText.\n\n\
         ## ~Notes~\nText.\n\
         {extra}"
    )
}

fn base_config() -> Value {
    json!({
        "version": 1,
        "profile": "core",
        "docs_root": "docs",
        "root_index": "docs/INDEX.md",
        "folder_index": "INDEX.md",
        "required_paths": ["README.md", "docs/INDEX.md"],
        "index_exempt_directories": ["stubs"],
        "section_exemptions": ["docs/adr/**"],
        "required_sections": ["Purpose", "Overview", "Related docs", "Notes"],
        "coverage": [{"paths": ["src/**"], "docs": ["docs/guide.md"]}],
        "change_rules": [{"paths": ["src/**"], "docs": ["docs/guide.md"]}]
    })
}

fn make_clean_repo() -> Repo {
    let repo = Repo::new();
    repo.write("README.md", "# Repo\n");
    repo.write("src/app.py", "x = 1\n");
    repo.write(
        "docs/INDEX.md",
        "# Docs\n- [Guide](guide.md)\n- [Sub](sub/INDEX.md)\n- [ADR](adr/INDEX.md)\n",
    );
    repo.write(
        "docs/guide.md",
        valid_doc(
            "Guide",
            "[README](../README.md) [ext](https://example.com) [frag](#purpose) [q](?v=1)\n",
        ),
    );
    repo.write("docs/sub/INDEX.md", "# Sub\n- [Topic](topic.md)\n");
    repo.write("docs/sub/topic.md", valid_doc("Topic", ""));
    repo.write("docs/adr/INDEX.md", "# ADRs\n- [0001](0001.md)\n");
    repo.write("docs/adr/0001.md", "# ADR 1\nNo required sections.\n");
    repo.write("docs/stubs/draft.md", valid_doc("Draft", ""));
    repo.write("docs/.hidden/note.md", "# Hidden\n");
    repo.write(
        "docs-standard.json",
        format!(
            "{}\n",
            serde_json::to_string_pretty(&base_config()).unwrap()
        ),
    );
    repo
}

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let mut rust_args = vec!["check-docs-policy"];
    rust_args.extend_from_slice(args);
    let r = cli(Path::new(env!("CARGO_MANIFEST_DIR")), &rust_args, "");
    (
        r.code,
        r.stdout.replace("\r\n", "\n"),
        r.stderr.replace("\r\n", "\n"),
    )
}

#[test]
fn glob_and_markdown_parsing() {
    assert!(glob_match("[abc]*.md", "[abc]*"));
    assert!(!glob_match("a.md", "[abc]*"));
    assert!(glob_match("a/b/c.md", "a/**/c.md"));
    assert!(glob_match("a/c.md", "a/**/c.md"));
    assert!(glob_match("a/x/y/z/c.md", "a/**/**/c.md"));
    assert!(!glob_match("a/x/y/z/d.md", "a/**/**/c.md"));
    assert!(glob_match("foo.md", "f?o.*"));
    assert!(glob_match("abcd", "a*d*"));
    assert!(glob_match("abcbd", "a*b*d"));
    assert!(!glob_match("a/b.md", "*.md"));
    assert!(!glob_match("abc", "a*x"));
    assert!(!glob_match("abc", "ab"));

    let md = "# \t  Real Heading ###\n\
              ```md\n## Fake\n    ```\n[x](y.md)\n```\n\
                 ~~~\n## Fake Tilde\n   ~~~~  \n\
              `[no](a.md)` `a```b` ``a```b`` unclosed ``tick\n\
              [angle](<sub/a%20b.md>) [dq](b.md \"Title\") [sq](c.md 'T') [proto](//ex.com/a) [empty]( ) [badhex](%ZZ.md)\n";
    let (hs, links) = parse_markdown(md);
    assert_eq!(hs.len(), 1);
    assert!(hs.contains("real heading"));
    assert_eq!(
        links,
        vec!["sub/a%20b.md", "b.md", "c.md", "//ex.com/a", "", "%ZZ.md"]
    );
}

#[test]
fn clean_repo_passes_and_supports_alias() {
    let repo = make_clean_repo();
    let root = repo.root().to_string_lossy().into_owned();

    let (code, out, err) = run_cli(&["--repo", &root]);
    assert_eq!(code, 0);
    assert_eq!(out, "documentation check: passed (core)\n");
    assert_eq!(err, "");

    let (code, out, _) = run_cli(&["--repo", &root, "--json"]);
    assert_eq!(code, 0);
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["schema"], SCHEMA);
    assert_eq!(parsed["passed"], true);

    // Underscore alias works identically
    let alias = cli(repo.root(), &["check_docs_policy", "--repo", &root], "");
    assert_eq!(alias.code, 0);
    assert_eq!(alias.stdout, "documentation check: passed (core)\n");

    for owner in ["docs/*.md", "docs/gu?de.md"] {
        let mut config = base_config();
        config["coverage"][0]["docs"] = json!([owner]);
        repo.write("docs-standard.json", config.to_string());
        assert_eq!(run_cli(&["--repo", &root]).0, 0);
    }

    // Minimal config exercises default fields
    repo.write(
        "minimal.json",
        json!({
            "version": 1,
            "profile": "minimal",
            "docs_root": "docs",
            "root_index": "docs/INDEX.md",
            "folder_index": "INDEX.md",
            "required_paths": null,
            "coverage": null,
            "change_rules": null,
            "baseline": null
        })
        .to_string(),
    );
    let (code, out, _) = run_cli(&["--repo", &root, "--config", "minimal.json"]);
    assert_eq!(code, 1);
    assert!(out.contains("missing-section: docs/adr/0001.md"));
}

#[test]
fn findings_baseline_stale_and_git_modes() {
    let repo = make_clean_repo();
    let root = repo.root().to_string_lossy().into_owned();
    repo.write(
        "docs/orphan.md",
        "# Orphan\n[bad](missing.md)\n[esc](../../out.md)\n[abs](/abs.md)\n[pct](%41%6a%20%ZZ.md)\n",
    );
    repo.write("docs/no_index/child.md", "# Child\n");
    repo.write("docs/unlinked_dir/INDEX.md", "# Dir\n");
    repo.write("node_modules/skip.md", "# Skip\n");
    repo.write("docs/target/skip.md", "# Skip\n");

    let mut cfg = base_config();
    cfg["coverage"] = json!([
        {"paths": ["absent/**"], "docs": ["docs/none.md"]},
        {"paths": ["src/**"], "docs": ["docs/missing_owner.md"]}
    ]);
    repo.write(
        "docs-standard.json",
        format!("{}\n", serde_json::to_string_pretty(&cfg).unwrap()),
    );

    let (code, out, _) = run_cli(&["--repo", &root]);
    assert_eq!(code, 1);
    let (jcode, jout, _) = run_cli(&["--repo", &root, "--json"]);
    assert_eq!(jcode, 1);
    assert!(jout.contains("\"passed\": false"));
    assert!(out.contains("unindexed-document: docs/orphan.md"));
    assert!(out.contains("missing-index: docs/no_index/INDEX.md"));
    assert!(out.contains("unindexed-folder: docs/unlinked_dir"));
    assert!(out.contains("missing-coverage-owner: coverage[2]"));
    assert!(out.contains("broken-link: docs/orphan.md: target does not exist: missing.md"));
    assert!(out.contains("broken-link: docs/orphan.md: target escapes repository: ../../out.md"));
    assert!(out.contains("broken-link: docs/orphan.md: target escapes repository: /abs.md"));

    // Write baseline via Rust CLI and verify both tools pass with baselined findings
    cfg["baseline"] = json!("baselines/docs-baseline.json");
    repo.write(
        "docs-standard.json",
        format!("{}\n", serde_json::to_string_pretty(&cfg).unwrap()),
    );
    let wb = cli(
        repo.root(),
        &[
            "check-docs-policy",
            "--repo",
            &root,
            "--write-baseline",
            "baselines/docs-baseline.json",
        ],
        "",
    );
    assert_eq!(wb.code, 0);

    let (code, out, _) = run_cli(&["--repo", &root]);
    assert_eq!(code, 0);
    assert!(out.contains("baselined legacy finding(s)"));

    // One new finding alongside baselined findings
    repo.write("docs/extra.md", valid_doc("Extra", ""));
    let (code, out, _) = run_cli(&["--repo", &root]);
    assert_eq!(code, 1);
    let (jcode, jout, _) = run_cli(&["--repo", &root, "--json"]);
    assert_eq!(jcode, 1);
    assert!(jout.contains("\"passed\": false"));
    assert!(out.contains("1 new finding(s), "));
    assert!(out.contains("baselined"));
    std::fs::remove_file(repo.path("docs/extra.md")).unwrap();

    // Stale baseline (plural and singular)
    let clean = make_clean_repo();
    let clean_root = clean.root().to_string_lossy().into_owned();
    let mut scfg = base_config();
    scfg["baseline"] = json!("b.json");
    clean.write("docs-standard.json", scfg.to_string());
    clean.write(
        "b.json",
        json!({
            "version": 1,
            "findings": [
                {"code": "c1", "path": "p1", "message": "m1"},
                {"code": "c2", "path": "p2", "message": "m2"}
            ]
        })
        .to_string(),
    );
    let (code, out, _) = run_cli(&["--repo", &clean_root]);
    assert_eq!(code, 0);
    assert!(out.contains("2 stale baseline entries"));

    clean.write(
        "b.json",
        json!({
            "version": 1,
            "findings": [{"code": "c1", "path": "p1", "message": "m1"}]
        })
        .to_string(),
    );
    let (code, out, _) = run_cli(&["--repo", &clean_root]);
    assert_eq!(code, 0);
    assert!(out.contains("1 stale baseline entry"));

    // Git modes: --changed-from, --working-tree, invalid revisions and mutual exclusion
    let base = repo.commit("initial");
    repo.write("src/app.py", "x = 2\n");
    let (code, out, _) = run_cli(&["--repo", &root, "--working-tree"]);
    assert_eq!(code, 1);
    assert!(out.contains("missing-documentation-impact: change_rules[1]"));

    repo.commit("code change");
    let (code, out, _) = run_cli(&["--repo", &root, "--changed-from", &base]);
    assert_eq!(code, 1);
    assert!(out.contains("missing-documentation-impact: change_rules[1]"));

    for bad_rev in ["", "-bad", "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"] {
        let flag = format!("--changed-from={bad_rev}");
        let (code, _, err) = run_cli(&["--repo", &root, &flag]);
        assert_eq!(code, 2);
        assert!(err.contains("revision is not a commit"));
    }

    let (code, _, err) = run_cli(&["--repo", &root, "--changed-from", &base, "--working-tree"]);
    assert_eq!(code, 2);
    assert!(err.contains("cannot be used together"));
}

#[test]
fn change_rules_track_moves_and_cannot_be_baselined() {
    let repo = make_clean_repo();
    let root = repo.root().to_string_lossy().into_owned();
    let guide = valid_doc("Guide", "").replace("## Purpose", "text\u{2028}## Purpose");
    repo.write("docs/guide.md", guide);
    assert_eq!(run_cli(&["--repo", &root]).0, 1);
    for newline in ["\r", "\r\n"] {
        let guide = valid_doc("Jericho", "").replace("## Purpose", "## Purpose ###");
        repo.write("docs/guide.md", guide.replace('\n', newline));
        assert_eq!(run_cli(&["--repo", &root]).0, 0);
    }
    let base = repo.commit("initial");
    repo.git(&["mv", "src/app.py", "app.py"]);
    repo.git(&["rm", "docs/guide.md"]);
    let working = ["--repo", &root, "--working-tree"];
    assert!(run_cli(&working).1.contains("changes to src/app.py"));
    repo.commit("move source and remove guide");
    let committed = ["--repo", &root, "--changed-from", &base];
    let (code, out, _) = run_cli(&committed);
    assert_eq!(code, 1);
    assert!(out.contains("changes to src/app.py"));
    let write = [
        "check-docs-policy",
        "--repo",
        &root,
        "--changed-from",
        &base,
        "--write-baseline",
        "legacy.json",
    ];
    assert_eq!(cli(repo.root(), &write, "").code, 0);
    let raw = std::fs::read_to_string(repo.path("legacy.json")).unwrap();
    assert!(!raw.contains("missing-documentation-impact"));
    let mut legacy: Value = serde_json::from_str(&raw).unwrap();
    let rows = legacy["findings"].as_array_mut().unwrap();
    assert!(!rows.is_empty());
    rows.push(json!({
        "code": "missing-documentation-impact", "path": "change_rules[1]",
        "message": "changes to src/app.py require one of: docs/guide.md"
    }));
    repo.write("legacy.json", legacy.to_string());
    let mut config = base_config();
    config["baseline"] = json!("legacy.json");
    repo.write("docs-standard.json", config.to_string());
    let (code, out, _) = run_cli(&committed);
    assert_eq!(code, 1);
    assert!(out.contains("missing-documentation-impact"));
    repo.write("src/new.py", "pass\n");
    repo.write("docs/guide.md", valid_doc("Guide", ""));
    assert_eq!(run_cli(&working).0, 0);
    assert!(
        run_cli(&committed)
            .1
            .contains("missing-documentation-impact")
    );
    repo.commit("update guide");
    std::fs::remove_file(repo.path("docs/guide.md")).unwrap();
    let (code, out, _) = run_cli(&committed);
    assert_eq!(code, 0);
    assert!(!out.contains("missing-documentation-impact"));
    repo.git(&["mv", "app.py", "src/back.py"]);
    assert!(run_cli(&working).1.contains("changes to src/back.py"));
}

#[test]
fn missing_sibling_repository_cannot_write_to_a_local_namesake() {
    let repo = make_clean_repo();
    let cwd = repo.root().parent().unwrap();
    let sibling = format!("../{}", repo.root().file_name().unwrap().to_str().unwrap());
    let check = |path: &str| {
        let args = ["--repo", path, "--write-baseline", "probe.json"];
        let mut command = vec!["check-docs-policy"];
        command.extend(args);
        let result = cli(cwd, &command, "");
        assert_eq!(result.code, 2);
        assert!(
            result
                .stderr
                .contains("--repo must name an existing directory")
        );
        assert!(!repo.path("probe.json").exists());
    };
    check(&sibling);
    #[cfg(windows)]
    check(&format!(
        "{}{sibling}",
        cwd.components()
            .next()
            .unwrap()
            .as_os_str()
            .to_str()
            .unwrap()
    ));
}

#[test]
fn an_empty_repository_does_not_select_the_working_directory() {
    let repo = make_clean_repo();
    repo.write("probe.json", "keep");
    let args = ["--repo", "", "--write-baseline", "probe.json"];
    let mut command = vec!["check-docs-policy"];
    command.extend(args);
    let result = cli(repo.root(), &command, "");
    assert_eq!(result.code, 2);
    assert!(result.stderr.contains("--repo"));
    assert_eq!(std::fs::read(repo.path("probe.json")).unwrap(), b"keep");
}

#[cfg(unix)]
#[test]
fn a_broken_target_cannot_become_valid_by_collapsing_parents() {
    use std::os::unix::fs::symlink;
    let repo = make_clean_repo();
    symlink("README.md/x/..", repo.path("bad")).unwrap();
    symlink("docs/guide.md/x/..", repo.path("bad-guide")).unwrap();
    repo.write("docs/guide.md", valid_doc("Guide", "[broken](../bad)"));
    let index = std::fs::read_to_string(repo.path("docs/INDEX.md")).unwrap();
    repo.write(
        "docs/INDEX.md",
        index.replace("(guide.md)", "(../bad-guide)"),
    );
    let (code, out, _) = run_cli(&["--repo", &repo.root().to_string_lossy()]);
    assert_eq!(code, 1);
    assert!(out.contains("broken-link: docs/guide.md: target does not exist: ../bad"));
    assert!(out.contains("broken-link: docs/INDEX.md: target does not exist: ../bad-guide"));
    assert!(out.contains("unindexed-document: docs/guide.md:"));
    symlink("cycle", repo.path("cycle")).unwrap();
    symlink("missing/../self", repo.path("self")).unwrap();
    let root = repo.root().to_string_lossy();
    for link in [
        "../bad/../cycle",
        "../missing/../cycle",
        "../bad/../cycle/../..",
        "../self",
    ] {
        repo.write(
            "docs/guide.md",
            valid_doc("Guide", &format!("[broken]({link})")),
        );
        let (code, out, _) = run_cli(&["--repo", &root]);
        assert_eq!(code, 1);
        assert!(out.contains("broken-link: docs/guide.md: target "));
    }
    repo.write("probe.json", "keep");
    for link in ["../cycle", "../cycle/../.."] {
        repo.write(
            "docs/guide.md",
            valid_doc("Guide", &format!("[loop]({link})")),
        );
        let args = ["--repo", &root, "--write-baseline", "probe.json"];
        assert_eq!(run_cli(&args).0, 2);
        assert_eq!(std::fs::read(repo.path("probe.json")).unwrap(), b"keep");
    }
}

#[cfg(windows)]
#[test]
fn a_missing_file_below_a_case_variant_of_the_root_is_not_an_escape() {
    let repo = make_clean_repo();
    let root = repo.root();
    let name = root.file_name().unwrap().to_string_lossy().to_uppercase();
    let link = format!("../../{name}/absent.md");
    repo.write(
        "docs/guide.md",
        valid_doc("Guide", &format!("[missing]({link})")),
    );
    let (code, out, _) = run_cli(&["--repo", &root.to_string_lossy()]);
    assert_eq!(code, 1);
    assert!(out.contains("broken-link: docs/guide.md: target does not exist:"));
}

#[cfg(unix)]
#[test]
fn broken_link_baselines_are_interchangeable_after_aliases_and_long_chains() {
    use std::os::unix::fs::symlink;
    let repo = make_clean_repo();
    symlink("cycle", repo.path("cycle")).unwrap();
    symlink("cycle/../..", repo.path("alias")).unwrap();
    for i in 0..40 {
        symlink(
            format!("missing/../link{}", i + 1),
            repo.path(&format!("link{i}")),
        )
        .unwrap();
    }
    symlink("../absent", repo.path("link40")).unwrap();
    let links = ["../missing/../alias", "../link0"];
    repo.write(
        "docs/guide.md",
        valid_doc("Guide", "[alias](../missing/../alias) [chain](../link0)"),
    );
    let root = repo.root().to_string_lossy();
    let (code, out, _) = run_cli(&["--repo", &root]);
    assert_eq!(code, 1);
    for link in links {
        assert!(out.contains(&format!("target escapes repository: {link}")));
    }
    let mut config = base_config();
    config["baseline"] = json!("old.json");
    repo.write("docs-standard.json", config.to_string());
    let rust = cli(
        repo.root(),
        &["check-docs-policy", "--write-baseline", "old.json"],
        "",
    );
    assert_eq!(rust.code, 0);
    let check = ["--repo", &root, "--json"];
    assert_eq!(run_cli(&check).0, 0);
}

#[test]
fn root_index_exemption_is_literal_and_links_through_files_are_broken() {
    let repo = make_clean_repo();
    let mut config = base_config();
    repo.write(
        "docs/HOME.md",
        "# Home\n[old](INDEX.md) [bad](../README.md/x) [nul](bad%00.md)\n",
    );
    for (index, missing) in [("./docs/HOME.md", true), ("docs/HOME.md", false)] {
        config["root_index"] = json!(index);
        repo.write("docs-standard.json", config.to_string());
        let (code, out, _) = run_cli(&["--repo", &repo.root().to_string_lossy()]);
        assert_eq!(code, 1);
        assert_eq!(
            out.contains("missing-section: docs/HOME.md: missing section: Purpose"),
            missing
        );
        assert!(out.contains("broken-link: docs/HOME.md: target does not exist: ../README.md/x"));
        assert!(out.contains("broken-link: docs/HOME.md: target does not exist: bad%00.md"));
    }
}

#[test]
fn heading_separators_use_unicode_whitespace() {
    let repo = make_clean_repo();
    for separator in ['\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}', '\u{2003}'] {
        let guide =
            valid_doc("Guide", "").replace("`Related` _docs_", &format!("Related{separator}docs"));
        repo.write("docs/guide.md", guide);
        let (code, out, _) = run_cli(&["--repo", &repo.root().to_string_lossy()]);
        let missing = !separator.is_whitespace();
        assert_eq!(code, i32::from(missing));
        assert_eq!(out.contains("missing-section"), missing);
    }
}

// The macOS runner rejects non-UTF-8 names at file creation.
#[cfg(any(target_os = "linux", windows))]
#[test]
fn a_legacy_finding_cannot_hide_a_different_native_filename() {
    let repo = make_clean_repo();
    let root = repo.root().to_string_lossy();
    let mut config = base_config();
    config["baseline"] = json!("old.json");
    repo.write("docs-standard.json", config.to_string());
    #[cfg(target_os = "linux")]
    let (display, other) = {
        use std::os::unix::ffi::OsStrExt;
        (
            "docs/stubs/\u{fffd}\u{fffd}.md",
            std::ffi::OsStr::from_bytes(b"\xe2\x82.md"),
        )
    };
    #[cfg(windows)]
    let (display, other) = {
        use std::os::windows::ffi::OsStringExt;
        (
            "docs/stubs/\u{fffd}.md",
            std::ffi::OsString::from_wide(&[0xd800, 46, 109, 100]),
        )
    };
    repo.write(display, "# Incomplete\n");
    let write = ["--repo", &root, "--write-baseline", "old.json"];
    assert_eq!(run_cli(&write).0, 0);
    repo.write(display, valid_doc("Fixed", ""));
    std::fs::write(repo.path("docs/stubs").join(other), "# Incomplete\n").unwrap();
    let args = ["--repo", &root, "--json"];
    let (code, out, _) = run_cli(&args);
    assert_eq!(code, 1);
    assert!(out.contains("missing section: Purpose"));
    let written = cli(
        repo.root(),
        &[
            "check-docs-policy",
            "--repo",
            &root,
            "--write-baseline",
            "old.json",
        ],
        "",
    );
    assert_eq!(written.code, 0);
    assert_eq!(run_cli(&args).0, 0);
    let baseline: Value =
        serde_json::from_slice(&std::fs::read(repo.path("old.json")).unwrap()).unwrap();
    let expected_prefix = if cfg!(windows) {
        "//utf16/"
    } else {
        "//bytes/"
    };
    let findings = baseline["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert!(
        findings
            .iter()
            .all(|f| f["path"].as_str().unwrap().starts_with(expected_prefix)),
        "expected reversible native finding key: {baseline}"
    );
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn validate_native_document_names_without_reopening_their_display_text() {
    let repo = make_clean_repo();
    let display = "docs/stubs/\u{fffd}.md";
    repo.write(display, valid_doc("Valid", ""));
    #[cfg(target_os = "linux")]
    let name = {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(b"\xff.md")
    };
    #[cfg(windows)]
    let name = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&[0xd800, 46, 109, 100])
    };
    let other = repo.path("docs/stubs").join(name);
    std::fs::write(&other, "# Incomplete\n").unwrap();
    let root = repo.root().to_string_lossy();
    let args = ["--repo", &root];
    let result = cli(repo.root(), &["check-docs-policy", "--repo", &root], "");
    assert_eq!(result.code, 1);
    assert!(result.stdout.contains("Purpose"));
    std::fs::write(&other, valid_doc("Other", "")).unwrap();
    std::fs::remove_file(repo.path(display)).unwrap();
    let mut config = base_config();
    for owner in [display, "docs/stubs/*\u{fffd}.md", "docs/stubs/?.md"] {
        config["coverage"][0]["docs"] = json!([owner]);
        repo.write("docs-standard.json", config.to_string());
        let (code, out, _) = run_cli(&args);
        let missing = owner.contains('\u{fffd}');
        assert_eq!(code, i32::from(missing));
        assert_eq!(out.contains("missing-coverage-owner"), missing);
    }
}

#[cfg(unix)]
#[test]
fn validate_coverage_owners_and_resolve_link_prefixes_before_parents() {
    use std::os::unix::fs::symlink;

    let repo = make_clean_repo();
    let root = repo.root().to_string_lossy().into_owned();
    symlink("missing", repo.path("owner.md")).unwrap();
    let mut config = base_config();
    config["coverage"][0]["docs"] = json!(["owner.md"]);
    repo.write("docs-standard.json", config.to_string());
    assert_eq!(run_cli(&["--repo", &root]).0, 2);
    repo.write("docs-standard.json", base_config().to_string());
    let outside = support::tempdir();
    std::fs::write(outside.path().join("ok"), "").unwrap();
    symlink(outside.path(), repo.path("out")).unwrap();
    repo.write(
        "docs/guide.md",
        valid_doc("Guide", "[link](../out/missing/../ok)"),
    );
    let (code, out, _) = run_cli(&["--repo", &root]);
    assert_eq!(code, 1);
    assert!(out.contains("target escapes repository"));
    symlink("../absent", repo.path("dangling")).unwrap();
    repo.write(
        "docs/guide.md",
        valid_doc("Guide", "[link](../dangling/missing/../../README.md)"),
    );
    let (code, out, _) = run_cli(&["--repo", &root]);
    assert_eq!(code, 1);
    assert!(out.contains("target escapes repository"));
}

#[cfg(unix)]
#[test]
fn reject_linked_documents_indexes_directories_and_baseline_parents() {
    use std::os::unix::fs::symlink;

    let outside = support::tempdir();
    for name in [
        "docs/.note.md",
        "docs/sub/INDEX.md",
        "docs/archive",
        "docs-standard.json",
    ] {
        let repo = make_clean_repo();
        let path = repo.path(name);
        if path.is_file() {
            std::fs::remove_file(&path).unwrap();
        }
        symlink(outside.path(), path).unwrap();
        let (code, _, err) = run_cli(&["--repo", &repo.root().to_string_lossy()]);
        assert_eq!(code, 2);
        assert!(err.contains("symbolic links"), "{err}");
    }
    let repo = make_clean_repo();
    symlink(outside.path(), repo.path("out")).unwrap();
    for dest in ["out/result.json", "out/missing/../result.json"] {
        let (code, _, _) = run_cli(&[
            "--repo",
            &repo.root().to_string_lossy(),
            "--write-baseline",
            dest,
        ]);
        assert_eq!(code, 2);
        assert!(!outside.path().join("result.json").exists());
    }
}

#[test]
fn baseline_destination_requires_a_directory_in_the_checkout() {
    let repo = make_clean_repo();
    let root = repo.root().to_string_lossy().into_owned();
    for dest in [".", "missing/../result.json"] {
        assert_eq!(run_cli(&["--repo", &root, "--write-baseline", dest]).0, 2);
    }
    assert!(!repo.path("result.json").exists());
    assert_eq!(
        run_cli(&["--repo", &root, "--config", "./docs-standard.json"]).0,
        0
    );
}

#[test]
fn missing_docs_root_and_validation_errors() {
    let repo = Repo::new();
    let root = repo.root().to_string_lossy().into_owned();

    // Missing config
    let (code, _, err) = run_cli(&["--repo", &root]);
    assert_eq!(code, 2);
    assert!(err.contains("missing configuration"));

    // Missing docs_root + missing required path
    let mut cfg = base_config();
    cfg["coverage"] = json!([]);
    repo.write("docs-standard.json", cfg.to_string());
    let (code, out, _) = run_cli(&["--repo", &root]);
    assert_eq!(code, 1);
    let (jcode, jout, _) = run_cli(&["--repo", &root, "--json"]);
    assert_eq!(jcode, 1);
    assert!(jout.contains("\"passed\": false"));
    assert!(out.contains("missing-docs-root: docs"));
    assert!(out.contains("missing-required-path: README.md"));

    // Duplicate JSON key, non-object root, float/negative/bool version, unknown field
    for (raw, expected) in [
        (
            r#"{"version": 1, "version": 1}"#,
            "duplicate JSON key: version",
        ),
        ("[]", "configuration root must be an object"),
        (r#"{"version": 1.0}"#, "unsupported configuration version"),
        (r#"{"version": -1}"#, "unsupported configuration version"),
        (r#"{"version": true}"#, "unsupported configuration version"),
    ] {
        repo.write("docs-standard.json", raw);
        let (code, _, err) = run_cli(&["--repo", &root]);
        assert_eq!(code, 2);
        assert!(err.contains(expected), "got: {err}");
    }

    let mut bad = base_config();
    bad["unexpected"] = json!(true);
    repo.write("docs-standard.json", bad.to_string());
    let (code, _, err) = run_cli(&["--repo", &root]);
    assert_eq!(code, 2);
    assert!(err.contains("unknown field(s)"));

    let mut bad_profile = base_config();
    bad_profile["profile"] = json!("");
    repo.write("docs-standard.json", bad_profile.to_string());
    let (code, _, err) = run_cli(&["--repo", &root]);
    assert_eq!(code, 2);
    assert!(err.contains("profile must be a non-empty string"));

    let mut bad_fi = base_config();
    bad_fi["folder_index"] = json!("sub/INDEX.md");
    repo.write("docs-standard.json", bad_fi.to_string());
    let (code, _, err) = run_cli(&["--repo", &root]);
    assert_eq!(code, 2);
    assert!(err.contains("folder_index must be a single file name"));

    let mut bad_bl = base_config();
    bad_bl["baseline"] = json!("");
    repo.write("docs-standard.json", bad_bl.to_string());
    let (code, _, err) = run_cli(&["--repo", &root]);
    assert_eq!(code, 2);
    assert!(err.contains("baseline must be a non-empty string"));

    let mut bad_req = base_config();
    bad_req["required_paths"] = json!([""]);
    repo.write("docs-standard.json", bad_req.to_string());
    let (code, _, err) = run_cli(&["--repo", &root]);
    assert_eq!(code, 2);
    assert!(err.contains("required_paths must contain non-empty strings"));

    let mut bad_req_type = base_config();
    bad_req_type["required_paths"] = json!("not-a-list");
    repo.write("docs-standard.json", bad_req_type.to_string());
    let (code, _, err) = run_cli(&["--repo", &root]);
    assert_eq!(code, 2);
    assert!(err.contains("required_paths must contain non-empty strings"));

    // Non-git directory fails --working-tree cleanly with exit 2
    let non_git = tempfile::tempdir().unwrap();
    let ng_root = non_git.path().to_string_lossy().into_owned();
    std::fs::write(
        non_git.path().join("docs-standard.json"),
        base_config().to_string(),
    )
    .unwrap();
    let (code, _, _) = run_cli(&["--repo", &ng_root, "--working-tree"]);
    assert_eq!(code, 2);

    for (cov, expected) in [
        (json!("nope"), "coverage must be an array"),
        (json!([1]), "coverage[1] must be an object"),
        (
            json!([{"paths": ["a"], "docs": ["b"], "extra": 1}]),
            "unknown field(s)",
        ),
        (
            json!([{"paths": ["a"], "docs": []}]),
            "coverage[1] requires paths and docs",
        ),
    ] {
        let mut c = base_config();
        c["coverage"] = cov;
        repo.write("docs-standard.json", c.to_string());
        let (code, _, err) = run_cli(&["--repo", &root]);
        assert_eq!(code, 2);
        assert!(err.contains(expected), "got: {err}");
    }

    // Path traversal / empty / absolute config
    for bad_cfg in ["", "../outside.json", "/abs.json"] {
        let (code, _, _) = run_cli(&["--repo", &root, "--config", bad_cfg]);
        assert_eq!(code, 2);
    }

    // Baseline file validation errors
    let mut with_bl = base_config();
    with_bl["baseline"] = json!("b.json");
    repo.write("docs-standard.json", with_bl.to_string());
    let (code, _, err) = run_cli(&["--repo", &root]);
    assert_eq!(code, 2);
    assert!(err.contains("missing documentation baseline"));

    for (content, expected) in [
        ("[]", "unsupported documentation baseline"),
        (
            r#"{"version": true, "findings": []}"#,
            "unsupported documentation baseline",
        ),
        (
            r#"{"version": 2, "findings": []}"#,
            "unsupported documentation baseline",
        ),
        (
            r#"{"version": 1, "findings": "no"}"#,
            "findings must be an array",
        ),
        (
            r#"{"version": 1, "findings": [1]}"#,
            "finding 1 must be an object",
        ),
        (
            r#"{"version": 1, "findings": [{"code": "a", "path": "b", "message": "c", "x": 1}]}"#,
            "unknown field(s)",
        ),
        (
            r#"{"version": 1, "findings": [{"code": "a"}]}"#,
            "finding 1 is incomplete",
        ),
    ] {
        repo.write("b.json", content);
        let (code, _, err) = run_cli(&["--repo", &root]);
        assert_eq!(code, 2);
        assert!(err.contains(expected), "got: {err}");
    }
}

#[test]
fn edge_cases_and_io_errors() {
    let repo = make_clean_repo();
    let root = repo.root().to_string_lossy().into_owned();
    repo.write(
        "docs/INDEX.md",
        "# Docs\n- [Ext](https://example.com)\n- [Guide](guide%2Emd)\n- [Sub](sub/INDEX.md)\n- [ADR](adr/INDEX.md)\n",
    );
    repo.write("docs/notes.txt", "ignored non-md\n");
    repo.commit("init");
    repo.write("src/app.py", "x = 2\n");
    repo.write("docs/guide.md", valid_doc("Guide", "Updated.\n"));
    let (code, _, _) = run_cli(&["--repo", &root, "--working-tree"]);
    assert_eq!(code, 0);

    let mut cfg = base_config();
    cfg["docs_root"] = json!("README.md");
    repo.write("docs-standard.json", cfg.to_string());
    let (code, _, _) = run_cli(&["--repo", &root]);
    assert_eq!(code, 1);
}

fn canonical_display(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap();
    let text = resolved.to_string_lossy();
    #[cfg(windows)]
    if let Some(stripped) = text.strip_prefix(r"\\?\") {
        return stripped.to_owned();
    }
    text.into_owned()
}

#[test]
fn matches_the_frozen_python_answers() {
    let frozen: Value = serde_json::from_str(PARITY).unwrap();
    let bases = frozen["bases"].as_object().unwrap();
    let cases = frozen["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 36);

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let repo = Repo::new();
        let base_key = case["base"].as_str().unwrap();
        for (rel, content) in bases[base_key].as_object().unwrap() {
            repo.write(rel, content.as_str().unwrap());
        }
        if let Some(files) = case.get("files").and_then(Value::as_object) {
            for (rel, content) in files {
                repo.write(rel, content.as_str().unwrap());
            }
        }
        let mut base_sha = String::new();
        if let Some(git_spec) = case.get("git").and_then(Value::as_object) {
            base_sha = repo.commit("initial");
            if let Some(commits) = git_spec.get("commits").and_then(Value::as_array) {
                for (idx, commit) in commits.iter().enumerate() {
                    if let Some(moves) = commit.get("mv").and_then(Value::as_array) {
                        for pair in moves {
                            let arr = pair.as_array().unwrap();
                            repo.git(&["mv", arr[0].as_str().unwrap(), arr[1].as_str().unwrap()]);
                        }
                    }
                    if let Some(removes) = commit.get("rm").and_then(Value::as_array) {
                        for path in removes {
                            repo.git(&["rm", "-q", path.as_str().unwrap()]);
                        }
                    }
                    if let Some(files) = commit.get("files").and_then(Value::as_object) {
                        for (rel, content) in files {
                            repo.write(rel, content.as_str().unwrap());
                        }
                    }
                    repo.commit(&format!("step {}", idx + 1));
                }
            }
            if let Some(working) = git_spec.get("working_files").and_then(Value::as_object) {
                for (rel, content) in working {
                    repo.write(rel, content.as_str().unwrap());
                }
            }
        }
        let root_str = repo.root().to_string_lossy().into_owned();
        let resolved: Vec<String> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| {
                arg.as_str()
                    .unwrap()
                    .replace("{repo}", &root_str)
                    .replace("{base}", &base_sha)
            })
            .collect();
        let arg_refs: Vec<&str> = resolved.iter().map(String::as_str).collect();
        let (code, out, err) = run_cli(&arg_refs);
        let expected_code = case["code"].as_i64().unwrap() as i32;
        assert_eq!(code, expected_code, "{name}: stderr={err}");

        if expected_code != 2 {
            assert_eq!(err, case["stderr"].as_str().unwrap(), "{name}: stderr");
            if let Some(expected_json) = case.get("json") {
                let mut parsed: Value = serde_json::from_str(&out).unwrap();
                assert_eq!(
                    parsed["repository"].as_str().unwrap(),
                    canonical_display(repo.root()),
                    "{name}: repository"
                );
                parsed["repository"] = json!("{repo}");
                assert_eq!(&parsed, expected_json, "{name}: json");
            } else {
                assert_eq!(out, case["stdout"].as_str().unwrap(), "{name}: stdout");
            }
        } else {
            assert!(out.is_empty(), "{name}: expected empty stdout, got {out}");
            let expected_err = case["stderr"].as_str().unwrap();
            if name == "error_bool_version" {
                assert!(
                    err.starts_with(
                        "documentation check failed: unsupported configuration version:"
                    ),
                    "{name}: unexpected stderr {err}"
                );
            } else if name == "error_duplicate_key" {
                assert!(
                    err.starts_with(expected_err.trim_end()),
                    "{name}: expected prefix {expected_err:?}, got {err:?}"
                );
            } else {
                assert_eq!(err, expected_err, "{name}: stderr");
            }
        }

        if let Some(bp) = case.get("write_baseline_path").and_then(Value::as_str) {
            let written: Value =
                serde_json::from_slice(&std::fs::read(repo.path(bp)).unwrap()).unwrap();
            assert_eq!(&written, &case["written_baseline"], "{name}: baseline");
        }
    }
}

#[cfg(unix)]
#[test]
fn rejects_non_regular_files_and_unreadable_directories() {
    use std::os::unix::fs::PermissionsExt;

    let repo = make_clean_repo();
    let root = repo.root().to_string_lossy().into_owned();
    let fifo = repo.path("docs/pipe.md");
    let status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo failed to start");
    assert!(status.success());
    let (code, _, err) = run_cli(&["--repo", &root]);
    assert_eq!(code, 2);
    assert!(err.contains("regular file"), "{err}");
    std::fs::remove_file(&fifo).unwrap();

    for dir in ["docs", "src"] {
        let blocked = repo.path(dir);
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let actually_blocked = std::fs::read_dir(&blocked).is_err();
        let outcome = run_cli(&["--repo", &root]);
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if actually_blocked {
            assert_eq!(outcome.0, 2, "{dir}: expected exit 2, got {}", outcome.0);
            assert!(
                outcome.2.contains("documentation check failed:"),
                "{dir}: {}",
                outcome.2
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn workflow_wraps_checker_output_and_preserves_status() {
    let workflow_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".github")
        .join("workflows")
        .join("docs-policy.yml");
    let workflow = std::fs::read_to_string(workflow_path).unwrap();
    let raw_step = workflow.rsplit_once("        run: |\n").unwrap().1;
    let indent = raw_step
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start().len())
        .min()
        .unwrap_or(0);
    let step: String = raw_step
        .lines()
        .map(|line| {
            if line.len() >= indent {
                &line[indent..]
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");

    let workspace = support::tempdir();
    let consumer = workspace.path().join("consumer");
    let scripts = workspace.path().join("policy").join("scripts");
    std::fs::create_dir_all(&scripts).unwrap();

    let clean = make_clean_repo();
    for entry in [
        "README.md",
        "src/app.py",
        "docs/INDEX.md",
        "docs/guide.md",
        "docs/sub/INDEX.md",
        "docs/sub/topic.md",
        "docs/adr/INDEX.md",
        "docs/adr/0001.md",
        "docs/stubs/draft.md",
        "docs/.hidden/note.md",
    ] {
        let dest = consumer.join(entry);
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::fs::copy(clean.path(entry), dest).unwrap();
    }
    let mut prof_cfg = base_config();
    prof_cfg["profile"] = json!("first\n::notice::profile");
    std::fs::write(consumer.join("docs-standard.json"), prof_cfg.to_string()).unwrap();
    let mut find_cfg = base_config();
    find_cfg["required_paths"] = json!(["missing.md"]);
    std::fs::write(consumer.join("finding.json"), find_cfg.to_string()).unwrap();

    std::fs::write(
        scripts.join("gates.sh"),
        "release_policy_bin() {\n\
         if [ -n \"${RELEASE_POLICY_BIN:-}\" ]; then echo 'override leaked' >&2; return 99; fi\n\
         printf '%s\\n' \"$TEST_RP_BIN\"\n\
         }\n",
    )
    .unwrap();

    for (config, expected, needle) in [
        ("docs-standard.json", 0, "::notice::profile"),
        ("finding.json", 1, "missing-required-path"),
        ("missing.json", 2, "missing configuration"),
    ] {
        let out = Command::new("bash")
            .args(["-c", &step])
            .current_dir(&consumer)
            .env("GITHUB_WORKSPACE", workspace.path())
            .env("RELEASE_POLICY_BIN", "/nonexistent/poison")
            .env("TEST_RP_BIN", env!("CARGO_BIN_EXE_release-policy"))
            .env("DOCS_CONFIG", config)
            .env("DOCS_CHANGED_FROM", "")
            .env("DOCS_JSON", "false")
            .output()
            .expect("bash workflow step failed to start");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(expected),
            "{config}: stdout={stdout} stderr={stderr}"
        );
        let lines: Vec<&str> = stdout.lines().collect();
        assert!(lines.len() >= 2, "{config}: stdout={stdout}");
        let marker = lines[0]
            .strip_prefix("::stop-commands::")
            .unwrap_or_else(|| panic!("{config}: missing stop-commands marker: {stdout}"));
        assert_eq!(marker.len(), 36, "{config}: {marker}");
        assert_eq!(*lines.last().unwrap(), format!("::{marker}::"), "{config}");
        let combined = format!("{}\n{stderr}", lines[1..lines.len() - 1].join("\n"));
        assert!(
            combined.contains(needle),
            "{config}: expected {needle} in {combined}"
        );
    }
}
