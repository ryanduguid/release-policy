// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit and CLI tests for `release-policy repin`.
mod support;

use std::path::{Path, PathBuf};

use release_policy::{repin, repin_issue};
use support::cli;

const OLD: &str = "1111111111111111111111111111111111111111";
const NEW: &str = "2222222222222222222222222222222222222222";
const OTHER: &str = "3333333333333333333333333333333333333333";

fn opts(repo: &Path, to: &str, families: &[&str], check: bool) -> repin::Options {
    repin::Options {
        repo: repo.to_path_buf(),
        to: to.to_owned(),
        families: families.iter().map(|s| (*s).to_owned()).collect(),
        check,
    }
}

fn write_file(root: &Path, rel: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    path
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

fn uses(wf: &str, sha: &str) -> String {
    format!("ryanduguid/release-policy/.github/workflows/{wf}@{sha}")
}

#[test]
fn rejects_invalid_sha_and_unknown_family() {
    let dir = support::tempdir();
    write_file(dir.path(), ".github/workflows/release.yml", "");
    let (upper, non_hex, with_nl) = ("A".repeat(40), "z".repeat(40), format!("{NEW}\n"));
    for bad in ["short", &upper, &non_hex, &with_nl] {
        let out = cli(dir.path(), &["repin", "--to", bad], "");
        assert_eq!(out.code, 2, "expected exit 2 for {bad:?}: {}", out.stderr);
        assert!(out.stderr.contains("40-hex"), "{}", out.stderr);
        let err = repin::run(&opts(dir.path(), bad, &[], false))
            .err()
            .unwrap();
        assert!(err.contains("40-hex"), "{err}");
    }
    let out = cli(dir.path(), &["repin", "--to", NEW, "--family", "nope"], "");
    assert_eq!(out.code, 2, "{}", out.stderr);
    assert!(out.stderr.contains("unknown family"), "{}", out.stderr);
    let err = repin::run(&opts(dir.path(), NEW, &["nope"], false))
        .err()
        .unwrap();
    assert!(err.contains("unknown family"), "{err}");
}

#[test]
fn default_families_skip_attribution_virustotal_and_non_family_pins() {
    let dir = support::tempdir();
    let release = format!(
        "jobs:\n  py:\n    uses: {} # v0.19.0\n  arc:\n    uses: {}\n  bin:\n    uses: {}   \n\
         \n  skl:\n    uses: {} # old\n  vrf:\n    uses: {}\n  doc:\n    - uses: {} # stale\n\
         \x20 # uses: {}\n  other:\n    uses: example/release-policy/.github/workflows/release-binary.yml@{OLD}\n\
         \x20 sec:\n    uses: ryanduguid/release-policy/.github/actions/secrets-scan@{OLD}\n\
         \x20 env:\n    POLICY_VERSION: {OLD}\n    CHECK_LLMS_VERSION: {OLD}\n",
        uses("release-python.yml", OLD),
        uses("release-archive.yml", OLD),
        uses("release-binary.yml", OLD),
        uses("release-skills.yml", OLD),
        uses("verify-skills.yml", OLD),
        uses("docs-policy.yml", OLD),
        uses("release-binary.yml", OLD),
    );
    let opt_in = format!(
        "jobs:\n  attr:\n    uses: {} # keep\n  vt:\n    uses: {} # keep\n",
        uses("attribution-policy.yml", OLD),
        uses("virustotal-release.yml", OLD),
    );
    let release_path = write_file(dir.path(), ".github/workflows/all.yml", &release);
    let opt_in_path = write_file(dir.path(), ".github/workflows/opt-in.yml", &opt_in);
    write_file(
        dir.path(),
        ".github/workflows/ignored.yaml",
        uses("release-binary.yml", OLD),
    );
    std::fs::create_dir_all(dir.path().join(".github/workflows/nested.yml")).unwrap();

    let report = repin::run(&opts(dir.path(), NEW, &[], false)).unwrap();
    assert_eq!(report.files, vec![(".github/workflows/all.yml".into(), 6)]);
    assert_eq!(report.baseline_updates, 0);

    let updated = read(&release_path);
    for wf in [
        "release-python.yml",
        "release-archive.yml",
        "release-binary.yml",
        "release-skills.yml",
        "verify-skills.yml",
        "docs-policy.yml",
    ] {
        assert!(
            updated.contains(&format!("{}\n", uses(wf, NEW))),
            "{wf}:\n{updated}"
        );
    }
    assert!(updated.contains(&format!("# uses: {}", uses("release-binary.yml", OLD))));
    assert!(updated.contains(&format!(
        "example/release-policy/.github/workflows/release-binary.yml@{OLD}"
    )));
    assert!(updated.contains(&format!(".github/actions/secrets-scan@{OLD}")));
    assert!(updated.contains(&format!("POLICY_VERSION: {OLD}")));
    assert!(updated.contains(&format!("CHECK_LLMS_VERSION: {OLD}")));
    assert_eq!(read(&opt_in_path), opt_in);
}

#[test]
fn explicit_families_update_only_named_and_strip_same_sha_comment() {
    let dir = support::tempdir();
    let wf = format!(
        "jobs:\n  attr:\n    uses: {} # old\n  vt:\n    uses: {} # stale-comment\n  bin:\n    uses: {}\n",
        uses("attribution-policy.yml", OLD),
        uses("virustotal-release.yml", NEW),
        uses("release-binary.yml", OLD),
    );
    let path = write_file(dir.path(), ".github/workflows/checks.yml", wf);
    let report = repin::run(&opts(
        dir.path(),
        NEW,
        &["attribution", "attribution", "virustotal-release"],
        false,
    ))
    .unwrap();
    assert_eq!(
        report.files,
        vec![(".github/workflows/checks.yml".into(), 2)]
    );
    let got = read(&path);
    assert!(got.contains(&format!("{}\n", uses("attribution-policy.yml", NEW))));
    assert!(got.contains(&format!("{}\n", uses("virustotal-release.yml", NEW))));
    assert!(got.contains(&format!("{}\n", uses("release-binary.yml", OLD))));
    assert!(!got.contains("# stale-comment"));
    let second = repin::run(&opts(
        dir.path(),
        NEW,
        &["attribution", "virustotal-release"],
        false,
    ))
    .unwrap();
    assert!(second.files.is_empty());
    assert_eq!(
        second.format(NEW, false),
        format!("pins are current at {NEW}\n")
    );
}

#[test]
fn rewrites_manual_checkout_with_blocks_in_release_dash_workflows() {
    let dir = support::tempdir();
    let co = "uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1";
    let release_dash = format!(
        "jobs:\n  build:\n    steps:\n\
         \x20     - name: Ref before repo and sparse scalar\n        {co} # v7.0.1\n        id: policy\n\
         \x20       env:\n          LIST:\n            - item\n        with:\n\
         \x20         # pinned policy commit\n          ref: '{OLD}' # old\n\
         \x20         sparse-checkout: |\n            repository: ryanduguid/other\n            ref: {OTHER}\n\
         \x20         repository: \"ryanduguid/release-policy\" # ok\n          persist-credentials: false\n\
         \x20     - name: Double quoted ref after repo\n        {co}\n        with:\n\
         \x20         repository: ryanduguid/release-policy\n          ref: \"{OLD}\"\n\
         \x20     - name: Mismatched repo quotes\n        {co}\n        with:\n\
         \x20         repository: 'ryanduguid/release-policy\"\n          ref: {OTHER}\n\
         \x20     - name: Override repo\n        {co}\n        with:\n\
         \x20         repository: ryanduguid/release-policy\n          repository: ryanduguid/other\n\
         \x20         ref: {OTHER}\n\
         \x20     - {co}\n        with:\n          repository: 'ryanduguid/release-policy'\n          ref: {NEW}\n\
         \x20     - {co}\n        uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0\n\
         \x20       with:\n          repository: ryanduguid/release-policy\n          ref: {OTHER}\n\
         \x20     - name: Empty with\n        {co}\n        with:\n\n\
         \x20     - name: No ref\n        {co}\n        with:\n          repository: ryanduguid/release-policy\n\
         \x20     - {co}\n        with:\n          ref: {OTHER}\n"
    );
    let non_release = format!(
        "jobs:\n  check:\n    steps:\n      - {co}\n        with:\n\
         \x20         repository: ryanduguid/release-policy\n          ref: {OLD}\n"
    );
    let release_path = write_file(
        dir.path(),
        ".github/workflows/release-extra.yml",
        &release_dash,
    );
    let ci_path = write_file(dir.path(), ".github/workflows/ci.yml", &non_release);
    let plain_release = write_file(dir.path(), ".github/workflows/release.yml", &non_release);

    let skip = repin::run(&opts(dir.path(), NEW, &["docs-policy"], false)).unwrap();
    assert!(skip.files.is_empty());
    assert_eq!(read(&release_path), release_dash);

    let report = repin::run(&opts(dir.path(), NEW, &["release-binary"], false)).unwrap();
    assert_eq!(
        report.files,
        vec![(".github/workflows/release-extra.yml".into(), 2)]
    );
    let got = read(&release_path);
    assert!(got.contains(&format!("ref: '{NEW}'\n")));
    assert!(got.contains(&format!("ref: \"{NEW}\"\n")));
    assert_eq!(got.matches(&format!("ref: {OTHER}")).count(), 5);
    assert!(!got.contains(&format!("ref: '{OLD}'")));
    assert!(!got.contains(&format!("ref: \"{OLD}\"")));
    assert_eq!(read(&ci_path), non_release);
    assert_eq!(read(&plain_release), non_release);
}

#[test]
fn preserves_lf_crlf_trailing_newline_and_permissions() {
    let dir = support::tempdir();
    let lf = format!("jobs:\n  a:\n    uses: {}", uses("release-binary.yml", OLD));
    let crlf = format!(
        "jobs:\r\n  a:\r\n    uses: {} # old\r\n",
        uses("release-python.yml", OLD)
    );
    let lf_path = write_file(dir.path(), ".github/workflows/a-lf.yml", &lf);
    let crlf_path = write_file(dir.path(), ".github/workflows/b-crlf.yml", &crlf);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&lf_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let report = repin::run(&opts(dir.path(), NEW, &[], false)).unwrap();
    assert_eq!(
        report.files,
        vec![
            (".github/workflows/a-lf.yml".into(), 1),
            (".github/workflows/b-crlf.yml".into(), 1),
        ]
    );
    let (got_lf, got_crlf) = (read(&lf_path), read(&crlf_path));
    assert!(!got_lf.contains('\r') && !got_lf.ends_with('\n') && got_lf.ends_with(NEW));
    assert!(got_crlf.ends_with(&format!("{NEW}\r\n")) && got_crlf.matches("\r\n").count() == 3);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&lf_path).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }
}

#[test]
fn check_mode_checks_workflows_and_baseline_without_writing() {
    let dir = support::tempdir();
    let wf = format!(
        "jobs:\n  r:\n    uses: {}\n",
        uses("release-binary.yml", OLD)
    );
    let wf_path = write_file(dir.path(), ".github/workflows/release.yml", &wf);
    let old_digest = repin_issue::canonical_digest(wf.as_bytes());
    let baseline = format!(
        "CANONICAL_SHA256 = {{\n    \".github/workflows/release.yml\": \"{old_digest}\",\n}}\n"
    );
    let baseline_path = write_file(dir.path(), repin_issue::BASELINE, &baseline);

    let out = cli(dir.path(), &["repin", "--to", NEW, "--check"], "");
    assert_eq!(out.code, 1, "{}", out.stderr);
    assert_eq!(
        out.stdout,
        ".github/workflows/release.yml: 1 stale pin(s)\ntests/test_repository_baseline.sh: 1 stale digest(s)\n"
    );
    assert_eq!(read(&wf_path), wf);
    assert_eq!(read(&baseline_path), baseline);

    let apply = cli(dir.path(), &["repin", "--to", NEW], "");
    assert_eq!(apply.code, 0, "{}", apply.stderr);
    assert!(
        apply
            .stdout
            .contains(".github/workflows/release.yml: updated 1 pin(s)\n")
    );
    assert!(
        apply
            .stdout
            .contains("tests/test_repository_baseline.sh: updated 1 digest(s)\n")
    );

    let clean = cli(dir.path(), &["repin", "--to", NEW, "--check"], "");
    assert_eq!(clean.code, 0, "{}", clean.stderr);
    assert_eq!(clean.stdout, format!("pins are current at {NEW}\n"));

    // Stale baseline digest alone fails --check with exit 1.
    let stale_baseline = format!(
        "CANONICAL_SHA256 = {{\n    \".github/workflows/release.yml\": \"{}\",\n}}\n",
        "c".repeat(64)
    );
    std::fs::write(&baseline_path, &stale_baseline).unwrap();
    let stale_only = cli(dir.path(), &["repin", "--to", NEW, "--check"], "");
    assert_eq!(stale_only.code, 1, "{}", stale_only.stderr);
    assert_eq!(
        stale_only.stdout,
        "tests/test_repository_baseline.sh: 1 stale digest(s)\n"
    );
    assert_eq!(read(&baseline_path), stale_baseline);
}

#[test]
fn updates_baseline_quotes_empty_dict_and_commented_close() {
    let dir = support::tempdir();
    let wf = format!(
        "jobs:\r\n  r:\r\n    uses: {} # old\r\n",
        uses("release-binary.yml", OLD)
    );
    let expected_wf = format!(
        "jobs:\r\n  r:\r\n    uses: {}\r\n",
        uses("release-binary.yml", NEW)
    );
    let expected_digest = repin_issue::canonical_digest(expected_wf.as_bytes());
    let keep = "a".repeat(64);
    let wf_path = write_file(dir.path(), ".github/workflows/release.yml", &wf);
    let baseline = format!(
        "CANONICAL_SHA256 = {{}} # empty first\r\n\
         \x20   '.github/workflows/release.yml': '{keep}',\r\n\
         CANONICAL_SHA256 = {{\r\n    '.github/workflows/release.yml': '{}', # pin\r\n\
         \x20   \".github/workflows/other.yml\": \"{keep}\"\r\n}} # end\r\n\
         \".github/workflows/release.yml\": \"{keep}\",\r\n",
        "b".repeat(64)
    );
    let baseline_path = write_file(dir.path(), repin_issue::BASELINE, baseline);

    let report = repin::run(&opts(dir.path(), NEW, &[], false)).unwrap();
    assert_eq!(report.baseline_updates, 1);
    assert_eq!(read(&wf_path), expected_wf);
    let got = read(&baseline_path);
    assert!(got.contains(&format!(
        "'.github/workflows/release.yml': '{expected_digest}', # pin\r\n"
    )));
    assert_eq!(got.matches(&keep).count(), 3);

    std::fs::write(&wf_path, expected_wf.as_bytes()).unwrap();
    let again = repin::run(&opts(dir.path(), NEW, &[], false)).unwrap();
    assert_eq!(again.baseline_updates, 0);
    assert_eq!(read(&baseline_path), got);
}

#[test]
fn reports_missing_dir_bad_utf8_symlinks_and_repo_flag() {
    let empty = support::tempdir();
    assert_eq!(cli(empty.path(), &["repin", "--to", NEW], "").code, 1);
    let help = cli(empty.path(), &["repin", "--help"], "");
    assert_eq!(help.code, 0);
    assert!(help.stdout.contains("--to"), "{}", help.stdout);

    let bad = support::tempdir();
    let good = format!(
        "jobs:\n  r:\n    uses: {}\n",
        uses("release-binary.yml", OLD)
    );
    let good_path = write_file(bad.path(), ".github/workflows/a.yml", &good);
    write_file(bad.path(), ".github/workflows/b.yml", [0xff, 0xfe]);
    assert!(
        repin::run(&opts(bad.path(), NEW, &[], false))
            .err()
            .unwrap()
            .contains("UTF-8")
    );
    assert_eq!(read(&good_path), good);

    let bad_bl = support::tempdir();
    let bl_wf = write_file(bad_bl.path(), ".github/workflows/a.yml", &good);
    write_file(bad_bl.path(), repin_issue::BASELINE, [0xff, 0xfe]);
    assert!(
        repin::run(&opts(bad_bl.path(), NEW, &[], true))
            .err()
            .unwrap()
            .contains("UTF-8")
    );
    assert_eq!(read(&bl_wf), good);

    let linked = support::tempdir();
    let target = support::tempdir();
    let wf_path = write_file(
        target.path(),
        ".github/workflows/docs.yml",
        format!("jobs:\n  r:\n    uses: {}\n", uses("docs-policy.yml", OLD)),
    );
    if support::symlink(
        &target.path().join(".github"),
        &linked.path().join(".github"),
    ) {
        let err = repin::run(&opts(linked.path(), NEW, &[], false))
            .err()
            .unwrap();
        assert!(err.contains("symbolic link"), "{err}");
    }
    let out = cli(
        empty.path(),
        &[
            "repin",
            "--to",
            NEW,
            "--repo",
            target.path().to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(read(&wf_path).contains(&format!("{}\n", uses("docs-policy.yml", NEW))));
}
