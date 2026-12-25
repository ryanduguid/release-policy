// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Consumers re-pin only the families a release-policy change moves.
//! Ported from tests/test_pin_families.py.
mod support;

use release_policy::common::git;
use release_policy::pin_families::{self, FAMILIES, USAGE};
use std::collections::BTreeSet;
use std::path::Path;
use support::{Repo, cli};

const FILES: [(&str, &str); 13] = [
    (
        ".github/workflows/release-python.yml",
        "run: . policy/scripts/gates.sh\n",
    ),
    (
        ".github/workflows/release-archive.yml",
        "run: . policy/scripts/gates.sh\nuses: ./.github/workflows/publish-archives.yml\n",
    ),
    (
        ".github/workflows/publish-archives.yml",
        "run: policy/scripts/publish_archives.sh\n",
    ),
    (
        ".github/workflows/release-skills.yml",
        "uses: ./.github/workflows/publish-archives.yml\nuses: ./.github/workflows/verify-skills.yml\n",
    ),
    (
        ".github/workflows/verify-skills.yml",
        "run: python policy/scripts/verify_skills.py verify\n",
    ),
    (
        ".github/workflows/attribution-policy.yml",
        "uses: ./.github/actions/no-ai-attribution\n",
    ),
    (
        ".github/actions/no-ai-attribution/action.yml",
        "runs: scan\n",
    ),
    (
        "scripts/gates.sh",
        "\"$PYTHON\" \"$GATES_DIR/python_release.py\" tag\n",
    ),
    ("scripts/python_release.py", "print('release')\n"),
    (
        "scripts/publish_archives.sh",
        "# see release-python.yml\n. \"$(dirname \"$0\")/publish_common.sh\"\n",
    ),
    ("scripts/publish_common.sh", "true\n"),
    ("scripts/verify_skills.py", "print('verified')\n"),
    ("docs/guide.md", "prose\n"),
];

fn file(name: &str) -> &'static str {
    FILES.iter().find(|(n, _)| *n == name).unwrap().1
}

fn fixture() -> (Repo, String) {
    let repo = Repo::new();
    for (name, text) in FILES {
        repo.write(name, text);
    }
    let head = repo.commit("fixture");
    (repo, head)
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// The families a commit of `files` on top of HEAD moves.
fn moved(repo: &Repo, files: &[(&str, &str)]) -> BTreeSet<String> {
    let before = repo.git(&["rev-parse", "HEAD"]);
    for (name, text) in files {
        repo.write(name, text);
    }
    let after = repo.commit("change");
    pin_families::changed(&before, &after, repo.root())
        .unwrap()
        .into_iter()
        .filter(|(_, paths)| !paths.is_empty())
        .map(|(family, _)| family)
        .collect()
}

/// This checkout, whose real workflows the last checks read.
fn checkout() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn families_follow_workflows_actions_and_scripts() {
    let (repo, head) = fixture();
    let inputs = |entry| pin_families::inputs(entry, &head, repo.root()).unwrap();
    assert_eq!(
        inputs(".github/workflows/release-python.yml"),
        set(&[
            ".github/workflows/release-python.yml",
            "scripts/gates.sh",
            "scripts/python_release.py"
        ])
    );
    // The comment naming release-python.yml does not tie the archive family to it.
    assert_eq!(
        inputs(".github/workflows/release-archive.yml"),
        set(&[
            ".github/workflows/release-archive.yml",
            ".github/workflows/publish-archives.yml",
            "scripts/gates.sh",
            "scripts/python_release.py",
            "scripts/publish_archives.sh",
            "scripts/publish_common.sh",
        ])
    );
    assert_eq!(
        inputs(".github/workflows/verify-skills.yml"),
        set(&[
            ".github/workflows/verify-skills.yml",
            "scripts/verify_skills.py"
        ])
    );
}

#[test]
fn option_revisions_fail_without_a_keep_pin_verdict() {
    let (repo, _) = fixture();
    for revision in ["--help", "--format=%ct", "missing", "HEAD^{tree}"] {
        assert!(
            pin_families::changed(revision, "HEAD", repo.root()).is_err(),
            "{revision}"
        );
        assert!(
            pin_families::inputs(FAMILIES[0].1, revision, repo.root()).is_err(),
            "{revision}"
        );
    }
    let out = cli(repo.root(), &["pin-families", "--help", "--help"], "");
    assert_ne!(out.code, 0);
    assert!(!out.stdout.contains("keep the pin"));
}

#[test]
fn ref_is_resolved_before_tree_and_diff_operations() {
    let (repo, before) = fixture();
    repo.write("scripts/python_release.py", "print('new')\n");
    let after = repo.commit("new");
    repo.git(&["update-ref", "refs/heads/moving", &before]);
    let mut observed: Vec<Vec<String>> = Vec::new();
    let result = pin_families::changed_with("moving", &after, repo.root(), &mut |args| {
        observed.push(args.iter().map(|a| (*a).to_owned()).collect());
        // Moving the ref mid-run must not change what is compared.
        repo.git(&["update-ref", "refs/heads/moving", &after]);
        git(repo.root(), args)
    })
    .unwrap();
    assert!(!result[0].1.is_empty());
    assert!(observed.iter().flatten().all(|a| !a.contains("moving")));
}

#[test]
fn verifier_changes_move_both_skill_families() {
    let workflow = format!(
        "{}name: updated verifier\n",
        file(".github/workflows/verify-skills.yml")
    );
    for change in [
        (".github/workflows/verify-skills.yml", workflow.as_str()),
        (
            "scripts/verify_skills.py",
            "print('verification changed')\n",
        ),
    ] {
        let (repo, _) = fixture();
        assert_eq!(
            moved(&repo, &[change]),
            set(&["release-skills", "verify-skills"])
        );
    }
}

#[test]
fn imported_policy_helpers_move_the_families_that_execute_them() {
    let (repo, _) = fixture();
    repo.write(
        "scripts/python_release.py",
        "import json\nfrom git_revision import resolve_commit\n",
    );
    repo.write(
        "scripts/git_revision.py",
        "def resolve_commit(): return 'first'\n",
    );
    repo.commit("helpers");
    assert_eq!(
        moved(
            &repo,
            &[(
                "scripts/git_revision.py",
                "def resolve_commit(): return 'second'\n"
            )]
        ),
        set(&["release-python", "release-archive"])
    );
}

#[test]
fn release_only_changes_preserve_the_verifier_pin() {
    let (repo, _) = fixture();
    let path = ".github/workflows/release-skills.yml";
    let text = format!("{}name: updated release\n", file(path));
    assert_eq!(moved(&repo, &[(path, &text)]), set(&["release-skills"]));
}

#[test]
fn a_virustotal_change_moves_only_its_own_pins() {
    let (repo, _) = fixture();
    let path = ".github/workflows/virustotal-release.yml";
    assert_eq!(
        moved(&repo, &[(path, "name: scan\n")]),
        set(&["virustotal-release"])
    );
    assert_eq!(
        moved(&repo, &[(path, "name: scan again\n")]),
        set(&["virustotal-release"])
    );
    let entry = FAMILIES
        .iter()
        .find(|(family, _)| *family == "virustotal-release")
        .unwrap()
        .1;
    assert_eq!(
        pin_families::inputs(entry, "HEAD", checkout()).unwrap(),
        set(&[path])
    );
}

#[test]
fn real_skill_families_share_the_verifier_inputs() {
    let entry = |name: &str| {
        FAMILIES
            .iter()
            .find(|(family, _)| *family == name)
            .unwrap()
            .1
    };
    let verifier = pin_families::inputs(entry("verify-skills"), "HEAD", checkout()).unwrap();
    let release = pin_families::inputs(entry("release-skills"), "HEAD", checkout()).unwrap();
    assert_eq!(
        verifier,
        set(&[".github/workflows/verify-skills.yml", "scripts/gates.sh"])
    );
    assert!(verifier.is_subset(&release) && verifier != release);
}

#[test]
fn the_real_docs_policy_family_tracks_gates_sh() {
    let found =
        pin_families::inputs(".github/workflows/docs-policy.yml", "HEAD", checkout()).unwrap();
    assert_eq!(
        found,
        set(&[".github/workflows/docs-policy.yml", "scripts/gates.sh"])
    );
    assert!(!found.contains("scripts/check_docs_policy.py"));
}

#[test]
fn the_real_pr_review_workflow_tracks_gates_and_engine_scripts() {
    let found =
        pin_families::inputs(".github/workflows/pr-review.yml", "HEAD", checkout()).unwrap();
    assert_eq!(
        found,
        set(&[
            ".github/workflows/pr-review-central.yml",
            ".github/workflows/pr-review.yml",
            "scripts/gates.sh",
            "scripts/install_pr_review_scanner.sh",
            "scripts/pr_review_agent.py",
            "scripts/pr_review_install.py",
            "scripts/pr_review_receipts.py",
            "scripts/pr_review_runtime.py",
        ])
    );
    for retired in [
        "scripts/pr_review.py",
        "scripts/pr_review_public.py",
        "scripts/pr_review_measurements.py",
        "scripts/pr_review_benchmark.py",
    ] {
        assert!(!found.contains(retired), "{retired}: {found:?}");
    }
}

#[test]
fn only_the_moved_families_are_named() {
    let (repo, _) = fixture();
    assert_eq!(
        moved(
            &repo,
            &[(
                ".github/actions/no-ai-attribution/action.yml",
                "runs: scan2\n"
            )]
        ),
        set(&["attribution"])
    );
    // A script two steps from the workflow still moves its family.
    assert_eq!(
        moved(
            &repo,
            &[("scripts/python_release.py", "print('changed')\n")]
        ),
        set(&["release-python", "release-archive"])
    );
    assert_eq!(
        moved(&repo, &[("scripts/publish_common.sh", "false\n")]),
        set(&["release-archive", "release-skills"])
    );
    assert_eq!(moved(&repo, &[("docs/guide.md", "more prose\n")]), set(&[]));
}

#[test]
fn a_family_absent_from_both_commits_moves_nothing() {
    let (repo, _) = fixture();
    repo.git(&["rm", "-q", ".github/workflows/release-skills.yml"]);
    repo.git(&["commit", "-q", "-m", "retire the skills family"]);
    assert_eq!(moved(&repo, &[("docs/guide.md", "more prose\n")]), set(&[]));
}

#[test]
fn the_real_release_python_family_is_the_audited_set() {
    let found =
        pin_families::inputs(".github/workflows/release-python.yml", "HEAD", checkout()).unwrap();
    for path in [
        ".github/workflows/release-python.yml",
        "scripts/gates.sh",
        "scripts/install_osv_scanner.sh",
        "requirements-python-check.txt",
    ] {
        assert!(found.contains(path), "{path}: {found:?}");
    }
    assert!(!found.contains("scripts/audit_python_deps.sh"));
    assert!(!found.contains("requirements-ci.txt"));
    assert!(!found.contains("tests/test_python_workflow.py"));
    assert!(!found.contains("docs/python-consumers.md"));
    assert!(!found.contains("scripts/publish_python.sh"));
    assert!(!found.contains("scripts/publish_common.sh"));
    assert!(!found.contains("scripts/required_checks.py"));
    assert!(!found.contains("scripts/python_release.py"));
    assert!(!found.contains(".github/workflows/attribution-policy.yml"));
}

#[test]
fn python_supply_chain_files_move_only_release_python() {
    let (repo, _) = fixture();
    repo.write(
        ".github/workflows/release-python.yml",
        concat!(
            "run: . policy/scripts/gates.sh\n",
            "run: bash policy/scripts/install_osv_scanner.sh\n",
            "run: bash policy/scripts/audit_python_deps.sh policy/requirements-python-check.txt\n",
        ),
    );
    repo.write("scripts/install_osv_scanner.sh", "true\n");
    repo.write("scripts/audit_python_deps.sh", "true\n");
    repo.write("requirements-python-check.txt", "twine==7.0.0\n");
    repo.write("requirements-ci.txt", "ruff==0.16.6\n");
    repo.write("tests/test_python_workflow.py", "pass\n");
    repo.write("docs/python-consumers.md", "guide\n");
    repo.commit("add python supply chain files");

    for (path, expected) in [
        ("requirements-python-check.txt", set(&["release-python"])),
        ("scripts/audit_python_deps.sh", set(&["release-python"])),
        ("scripts/install_osv_scanner.sh", set(&["release-python"])),
        ("requirements-ci.txt", set(&[])),
        ("tests/test_python_workflow.py", set(&[])),
        ("docs/python-consumers.md", set(&[])),
    ] {
        assert_eq!(moved(&repo, &[(path, "updated\n")]), expected, "{path}");
    }
}

#[test]
fn prints_one_verdict_per_family() {
    let moved = vec![
        ("release-python".to_owned(), vec![]),
        (
            "attribution".to_owned(),
            vec![".github/actions/no-ai-attribution/action.yml".to_owned()],
        ),
    ];
    assert_eq!(
        pin_families::report(&moved),
        "release-python: keep the pin\nattribution: re-pin (.github/actions/no-ai-attribution/action.yml)\n"
    );
    let (repo, _) = fixture();
    let out = cli(repo.root(), &["pin-families", "old"], "");
    assert_eq!(out.code, 2);
    assert_eq!(out.stderr, format!("{USAGE}\n"));
}

#[test]
fn runs_as_a_command() {
    let out = cli(checkout(), &["pin-families", "HEAD", "HEAD"], "");
    assert_eq!(out.code, 0);
    let expected: String = FAMILIES
        .iter()
        .map(|(family, _)| format!("{family}: keep the pin\n"))
        .collect();
    assert_eq!(out.stdout, expected);
}

#[test]
fn caches_ls_tree_and_blob_reads_across_families() {
    let (repo, before) = fixture();
    repo.write("scripts/python_release.py", "print('new')\n");
    let after = repo.commit("change shared script");

    let mut calls: Vec<Vec<String>> = Vec::new();
    let result = pin_families::changed_with(&before, &after, repo.root(), &mut |args| {
        calls.push(args.iter().map(|a| (*a).to_owned()).collect());
        git(repo.root(), args)
    })
    .unwrap();
    let ls_tree_calls = calls.iter().filter(|a| a[0] == "ls-tree").count();
    let show_calls = calls.iter().filter(|a| a[0] == "show").count();
    let diff_calls = calls.iter().filter(|a| a[0] == "diff").count();
    assert_eq!(
        ls_tree_calls, 2,
        "expected one ls-tree per commit: {calls:?}"
    );
    assert_eq!(diff_calls, 0, "expected no git diff subprocess: {calls:?}");
    assert!(
        show_calls <= 14,
        "expected deduplicated blob reads, got {show_calls}"
    );
    let moved: BTreeSet<_> = result
        .into_iter()
        .filter(|(_, paths)| !paths.is_empty())
        .map(|(family, _)| family)
        .collect();
    assert_eq!(moved, set(&["release-python", "release-archive"]));

    let mut same_calls: Vec<Vec<String>> = Vec::new();
    let same = pin_families::changed_with(&after, &after, repo.root(), &mut |args| {
        same_calls.push(args.iter().map(|a| (*a).to_owned()).collect());
        git(repo.root(), args)
    })
    .unwrap();
    assert_eq!(
        same_calls.iter().filter(|a| a[0] == "ls-tree").count(),
        1,
        "identical commits need one ls-tree"
    );
    assert!(same.iter().all(|(_, paths)| paths.is_empty()));
}

#[test]
fn detects_mode_only_changes() {
    let (repo, before) = fixture();
    repo.git(&["update-index", "--chmod=+x", "scripts/verify_skills.py"]);
    repo.git(&["commit", "-q", "-m", "chmod +x verify_skills.py"]);
    let after = repo.git(&["rev-parse", "HEAD"]);
    let changed = pin_families::changed(&before, &after, repo.root()).unwrap();
    let moved: BTreeSet<_> = changed
        .into_iter()
        .filter(|(_, paths)| !paths.is_empty())
        .map(|(family, paths)| {
            assert_eq!(paths, vec!["scripts/verify_skills.py"]);
            family
        })
        .collect();
    assert_eq!(moved, set(&["release-skills", "verify-skills"]));
}

#[test]
fn handles_empty_files_and_crlf_workflows() {
    let (repo, before) = fixture();
    repo.write(
        ".github/workflows/verify-skills.yml",
        "run: python policy/scripts/verify_skills.py verify\r\n",
    );
    repo.write("scripts/verify_skills.py", "");
    let after = repo.commit("empty script and crlf workflow");
    let changed = pin_families::changed(&before, &after, repo.root()).unwrap();
    let verifier = changed
        .iter()
        .find(|(family, _)| family == "verify-skills")
        .unwrap();
    assert_eq!(
        verifier.1,
        vec![
            ".github/workflows/verify-skills.yml",
            "scripts/verify_skills.py"
        ]
    );
}

#[test]
fn reports_both_paths_on_rename_inside_family() {
    let (repo, before) = fixture();
    repo.git(&[
        "mv",
        "scripts/publish_common.sh",
        "scripts/publish_shared.sh",
    ]);
    repo.write(
        "scripts/publish_archives.sh",
        ". \"$(dirname \"$0\")/publish_shared.sh\"\n",
    );
    let after = repo.commit("rename publish_common.sh");
    let changed = pin_families::changed(&before, &after, repo.root()).unwrap();
    let archive = changed
        .iter()
        .find(|(family, _)| family == "release-archive")
        .unwrap();
    assert_eq!(
        archive.1,
        vec![
            "scripts/publish_archives.sh",
            "scripts/publish_common.sh",
            "scripts/publish_shared.sh",
        ]
    );
}

#[test]
fn rejects_invalid_utf8_and_missing_objects() {
    let (repo, before) = fixture();
    std::fs::write(repo.root().join("scripts/verify_skills.py"), [0xff, 0xfe]).unwrap();
    repo.git(&["add", "scripts/verify_skills.py"]);
    repo.git(&["commit", "-q", "-m", "invalid utf8"]);
    let after = repo.git(&["rev-parse", "HEAD"]);
    assert!(pin_families::changed(&before, &after, repo.root()).is_err());

    let (repo, _) = fixture();
    let oid = repo.git(&["rev-parse", "HEAD:scripts/verify_skills.py"]);
    let object_path = repo
        .root()
        .join(".git/objects")
        .join(&oid[..2])
        .join(&oid[2..]);
    #[cfg(windows)]
    {
        let mut perms = std::fs::metadata(&object_path).unwrap().permissions();
        #[expect(
            clippy::permissions_set_readonly_false,
            reason = "git loose objects are read-only on Windows"
        )]
        perms.set_readonly(false);
        std::fs::set_permissions(&object_path, perms).unwrap();
    }
    std::fs::remove_file(&object_path).unwrap();
    let err = pin_families::inputs(".github/workflows/verify-skills.yml", "HEAD", repo.root())
        .unwrap_err();
    assert!(
        err.contains("missing git object"),
        "expected missing object error, got: {err}"
    );
}

#[test]
fn handles_spaces_unicode_paths_and_many_scripts() {
    let (repo, _) = fixture();
    let unicode_script = "scripts/caf\u{00e9}.py";
    let spaced_action_file = ".github/actions/no-ai-attribution/sub dir/helper file.txt";
    repo.write(unicode_script, "print('cafe')\n");
    repo.write(
        ".github/workflows/verify-skills.yml",
        "run: python policy/scripts/caf\u{00e9}.py\n",
    );
    repo.write(spaced_action_file, "data\n");
    let head = repo.commit("unicode and spaced paths");
    assert_eq!(
        pin_families::inputs(".github/workflows/verify-skills.yml", &head, repo.root()).unwrap(),
        set(&[".github/workflows/verify-skills.yml", unicode_script])
    );
    assert!(
        pin_families::inputs(
            ".github/workflows/attribution-policy.yml",
            &head,
            repo.root()
        )
        .unwrap()
        .contains(spaced_action_file)
    );

    let mut workflow = String::from("run: |\n");
    let mut expected = BTreeSet::from([".github/workflows/release-binary.yml".to_owned()]);
    for i in 0..120 {
        let path = format!("scripts/batch_step_{i:03}.sh");
        repo.write(&path, format!("echo {i}\n"));
        workflow.push_str(&format!("  bash policy/{path}\n"));
        expected.insert(path);
    }
    repo.write(".github/workflows/release-binary.yml", &workflow);
    let many_head = repo.commit("120 scripts");
    let found = pin_families::inputs(
        ".github/workflows/release-binary.yml",
        &many_head,
        repo.root(),
    )
    .unwrap();
    assert_eq!(found, expected);
}

#[test]
fn real_repo_history_matches_per_family_git_diff() {
    let root = checkout();
    let old = git(root, &["rev-parse", "HEAD~50^{commit}"]).unwrap();
    let old = old.trim();
    let new = git(root, &["rev-parse", "HEAD^{commit}"]).unwrap();
    let new = new.trim();
    let actual = pin_families::changed(old, new, root).unwrap();
    for (family, entry) in FAMILIES {
        let mut paths = pin_families::inputs(entry, old, root).unwrap();
        paths.extend(pin_families::inputs(entry, new, root).unwrap());
        let expected: Vec<String> = if paths.is_empty() {
            Vec::new()
        } else {
            let mut args = vec!["diff", "--no-renames", "--name-only", "-z", old, new, "--"];
            args.extend(paths.iter().map(String::as_str));
            git(root, &args)
                .unwrap()
                .split_terminator('\0')
                .map(str::to_owned)
                .collect()
        };
        let got = &actual.iter().find(|(f, _)| f == family).unwrap().1;
        assert_eq!(got, &expected, "mismatch for {family}");
    }
}
