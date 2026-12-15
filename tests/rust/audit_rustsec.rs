// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit, CLI and differential parity tests for RustSec audit lanes,
//! `audit-lockfiles` and `audit-binaries`.
mod support;

use release_policy::audit::{
    AuditError, AuditResult, CmdOutput, CommandRunner, Io,
    rustsec::{
        CargoEnv, Lane, audit_binaries_with, audit_lockfiles_with, deny_arguments,
        deny_arguments_for, refuse_unsafe_setup, require_yanked_check,
    },
};
use serde_json::json;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use support::{FakeGh, cli_env, rule, tempdir};

type Responder = Box<dyn FnMut(&Path, &str, &[&str]) -> AuditResult<CmdOutput>>;

struct ScriptedRunner {
    calls: Vec<(PathBuf, String, Vec<String>)>,
    responder: Responder,
}

impl ScriptedRunner {
    fn new(
        responder: impl FnMut(&Path, &str, &[&str]) -> AuditResult<CmdOutput> + 'static,
    ) -> Self {
        Self {
            calls: Vec::new(),
            responder: Box::new(responder),
        }
    }
}

impl CommandRunner for ScriptedRunner {
    fn run(&mut self, cwd: &Path, program: &OsStr, args: &[&OsStr]) -> AuditResult<CmdOutput> {
        let prog = program.to_string_lossy().into_owned();
        let owned: Vec<String> = args
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        self.calls
            .push((cwd.to_path_buf(), prog.clone(), owned.clone()));
        (self.responder)(cwd, &prog, &refs)
    }
}

#[test]
fn lane_deny_arguments_match_policy_contract() {
    assert_eq!(Lane::parse("change").unwrap(), Lane::Change);
    assert_eq!(Lane::parse("release").unwrap(), Lane::Release);
    assert_eq!(Lane::parse("scheduled").unwrap(), Lane::Scheduled);
    assert_eq!(
        deny_arguments(Lane::Change),
        &["--deny", "unsound", "--deny", "yanked"]
    );
    assert_eq!(
        deny_arguments(Lane::Release),
        &["--deny", "unsound", "--deny", "yanked"]
    );
    assert_eq!(deny_arguments(Lane::Scheduled), &["--deny", "warnings"]);
    assert_eq!(
        deny_arguments_for("scheduled").unwrap(),
        &["--deny", "warnings"]
    );
    for bad in ["", "push", "Scheduled"] {
        let err = deny_arguments_for(bad).unwrap_err();
        assert_eq!(err.code, 64);
        assert!(err.message.contains("unknown audit lane"));
    }
}

#[test]
fn refuse_unsafe_setup_blocks_existing_db_and_audit_toml() {
    let dir = tempdir();
    let db = dir.path().join("advisory-db");
    let cargo_home = dir.path().join("cargo-home");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&cargo_home).unwrap();
    std::fs::create_dir_all(home.join(".cargo")).unwrap();

    // Clean setup passes.
    refuse_unsafe_setup(
        &db,
        &CargoEnv {
            cargo_home: Some(cargo_home.clone()),
            home: Some(home.clone()),
        },
    )
    .unwrap();

    // Fallback to HOME/.cargo/audit.toml when CARGO_HOME is unset.
    std::fs::write(home.join(".cargo").join("audit.toml"), "").unwrap();
    let err = refuse_unsafe_setup(
        &db,
        &CargoEnv {
            cargo_home: None,
            home: Some(home.clone()),
        },
    )
    .unwrap_err();
    assert_eq!(err.code, 1);
    assert!(err.message.contains("refusing to audit with"));

    // Explicit CARGO_HOME/audit.toml refused.
    std::fs::write(cargo_home.join("audit.toml"), "").unwrap();
    let err = refuse_unsafe_setup(
        &db,
        &CargoEnv {
            cargo_home: Some(cargo_home.clone()),
            home: None,
        },
    )
    .unwrap_err();
    assert_eq!(err.code, 1);
    assert!(err.message.contains("refusing to audit with"));
    std::fs::remove_file(cargo_home.join("audit.toml")).unwrap();

    // Existing DB directory refused.
    std::fs::create_dir(&db).unwrap();
    let err = refuse_unsafe_setup(
        &db,
        &CargoEnv {
            cargo_home: Some(cargo_home),
            home: None,
        },
    )
    .unwrap_err();
    assert_eq!(err.code, 1);
    assert!(err.message.contains("must be fetched fresh"));

    // Neither CARGO_HOME nor HOME set falls back cleanly to relative .cargo/audit.toml.
    let fresh = dir.path().join("fresh-db");
    refuse_unsafe_setup(&fresh, &CargoEnv::default()).unwrap();
}

#[test]
fn require_yanked_check_catches_both_warning_forms() {
    require_yanked_check("Fetching advisory database\nLoaded 100 advisories\n").unwrap();
    for text in [
        "warning: couldn't update crates.io index: timed out",
        "error: couldn't check if the package is yanked: network error",
    ] {
        let err = require_yanked_check(text).unwrap_err();
        assert_eq!(err.code, 1);
        assert_eq!(err.message, "cargo-audit could not check for yanked crates");
    }
}

#[test]
fn audit_lockfiles_audits_all_files_in_empty_dir_and_aggregates_failures() {
    let dir = tempdir();
    let caller = dir.path().join("caller");
    std::fs::create_dir_all(caller.join(".cargo")).unwrap();
    std::fs::write(caller.join(".cargo").join("audit.toml"), "[advisories]\n").unwrap();
    let lf1 = caller.join("Cargo.lock");
    let lf2 = caller.join("fuzz").join("Cargo.lock");
    std::fs::create_dir_all(lf2.parent().unwrap()).unwrap();
    std::fs::write(&lf1, "version = 4\n").unwrap();
    std::fs::write(&lf2, "version = 4\n").unwrap();
    let cargo_home = dir.path().join("cargo-home");
    std::fs::create_dir(&cargo_home).unwrap();
    let env = &CargoEnv {
        cargo_home: Some(cargo_home),
        home: None,
    };

    // Clean scheduled run.
    let db = dir.path().join("db-clean");
    let mut out = String::new();
    let mut err = String::new();
    let mut runner = ScriptedRunner::new(|cwd, prog, args| {
        assert_eq!(prog, "cargo-audit");
        assert!(!cwd.join(".cargo").exists());
        assert_eq!(args[0], "audit");
        assert_eq!(args[3], "--deny");
        assert_eq!(args[4], "warnings");
        Ok(CmdOutput::from_streams(0, "ok".into(), "done\n".into()))
    });
    let mut out_fn = |s: &str| out.push_str(s);
    let mut err_fn = |s: &str| err.push_str(s);
    let mut io = Io {
        out: &mut out_fn,
        err: &mut err_fn,
    };
    audit_lockfiles_with(
        "scheduled",
        &db,
        &[lf1.clone(), lf2.clone()],
        env,
        &mut runner,
        &mut io,
    )
    .unwrap();
    assert_eq!(runner.calls.len(), 2);
    assert!(runner.calls[0].2[2].ends_with("1"));
    assert!(runner.calls[1].2[2].ends_with("2"));
    assert!(out.contains("ok\ndone\n"));
    assert!(err.is_empty());

    // First fails with advisory, second fails with yanked-unchecked; BOTH are audited.
    let db2 = dir.path().join("db-fail");
    let mut out2 = String::new();
    let mut err2 = String::new();
    let mut n = 0usize;
    let mut runner2 = ScriptedRunner::new(move |_cwd, _prog, _args| {
        n += 1;
        if n == 1 {
            Ok(CmdOutput::from_streams(
                1,
                String::new(),
                "error: 1 vulnerability found!\n".into(),
            ))
        } else {
            Ok(CmdOutput::from_streams(
                0,
                "warning: couldn't check if the package is yanked\n".into(),
                String::new(),
            ))
        }
    });
    let mut out_fn2 = |s: &str| out2.push_str(s);
    let mut err_fn2 = |s: &str| err2.push_str(s);
    let mut io2 = Io {
        out: &mut out_fn2,
        err: &mut err_fn2,
    };
    let res = audit_lockfiles_with(
        "change",
        &db2,
        &[lf1.clone(), lf2.clone()],
        env,
        &mut runner2,
        &mut io2,
    )
    .unwrap_err();
    assert_eq!(res.code, 1);
    assert_eq!(runner2.calls.len(), 2);
    assert!(err2.contains("could not check for yanked crates"));
    assert_eq!(err2.matches("RustSec audit failed for ").count(), 2);

    // Spawn error also recorded cleanly as lockfile failure.
    let db3 = dir.path().join("db-spawn");
    let mut out3 = String::new();
    let mut err3 = String::new();
    let mut runner3 = ScriptedRunner::new(|_, _, _| Err(AuditError::fail("cargo-audit not found")));
    let mut out_fn3 = |s: &str| out3.push_str(s);
    let mut err_fn3 = |s: &str| err3.push_str(s);
    let mut io3 = Io {
        out: &mut out_fn3,
        err: &mut err_fn3,
    };
    let res = audit_lockfiles_with(
        "change",
        &db3,
        std::slice::from_ref(&lf1),
        env,
        &mut runner3,
        &mut io3,
    )
    .unwrap_err();
    assert_eq!(res.code, 1);
    assert!(err3.contains("cargo-audit not found"));
    assert!(err3.contains("RustSec audit failed for "));

    // Usage / validation refusals.
    let db4 = dir.path().join("db-refuse");
    let mut dummy_out = |_: &str| {};
    let mut dummy_err = |_: &str| {};
    let mut io4 = Io {
        out: &mut dummy_out,
        err: &mut dummy_err,
    };
    let mut runner4 = ScriptedRunner::new(|_, _, _| unreachable!());
    assert_eq!(
        audit_lockfiles_with(
            "release",
            &db4,
            std::slice::from_ref(&lf1),
            env,
            &mut runner4,
            &mut io4,
        )
        .unwrap_err()
        .code,
        64
    );
    assert_eq!(
        audit_lockfiles_with("change", &db4, &[], env, &mut runner4, &mut io4)
            .unwrap_err()
            .code,
        64
    );
    let missing = dir.path().join("missing/Cargo.lock");
    let err_missing =
        audit_lockfiles_with("change", &db4, &[missing], env, &mut runner4, &mut io4).unwrap_err();
    assert_eq!(err_missing.code, 64);
    assert!(err_missing.message.contains("no such lockfile"));

    // Hyphen-led DB path rejected to prevent option injection.
    assert_eq!(
        audit_lockfiles_with(
            "change",
            Path::new("-injected"),
            std::slice::from_ref(&lf1),
            env,
            &mut runner4,
            &mut io4,
        )
        .unwrap_err()
        .code,
        64
    );

    // Relative DB path is resolved cleanly, and uncreatable DB parent fails cleanly.
    let blocker = dir.path().join("blocker-file");
    std::fs::write(&blocker, b"x").unwrap();
    let bad_db = blocker.join("nested-db");
    assert!(
        audit_lockfiles_with(
            "change",
            &bad_db,
            std::slice::from_ref(&lf1),
            env,
            &mut runner4,
            &mut io4
        )
        .unwrap_err()
        .message
        .contains("cannot create")
    );
    let rel_dir = tempdir();
    let rel_db = PathBuf::from(format!("target/tmp-audit-rel-db-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&rel_db);
    let mut runner5 =
        ScriptedRunner::new(|_, _, _| Ok(CmdOutput::from_streams(0, "ok\n".into(), String::new())));
    audit_lockfiles_with("change", &rel_db, &[lf1], env, &mut runner5, &mut io4).unwrap();
    let _ = std::fs::remove_dir_all(&rel_db);
    drop(rel_dir);
}

#[test]
fn audit_binaries_checks_exit_yanked_and_embedded_data() {
    let dir = tempdir();
    let cargo_home = dir.path().join("cargo-home");
    std::fs::create_dir(&cargo_home).unwrap();
    let env = &CargoEnv {
        cargo_home: Some(cargo_home),
        home: None,
    };
    let b1 = dir.path().join("tool");
    let b2 = dir.path().join("tool.exe");

    // Clean run.
    let db = dir.path().join("db-bin-clean");
    let mut out = String::new();
    let mut err = String::new();
    let b1_s = b1.to_string_lossy().into_owned();
    let b2_s = b2.to_string_lossy().into_owned();
    let mut runner = ScriptedRunner::new(move |cwd, prog, args| {
        assert_eq!(prog, "cargo-audit");
        assert!(!cwd.join(".cargo").exists());
        assert_eq!(args[3..6], ["--deny", "unsound", "--deny"]);
        Ok(CmdOutput::from_streams(
            0,
            String::new(),
            format!(
                "Found 'cargo auditable' data in {b1_s} (2 dependencies)\n\
                 Found 'cargo auditable' data in {b2_s} (2 dependencies)\n"
            ),
        ))
    });
    {
        let mut out_fn = |s: &str| out.push_str(s);
        let mut err_fn = |s: &str| err.push_str(s);
        let mut io = Io {
            out: &mut out_fn,
            err: &mut err_fn,
        };
        audit_binaries_with(
            "release",
            &db,
            &[b1.clone(), b2.clone()],
            env,
            &mut runner,
            &mut io,
        )
        .unwrap();
    }
    assert!(out.contains("Found 'cargo auditable' data in"));
    let mut out_fn = |s: &str| out.push_str(s);
    let mut err_fn = |s: &str| err.push_str(s);
    let mut io = Io {
        out: &mut out_fn,
        err: &mut err_fn,
    };

    // Missing embedded data for second binary fails closed.
    let b1_only = b1.to_string_lossy().into_owned();
    let mut runner_nodata = ScriptedRunner::new(move |_, _, _| {
        Ok(CmdOutput::from_streams(
            0,
            format!("Found 'cargo auditable' data in {b1_only} (2 dependencies)\n"),
            String::new(),
        ))
    });
    let err_nodata = audit_binaries_with(
        "scheduled",
        &db,
        &[b1.clone(), b2.clone()],
        env,
        &mut runner_nodata,
        &mut io,
    )
    .unwrap_err();
    assert_eq!(err_nodata.code, 1);
    assert!(
        err_nodata
            .message
            .contains("read no embedded dependency list from")
    );

    // Non-zero exit from cargo-audit fails with silent code 1.
    let mut runner_fail = ScriptedRunner::new(|_, _, _| {
        Ok(CmdOutput::from_streams(
            1,
            String::new(),
            "error: 1 vulnerability found\n".into(),
        ))
    });
    let err_fail = audit_binaries_with(
        "release",
        &db,
        std::slice::from_ref(&b1),
        env,
        &mut runner_fail,
        &mut io,
    )
    .unwrap_err();
    assert_eq!(err_fail.code, 1);

    // Invalid lane, empty binaries, relative/hyphen-led binary, and hyphen-led DB -> 64.
    let mut runner_unused = ScriptedRunner::new(|_, _, _| unreachable!());
    assert_eq!(
        audit_binaries_with(
            "change",
            &db,
            std::slice::from_ref(&b1),
            env,
            &mut runner_unused,
            &mut io
        )
        .unwrap_err()
        .code,
        64
    );
    assert_eq!(
        audit_binaries_with("release", &db, &[], env, &mut runner_unused, &mut io)
            .unwrap_err()
            .code,
        64
    );
    assert_eq!(
        audit_binaries_with(
            "release",
            &db,
            &[PathBuf::from("relative-bin")],
            env,
            &mut runner_unused,
            &mut io
        )
        .unwrap_err()
        .code,
        64
    );
    assert_eq!(
        audit_binaries_with(
            "release",
            &db,
            &[PathBuf::from("-injected")],
            env,
            &mut runner_unused,
            &mut io
        )
        .unwrap_err()
        .code,
        64
    );
    assert_eq!(
        audit_binaries_with(
            "release",
            Path::new("-db"),
            std::slice::from_ref(&b1),
            env,
            &mut runner_unused,
            &mut io
        )
        .unwrap_err()
        .code,
        64
    );
}

#[test]
fn cli_audit_lockfiles_and_binaries_end_to_end_with_fake_cargo_audit() {
    let dir = tempdir();
    let lf = dir.path().join("Cargo.lock");
    std::fs::write(&lf, "version = 4\n").unwrap();
    let resolved_lf = release_policy::py::resolve(&lf)
        .to_string_lossy()
        .into_owned();
    let db_lf = dir.path().join("db-lf");
    let db_lf_1 = db_lf.join("1").to_string_lossy().into_owned();
    let db_bin = dir.path().join("db-bin");
    let db_bin_s = db_bin.to_string_lossy().into_owned();
    let bin_path = dir.path().join("app");
    let bin_s = bin_path.to_string_lossy().into_owned();
    let cargo_home = dir.path().join("cargo-home");
    std::fs::create_dir(&cargo_home).unwrap();

    let fake = FakeGh::program(
        "cargo-audit",
        json!([
            rule(
                &[
                    "audit",
                    "--db",
                    &db_lf_1,
                    "--deny",
                    "unsound",
                    "--deny",
                    "yanked",
                    "--file",
                    &resolved_lf
                ],
                "Loaded 100 advisories\n",
                "",
                0
            ),
            rule(
                &[
                    "audit", "--db", &db_bin_s, "--deny", "unsound", "--deny", "yanked", "bin",
                    &bin_s
                ],
                "",
                &format!("Found 'cargo auditable' data in {bin_s} (2 dependencies)\n"),
                0
            ),
        ]),
    );
    let mut env = fake.env();
    env.push((
        "CARGO_HOME".into(),
        cargo_home.to_string_lossy().into_owned(),
    ));
    let env_ref: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

    // Missing args exit 64 (also exercises underscored alias).
    let usage_lf = cli_env(dir.path(), &["audit_lockfiles", "change"], "", &env_ref);
    assert_eq!(usage_lf.code, 64);
    let usage_bin = cli_env(dir.path(), &["audit_binaries", "release"], "", &env_ref);
    assert_eq!(usage_bin.code, 64);

    // Clean audit-lockfiles CLI run.
    let ok_lf = cli_env(
        dir.path(),
        &[
            "audit-lockfiles",
            "change",
            &db_lf.to_string_lossy(),
            &lf.to_string_lossy(),
        ],
        "",
        &env_ref,
    );
    assert_eq!(ok_lf.code, 0, "stderr: {}", ok_lf.stderr);
    assert!(ok_lf.stdout.contains("Loaded 100 advisories"));

    // Clean audit-binaries CLI run.
    let ok_bin = cli_env(
        dir.path(),
        &["audit-binaries", "release", &db_bin_s, &bin_s],
        "",
        &env_ref,
    );
    assert_eq!(ok_bin.code, 0, "stderr: {}", ok_bin.stderr);
    assert!(ok_bin.stdout.contains("Found 'cargo auditable' data in"));

    // Spawn error through SystemRunner when program is absent on PATH.
    let empty_bin = dir.path().join("empty-bin");
    std::fs::create_dir(&empty_bin).unwrap();
    let db_missing = dir.path().join("db-missing");
    let no_tool = cli_env(
        dir.path(),
        &[
            "audit-binaries",
            "release",
            &db_missing.to_string_lossy(),
            &bin_s,
        ],
        "",
        &[
            ("PATH", &empty_bin.to_string_lossy()),
            ("CARGO_HOME", &cargo_home.to_string_lossy()),
        ],
    );
    assert_eq!(no_tool.code, 1);
    assert!(no_tool.stderr.contains("cargo-audit"));
}
