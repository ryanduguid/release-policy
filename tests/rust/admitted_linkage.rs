// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Unit and CLI tests for `admitted-linkage` (retired `scripts/admitted_linkage.sh`).
mod support;

use release_policy::audit::{
    AuditResult, CmdOutput, CommandRunner, Io,
    linkage::{DEFAULT_TOOLCHAIN, admitted_linkage_with},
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

/// Build a minimal valid thin 64-bit little-endian Mach-O executable with the
/// given CPU type, dynamic linker, dylibs and optional LC_RPATH.
fn make_macho(cputype: u32, dylinker: &str, dylibs: &[&str], add_rpath: bool) -> Vec<u8> {
    let mut cmds = Vec::new();
    let mut count = 0u32;

    // LC_LOAD_DYLINKER (0xE)
    let mut dl = Vec::new();
    dl.extend_from_slice(&0x0000_000Eu32.to_le_bytes());
    let name_bytes = [dylinker.as_bytes(), &[0]].concat();
    let dl_len = (12 + name_bytes.len()).next_multiple_of(8);
    dl.extend_from_slice(&(dl_len as u32).to_le_bytes());
    dl.extend_from_slice(&12u32.to_le_bytes());
    dl.extend_from_slice(&name_bytes);
    dl.resize(dl_len, 0);
    cmds.extend_from_slice(&dl);
    count += 1;

    // LC_LOAD_DYLIB (0xC)
    for lib in dylibs {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x0000_000Cu32.to_le_bytes());
        let name = [lib.as_bytes(), &[0]].concat();
        let len = (24 + name.len()).next_multiple_of(8);
        cmd.extend_from_slice(&(len as u32).to_le_bytes());
        cmd.extend_from_slice(&24u32.to_le_bytes());
        cmd.extend_from_slice(&[0u8; 12]);
        cmd.extend_from_slice(&name);
        cmd.resize(len, 0);
        cmds.extend_from_slice(&cmd);
        count += 1;
    }

    if add_rpath {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8000_001Cu32.to_le_bytes());
        cmd.extend_from_slice(&16u32.to_le_bytes());
        cmd.extend_from_slice(&12u32.to_le_bytes());
        cmd.extend_from_slice(b"/x\0\0");
        cmds.extend_from_slice(&cmd);
        count += 1;
    }

    let mut hdr = Vec::with_capacity(32 + cmds.len());
    hdr.extend_from_slice(b"\xcf\xfa\xed\xfe");
    hdr.extend_from_slice(&cputype.to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());
    hdr.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    hdr.extend_from_slice(&count.to_le_bytes());
    hdr.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());
    hdr.extend_from_slice(&cmds);
    hdr
}

const LINUX_CLEAN: &str = "\
File: tool
Format: elf64-x86-64
Arch: x86_64
NeededLibraries [
]
ProgramHeaders [
  ProgramHeader {
    Type: PT_LOAD
  }
]
";

const LINUX_INTERP: &str = "\
File: tool
Format: elf64-x86-64
Arch: x86_64
NeededLibraries [
  libc.so.6
]
ProgramHeaders [
  ProgramHeader {
    Type: PT_INTERP
  }
]
";

const WINDOWS_CLEAN: &str = "\
File: tool.exe
Format: COFF-x86-64
Arch: x86_64
  IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE (0x40)
  IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA (0x20)
  IMAGE_DLL_CHARACTERISTICS_NX_COMPAT (0x100)
  IMAGE_DLL_CHARACTERISTICS_GUARD_CF (0x4000)
NeededLibraries [
  kernel32.dll
  ntdll.dll
]
";

const WINDOWS_NO_CFG: &str = "\
File: tool.exe
Format: COFF-x86-64
Arch: x86_64
  IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE (0x40)
  IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA (0x20)
  IMAGE_DLL_CHARACTERISTICS_NX_COMPAT (0x100)
NeededLibraries [
  kernel32.dll
  ntdll.dll
]
";

const WINDOWS_CRT: &str = "\
File: tool.exe
Format: COFF-x86-64
Arch: x86_64
NeededLibraries [
  kernel32.dll
  vcruntime140.dll
]
";

fn ok_toolchain_runner(
    sysroot: String,
    linux_out: &'static str,
    win_out: &'static str,
) -> ScriptedRunner {
    ScriptedRunner::new(move |cwd, prog, args| {
        assert!(!cwd.join("rust-toolchain.toml").exists());
        if prog == "rustup" {
            return Ok(CmdOutput::from_streams(
                0,
                "info: toolchain installed\n".into(),
                String::new(),
            ));
        }
        if prog == "rustc" {
            if args.contains(&"-vV") {
                return Ok(CmdOutput::from_streams(
                    0,
                    "rustc 1.99.1\nhost: x86_64-unknown-linux-gnu\n".into(),
                    String::new(),
                ));
            }
            return Ok(CmdOutput::from_streams(
                0,
                format!("{sysroot}\n"),
                String::new(),
            ));
        }
        if args.contains(&"--program-headers") {
            Ok(CmdOutput::from_streams(0, linux_out.into(), String::new()))
        } else {
            Ok(CmdOutput::from_streams(0, win_out.into(), String::new()))
        }
    })
}

#[test]
fn admitted_linkage_passes_clean_multi_binary_fixture_and_catches_violations() {
    let dir = tempdir();
    let extracted = dir.path().join("extracted");
    for target in [
        "x86_64-unknown-linux-musl",
        "x86_64-apple-darwin",
        "x86_64-pc-windows-msvc",
    ] {
        std::fs::create_dir_all(extracted.join(target)).unwrap();
    }
    let clean_macho = make_macho(
        0x0100_0007,
        "/usr/lib/dyld",
        &["/usr/lib/libSystem.B.dylib"],
        false,
    );
    for name in ["app", "helper"] {
        std::fs::write(
            extracted.join("x86_64-unknown-linux-musl").join(name),
            b"elf",
        )
        .unwrap();
        std::fs::write(
            extracted.join("x86_64-apple-darwin").join(name),
            &clean_macho,
        )
        .unwrap();
        std::fs::write(
            extracted
                .join("x86_64-pc-windows-msvc")
                .join(format!("{name}.exe")),
            b"pe",
        )
        .unwrap();
    }

    let targets: Vec<String> = vec![
        "x86_64-unknown-linux-musl".into(),
        "x86_64-apple-darwin".into(),
        "x86_64-pc-windows-msvc".into(),
    ];
    let mut out = String::new();
    let mut err = String::new();
    // Clean run across all 3 platforms & 2 binaries.
    {
        let mut out_fn = |s: &str| out.push_str(s);
        let mut err_fn = |s: &str| err.push_str(s);
        let mut io = Io {
            out: &mut out_fn,
            err: &mut err_fn,
        };
        let mut runner = ok_toolchain_runner("/sysroot".into(), LINUX_CLEAN, WINDOWS_CLEAN);
        admitted_linkage_with(
            &extracted,
            "app helper",
            &targets,
            DEFAULT_TOOLCHAIN,
            &mut runner,
            &mut io,
        )
        .unwrap();
        // 1 rustup + 2 rustc + 2 linux readobj + 2 windows readobj = 7 calls (macOS in-process).
        assert_eq!(runner.calls.len(), 7);
    }
    assert!(err.contains("info: toolchain installed"));
    assert_eq!(
        out,
        "\n\n/usr/lib/libSystem.B.dylib\n/usr/lib/libSystem.B.dylib\n\
         kernel32.dll\nntdll.dll\nkernel32.dll\nntdll.dll\n"
    );

    let mut out_fn = |s: &str| out.push_str(s);
    let mut err_fn = |s: &str| err.push_str(s);
    let mut io = Io {
        out: &mut out_fn,
        err: &mut err_fn,
    };

    // ELF PT_INTERP / dynamic library violation fails.
    let mut runner_elf = ok_toolchain_runner("/sysroot".into(), LINUX_INTERP, WINDOWS_CLEAN);
    let err_elf = admitted_linkage_with(
        &extracted,
        "app",
        &["x86_64-unknown-linux-musl".into()],
        DEFAULT_TOOLCHAIN,
        &mut runner_elf,
        &mut io,
    )
    .unwrap_err();
    assert_eq!(err_elf.code, 1);
    assert!(err_elf.message.contains("not a static executable"));

    // Windows CRT DLL violation fails.
    let mut runner_win = ok_toolchain_runner("/sysroot".into(), LINUX_CLEAN, WINDOWS_CRT);
    let err_win = admitted_linkage_with(
        &extracted,
        "app",
        &["x86_64-pc-windows-msvc".into()],
        DEFAULT_TOOLCHAIN,
        &mut runner_win,
        &mut io,
    )
    .unwrap_err();
    assert_eq!(err_win.code, 1);
    assert!(err_win.message.contains("imports C runtime DLLs"));

    // Windows missing CFG violation fails.
    let mut runner_cfg = ok_toolchain_runner("/sysroot".into(), LINUX_CLEAN, WINDOWS_NO_CFG);
    let err_cfg = admitted_linkage_with(
        &extracted,
        "app",
        &["x86_64-pc-windows-msvc".into()],
        DEFAULT_TOOLCHAIN,
        &mut runner_cfg,
        &mut io,
    )
    .unwrap_err();
    assert_eq!(err_cfg.code, 1);
    assert!(
        err_cfg
            .message
            .contains("IMAGE_DLL_CHARACTERISTICS_GUARD_CF")
    );

    // Mach-O LC_RPATH and foreign dylib violations fail.
    let rpath_macho = make_macho(
        0x0100_0007,
        "/usr/lib/dyld",
        &["/usr/lib/libSystem.B.dylib"],
        true,
    );
    std::fs::write(
        extracted.join("x86_64-apple-darwin").join("app"),
        &rpath_macho,
    )
    .unwrap();
    let mut runner_mac = ScriptedRunner::new(|_, _, _| unreachable!());
    let err_mac = admitted_linkage_with(
        &extracted,
        "app",
        &["x86_64-apple-darwin".into()],
        DEFAULT_TOOLCHAIN,
        &mut runner_mac,
        &mut io,
    )
    .unwrap_err();
    assert_eq!(err_mac.code, 1);
    assert!(err_mac.message.contains("run-path search path"));

    // Unsupported target and empty inputs exit 64.
    let err_bad = admitted_linkage_with(
        &extracted,
        "app",
        &["x86_64-unknown-freebsd".into()],
        DEFAULT_TOOLCHAIN,
        &mut runner_mac,
        &mut io,
    )
    .unwrap_err();
    assert_eq!(err_bad.code, 64);
    assert!(err_bad.message.contains("unsupported target"));
    assert_eq!(
        admitted_linkage_with(
            &extracted,
            "  ",
            &targets,
            DEFAULT_TOOLCHAIN,
            &mut runner_mac,
            &mut io
        )
        .unwrap_err()
        .code,
        64
    );
}

#[test]
fn admitted_linkage_reports_toolchain_and_readobj_failures() {
    let dir = tempdir();
    let extracted = dir.path().join("extracted");
    std::fs::create_dir_all(extracted.join("x86_64-unknown-linux-musl")).unwrap();
    let targets = vec!["x86_64-unknown-linux-musl".to_owned()];
    let mut dummy_out = |_: &str| {};
    let mut dummy_err = |_: &str| {};
    let mut io = Io {
        out: &mut dummy_out,
        err: &mut dummy_err,
    };

    // rustup install fails.
    let mut r1 = ScriptedRunner::new(|_, _, _| {
        Ok(CmdOutput::from_streams(1, String::new(), "boom\n".into()))
    });
    assert!(
        admitted_linkage_with(&extracted, "app", &targets, "1.99.1", &mut r1, &mut io)
            .unwrap_err()
            .message
            .contains("rustup toolchain install")
    );

    // rustc -vV fails.
    let mut r2 = ScriptedRunner::new(|_, prog, _| {
        if prog == "rustup" {
            Ok(CmdOutput::from_streams(0, String::new(), String::new()))
        } else {
            Ok(CmdOutput::from_streams(1, String::new(), "no rustc".into()))
        }
    });
    assert!(
        admitted_linkage_with(&extracted, "app", &targets, "1.99.1", &mut r2, &mut io)
            .unwrap_err()
            .message
            .contains("rustc +1.99.1 -vV failed")
    );

    // rustc -vV missing host line.
    let mut r3 = ScriptedRunner::new(|_, prog, _| {
        if prog == "rustup" {
            Ok(CmdOutput::from_streams(0, String::new(), String::new()))
        } else {
            Ok(CmdOutput::from_streams(
                0,
                "rustc 1.99.1\n".into(),
                String::new(),
            ))
        }
    });
    assert!(
        admitted_linkage_with(&extracted, "app", &targets, "1.99.1", &mut r3, &mut io)
            .unwrap_err()
            .message
            .contains("did not report a host triple")
    );

    // rustc --print sysroot returns empty string.
    let mut r4 = ScriptedRunner::new(|_, prog, args| {
        if prog == "rustup" {
            Ok(CmdOutput::from_streams(0, String::new(), String::new()))
        } else if args.contains(&"-vV") {
            Ok(CmdOutput::from_streams(
                0,
                "host: x86_64-unknown-linux-gnu\n".into(),
                String::new(),
            ))
        } else {
            Ok(CmdOutput::from_streams(0, "   \n".into(), String::new()))
        }
    });
    assert!(
        admitted_linkage_with(&extracted, "app", &targets, "1.99.1", &mut r4, &mut io)
            .unwrap_err()
            .message
            .contains("empty output")
    );

    // llvm-readobj exits non-zero.
    let mut r5 = ScriptedRunner::new(|_, prog, args| {
        if prog == "rustup" {
            Ok(CmdOutput::from_streams(0, String::new(), String::new()))
        } else if prog == "rustc" && args.contains(&"-vV") {
            Ok(CmdOutput::from_streams(
                0,
                "host: x86_64-unknown-linux-gnu\n".into(),
                String::new(),
            ))
        } else if prog == "rustc" {
            Ok(CmdOutput::from_streams(
                0,
                "/sysroot\n".into(),
                String::new(),
            ))
        } else {
            Ok(CmdOutput::from_streams(
                1,
                String::new(),
                "corrupt object\n".into(),
            ))
        }
    });
    assert!(
        admitted_linkage_with(&extracted, "app", &targets, "1.99.1", &mut r5, &mut io)
            .unwrap_err()
            .message
            .contains("llvm-readobj failed")
    );
}

#[test]
fn cli_admitted_linkage_runs_end_to_end_with_stub_toolchain() {
    let dir = tempdir();
    let extracted = dir.path().join("extracted");
    std::fs::create_dir_all(extracted.join("x86_64-unknown-linux-musl")).unwrap();
    std::fs::create_dir_all(extracted.join("x86_64-apple-darwin")).unwrap();
    let linux_exe = extracted.join("x86_64-unknown-linux-musl").join("app");
    std::fs::write(&linux_exe, b"elf").unwrap();
    let darwin_exe = extracted.join("x86_64-apple-darwin").join("app");
    std::fs::write(
        &darwin_exe,
        make_macho(
            0x0100_0007,
            "/usr/lib/dyld",
            &["/usr/lib/libSystem.B.dylib"],
            false,
        ),
    )
    .unwrap();
    // Place a decoy consumer rust-toolchain.toml in caller cwd.
    std::fs::write(
        dir.path().join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"nightly\"\n",
    )
    .unwrap();

    let sysroot = dir.path().join("sysroot");
    let host = "x86_64-unknown-linux-gnu";
    let readobj_dir = sysroot.join("lib").join("rustlib").join(host).join("bin");
    std::fs::create_dir_all(&readobj_dir).unwrap();
    let readobj_src = FakeGh::program("llvm-readobj", json!([]));
    let readobj_exe = readobj_dir.join(format!("llvm-readobj{}", std::env::consts::EXE_SUFFIX));
    let src_bin = readobj_src
        .bin()
        .join(format!("llvm-readobj{}", std::env::consts::EXE_SUFFIX));
    if std::fs::hard_link(&src_bin, &readobj_exe).is_err() {
        std::fs::copy(&src_bin, &readobj_exe).unwrap();
    }

    let resolved_linux = release_policy::py::resolve(&linux_exe)
        .to_string_lossy()
        .into_owned();
    let fake = FakeGh::program(
        "rustup",
        json!([
            rule(
                &[
                    "toolchain",
                    "install",
                    "1.99.1",
                    "--profile",
                    "minimal",
                    "--component",
                    "llvm-tools",
                    "--no-self-update"
                ],
                "",
                "",
                0
            ),
            rule(&["+1.99.1", "-vV"], &format!("host: {host}\n"), "", 0),
            rule(
                &["+1.99.1", "--print", "sysroot"],
                &format!("{}\n", sysroot.to_string_lossy()),
                "",
                0
            ),
            rule(
                &[
                    "--file-headers",
                    "--needed-libs",
                    "--program-headers",
                    &resolved_linux
                ],
                LINUX_CLEAN,
                "",
                0
            ),
        ]),
    );
    let fake_rustc = FakeGh::program("rustc", json!([]));
    let mut env = fake.env();
    for (k, v) in &mut env {
        if k == "PATH" {
            let mut dirs: Vec<PathBuf> = vec![fake_rustc.bin()];
            dirs.extend(std::env::split_paths(v));
            *v = std::env::join_paths(dirs)
                .unwrap()
                .to_string_lossy()
                .into_owned();
        }
    }
    let env_ref: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

    // Missing args exits 64; unrequested --toolchain flag is rejected by clap (exit 2).
    let usage = cli_env(dir.path(), &["admitted_linkage", "extracted"], "", &env_ref);
    assert_eq!(usage.code, 64);
    let bad_flag = cli_env(
        dir.path(),
        &[
            "admitted-linkage",
            "--toolchain",
            "1.99.1",
            "extracted",
            "app",
            "x86_64-apple-darwin",
        ],
        "",
        &env_ref,
    );
    assert_eq!(bad_flag.code, 2);

    // Relative extracted path with both Linux and macOS targets succeeds.
    let ok = cli_env(
        dir.path(),
        &[
            "admitted-linkage",
            "extracted",
            "app",
            "x86_64-unknown-linux-musl",
            "x86_64-apple-darwin",
        ],
        "",
        &env_ref,
    );
    assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
}
