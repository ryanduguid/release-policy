# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Differential parity harness: scripts/binary_release.py vs `release-policy binary-release`."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "binary_release.py"
LINUX = "x86_64-unknown-linux-musl"
MACOS_ARM = "aarch64-apple-darwin"
WIN = "x86_64-pc-windows-msvc"


def find_binary(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    env = os.environ.get("RELEASE_POLICY_BIN")
    if env:
        return Path(env).resolve()
    exe = "release-policy.exe" if os.name == "nt" else "release-policy"
    for profile in ("release", "debug"):
        candidate = ROOT / "target" / profile / exe
        if candidate.exists():
            return candidate
    raise FileNotFoundError("pass --binary or set RELEASE_POLICY_BIN")


def run_both(
    binary: Path, cwd: Path, args: list[str], env: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess[str], subprocess.CompletedProcess[str]]:
    run_env = env if env is not None else dict(os.environ)
    py = subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=cwd,
        env=run_env,
        text=True,
        encoding="utf-8",
        capture_output=True,
    )
    rs = subprocess.run(
        [str(binary), "binary-release", *args],
        cwd=cwd,
        env=run_env,
        text=True,
        encoding="utf-8",
        capture_output=True,
    )
    return py, rs


def assert_parity(
    binary: Path, cwd: Path, args: list[str], env: dict[str, str] | None = None
) -> None:
    py, rs = run_both(binary, cwd, args, env=env)
    assert py.returncode == rs.returncode, (
        f"{args}: rc py={py.returncode} rs={rs.returncode}\n"
        f"py={py.stderr}\nrs={rs.stderr}"
    )
    assert py.stdout == rs.stdout, f"{args}: stdout mismatch\npy={py.stdout!r}\nrs={rs.stdout!r}"
    if py.returncode != 0:
        assert rs.stderr.startswith("binary_release: ") or py.returncode == 2
        if py.returncode == 1:
            assert py.stderr == rs.stderr, (
                f"{args}: stderr mismatch\npy={py.stderr!r}\nrs={rs.stderr!r}"
            )


def assert_same_exit(
    binary: Path, cwd: Path, args: list[str], env: dict[str, str] | None = None
) -> None:
    """For a refusal the script raises outside its handler, so prints a traceback."""
    py, rs = run_both(binary, cwd, args, env=env)
    assert py.returncode == rs.returncode == 1, (
        f"{args}: rc py={py.returncode} rs={rs.returncode}\npy={py.stderr}\nrs={rs.stderr}"
    )
    assert rs.stderr.startswith("binary_release: "), rs.stderr


def stored_zip(entries: list[tuple[bytes, bytes, bytes]]) -> bytes:
    """A stored ZIP of (central directory name, local header name, data) entries."""
    out, central = b"", b""
    for central_name, local_name, data in entries:
        sums = struct.pack("<III", zlib.crc32(data), len(data), len(data))
        offset = len(out)
        out += struct.pack("<4sHHHHH", b"PK\x03\x04", 20, 0, 0, 0, 0x21) + sums
        out += struct.pack("<HH", len(local_name), 0) + local_name + data
        central += struct.pack("<4sHHHHHH", b"PK\x01\x02", (3 << 8) | 20, 20, 0, 0, 0, 0x21)
        central += sums + struct.pack("<HHHHHII", len(central_name), 0, 0, 0, 0,
                                      0o100644 << 16, offset) + central_name
    end = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, len(entries), len(entries),
                      len(central), len(out), 0)
    return out + central + end


def macho_file(cputype: int, commands: list[tuple[int, bytes]]) -> bytes:
    body = b"".join(
        struct.pack("<II", cmd, 8 + len(payload)) + payload for cmd, payload in commands
    )
    header = struct.pack("<8I", 0xFEEDFACF, cputype, 0, 2, len(commands), len(body), 0, 0)
    return header + body


def macho_str(text: bytes) -> bytes:
    raw = text + b"\0"
    pad = (-len(raw)) % 8
    return struct.pack("<I", 24) + (b"\0" * 12) + raw + (b"\0" * pad)


def write_tar_gz(path: Path, entries: list[tuple[str, bytes, bytes, int]]) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data, kind, mode in entries:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.size = len(data)
            info.mode = mode
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
    with gzip.GzipFile(path, mode="wb", mtime=0) as gz:
        gz.write(buf.getvalue())


def archive_signature(path: Path, is_zip: bool) -> list[tuple[str, bytes, int]]:
    if is_zip:
        with zipfile.ZipFile(path) as zf:
            return sorted(
                (i.filename, zf.read(i), (i.external_attr >> 16) & 0o7777)
                for i in zf.infolist()
            )
    with tarfile.open(path, "r:gz") as tf:
        return sorted(
            (m.name, tf.extractfile(m).read(), m.mode & 0o7777) for m in tf.getmembers()
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default=None)
    args = parser.parse_args()
    binary = find_binary(args.binary)

    compared = 0
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw).resolve()
        ws = tmp / "ws"
        ws.mkdir()
        src = ws / "comp"
        (src / "sub").mkdir(parents=True)
        (ws / "LICENSE").write_text("root lic\n", encoding="utf-8")
        (ws / "README.md").write_text("root readme\n", encoding="utf-8")
        (src / "LICENSE").write_text("comp lic\n", encoding="utf-8")
        (src / "README.md").write_text("comp readme\n", encoding="utf-8")
        (src / "NOTICE").write_text("notice\n", encoding="utf-8")
        (src / "sub" / "data.txt").write_text("data\n", encoding="utf-8")
        manifest = src / "Cargo.toml"
        manifest.write_text(
            '[package]\nname = "demo"\nversion = "1.2.3"\npublish = false\n',
            encoding="utf-8",
        )
        (ws / "rust-toolchain.toml").write_text(
            '[toolchain]\nchannel = "1.99.1"\n', encoding="utf-8"
        )
        execs = ws / "execs"
        execs.mkdir()
        (execs / "demo").write_bytes(b"#!/bin/sh\necho demo 1.2.3\n")
        (execs / "demo").chmod(0o755)
        (execs / "demo.exe").write_bytes(b"MZ")
        if os.name == "nt":
            (execs / "demo.cmd").write_bytes(b"@echo off\r\necho demo 1.2.3\r\n")

        env = dict(os.environ)
        env["GITHUB_WORKSPACE"] = str(ws)

        bad_manifest = ws / "bad_Cargo.toml"
        bad_manifest.write_text('[package]\nname = "demo"\nversion = "1.2.3"\n', encoding="utf-8")
        ws_manifest = ws / "ws_Cargo.toml"
        ws_manifest.write_text(
            '[package]\nname = "demo"\nversion.workspace = true\n', encoding="utf-8"
        )
        for cmd in (
            ["cargo-package", "--version", "1.2.3", "--binary", "demo", "--manifest", str(manifest)],
            ["cargo-package", "--version", "1.2.4", "--binary", "demo", "--manifest", str(manifest)],
            ["cargo-package", "--version", "1.2.3", "--binary", "other", "--manifest", str(manifest)],
            [
                "cargo-package",
                "--version",
                "1.2.3",
                "--binary",
                "demo",
                "--manifest",
                str(bad_manifest),
            ],
            [
                "cargo-package",
                "--version",
                "1.2.3",
                "--binary",
                "demo",
                "--manifest",
                str(ws_manifest),
            ],
        ):
            assert_parity(binary, ws, cmd, env=env)
            compared += 1

        registry_manifest = ws / "registry_Cargo.toml"
        for publish in ('["crates-io"]', '["crates-io", "other"]', "false", "true", "[]"):
            registry_manifest.write_text(
                f'[package]\nname = "demo"\nversion = "1.2.3"\npublish = {publish}\n',
                encoding="utf-8",
            )
            args = ["cargo-package", "--version", "1.2.3", "--binary", "demo",
                    "--manifest", str(registry_manifest)]
            for registry in ("none", "crates-io"):
                assert_parity(binary, ws, [*args, "--crate-registry", registry], env=env)
                compared += 1

        assert_parity(binary, ws, ["toolchain", "--source", str(src), "--root", str(ws)], env=env)
        compared += 1
        assert_parity(
            binary, ws, ["toolchain", "--source", str(ws.parent), "--root", str(ws)], env=env
        )
        compared += 1
        (src / "rust-toolchain").write_text("1.99.1\n", encoding="utf-8")
        assert_parity(binary, ws, ["toolchain", "--source", str(src), "--root", str(ws)], env=env)
        (src / "rust-toolchain").unlink()
        compared += 1

        assert_parity(binary, ws, ["assets", "--stem", "demo-app", "--version", "1.2.3"], env=env)
        compared += 1

        for triple, is_zip in ((LINUX, False), (WIN, True)):
            py_out = ws / f"py_out_{triple}"
            rs_out = ws / f"rs_out_{triple}"
            pkg_base = [
                "package",
                "--binary",
                "demo",
                "--target",
                triple,
                "--stem",
                "demo-app",
                "--version",
                "1.2.3",
                "--epoch",
                "1700000000",
                "--executables",
                str(execs),
                "--source",
                str(src),
                "--root",
                str(ws),
                "--data-files",
                "sub/data.txt",
            ]
            py_p = subprocess.run(
                [sys.executable, str(SCRIPT), *pkg_base, "--output-dir", str(py_out)],
                cwd=ws,
                env=env,
                text=True,
                encoding="utf-8",
                capture_output=True,
            )
            rs_p = subprocess.run(
                [str(binary), "binary-release", *pkg_base, "--output-dir", str(rs_out)],
                cwd=ws,
                env=env,
                text=True,
                encoding="utf-8",
                capture_output=True,
            )
            assert py_p.returncode == rs_p.returncode == 0, (py_p, rs_p)
            py_arc = Path(py_p.stdout.strip())
            rs_arc = Path(rs_p.stdout.strip())
            assert py_arc.name == rs_arc.name
            assert archive_signature(py_arc, is_zip) == archive_signature(rs_arc, is_zip)
            compared += 1

            for arc in (py_arc, rs_arc):
                assert_parity(
                    binary,
                    ws,
                    [
                        "verify",
                        "--binary",
                        "demo",
                        "--target",
                        triple,
                        "--archive",
                        str(arc),
                        "--data-files",
                        "sub/data.txt",
                    ],
                    env=env,
                )
                compared += 1

        assert_parity(
            binary,
            ws,
            [
                "package",
                "--binary",
                "demo",
                "--target",
                LINUX,
                "--stem",
                "demo-app",
                "--version",
                "1.2.3",
                "--epoch",
                "-5",
                "--executables",
                str(execs),
                "--source",
                str(src),
                "--root",
                str(ws),
                "--output-dir",
                str(ws / "bad_out"),
            ],
            env=env,
        )
        compared += 1

        pax_tar = ws / "pax.tar.gz"
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w", format=tarfile.PAX_FORMAT) as tf:
            info = tarfile.TarInfo("demo")
            info.size = 1
            info.mode = 0o755
            info.pax_headers = {"comment": "hi"}
            tf.addfile(info, io.BytesIO(b"x"))
        pax_tar.write_bytes(gzip.compress(b.getvalue()))
        for trap_tar in (pax_tar,):
            assert_parity(
                binary,
                ws,
                ["verify", "--binary", "demo", "--target", LINUX, "--archive", str(trap_tar)],
                env=env,
            )
            compared += 1

        trav_tar = ws / "trav.tar.gz"
        write_tar_gz(trav_tar, [("../demo", b"x", tarfile.REGTYPE, 0o755)])
        abs_tar = ws / "abs.tar.gz"
        write_tar_gz(abs_tar, [("/etc/demo", b"x", tarfile.REGTYPE, 0o755)])
        root_tar = ws / "root.tar.gz"
        write_tar_gz(root_tar, [("/", b"x", tarfile.REGTYPE, 0o755)])
        trail_tar = ws / "trail.tar.gz"
        write_tar_gz(trail_tar, [("demo/", b"x", tarfile.REGTYPE, 0o755)])
        bs_tar = ws / "bs.tar.gz"
        write_tar_gz(bs_tar, [("\\evil", b"x", tarfile.REGTYPE, 0o755)])
        sym_tar = ws / "sym.tar.gz"
        write_tar_gz(sym_tar, [("demo", b"", tarfile.SYMTYPE, 0o777)])
        lnk_tar = ws / "lnk.tar.gz"
        write_tar_gz(lnk_tar, [("demo", b"", tarfile.LNKTYPE, 0o755)])
        cont_tar = ws / "cont.tar.gz"
        write_tar_gz(cont_tar, [("demo", b"x", tarfile.CONTTYPE, 0o755)])
        drv_tar = ws / "drv.tar.gz"
        write_tar_gz(drv_tar, [("C:demo", b"x", tarfile.REGTYPE, 0o755)])
        unc_tar = ws / "unc.tar.gz"
        write_tar_gz(unc_tar, [("\\\\server\\share\\demo", b"x", tarfile.REGTYPE, 0o755)])
        gnu_tar = ws / "gnu.tar.gz"
        b_gnu = io.BytesIO()
        with tarfile.open(fileobj=b_gnu, mode="w", format=tarfile.GNU_FORMAT) as tf:
            info = tarfile.TarInfo("demo")
            info.size, info.mode = 1, 0o755
            tf.addfile(info, io.BytesIO(b"x"))
        gnu_tar.write_bytes(gzip.compress(b_gnu.getvalue()))
        for trap_tar in (
            trav_tar, abs_tar, root_tar, trail_tar, bs_tar, sym_tar,
            lnk_tar, cont_tar, drv_tar, unc_tar, gnu_tar,
        ):
            assert_parity(
                binary,
                ws,
                ["verify", "--binary", "demo", "--target", LINUX, "--archive", str(trap_tar)],
                env=env,
            )
            compared += 1

        zip64 = ws / "z64.zip"
        with zipfile.ZipFile(zip64, "w") as zf:
            zi = zipfile.ZipInfo("demo.exe")
            zi.file_size = 1
            zf.writestr(zi, b"x")
        raw_z = zip64.read_bytes()
        idx = raw_z.rfind(b"PK\x05\x06")
        zip64.write_bytes(raw_z[:idx] + b"PK\x06\x07" + (b"\0" * 16) + raw_z[idx:])

        trav_zip = ws / "trav.zip"
        with zipfile.ZipFile(trav_zip, "w") as zf:
            zf.writestr("../demo.exe", b"x")
        abs_zip = ws / "abs.zip"
        with zipfile.ZipFile(abs_zip, "w") as zf:
            zf.writestr("/etc/demo.exe", b"x")
        bs_zip = ws / "bs.zip"
        with zipfile.ZipFile(bs_zip, "w") as zf:
            zf.writestr("\\evil.exe", b"x")
        drv_zip = ws / "drv.zip"
        with zipfile.ZipFile(drv_zip, "w") as zf:
            zf.writestr("C:demo.exe", b"x")
        unc_zip = ws / "unc.zip"
        with zipfile.ZipFile(unc_zip, "w") as zf:
            zf.writestr("\\\\server\\share\\demo.exe", b"x")
        nul_zip = ws / "nul.zip"
        nul_zip.write_bytes(stored_zip([(b"LICENSE\0../escape", b"LICENSE\0../escape", b"x")]))
        zsym_zip = ws / "zsym.zip"
        with zipfile.ZipFile(zsym_zip, "w") as zf:
            zi = zipfile.ZipInfo("NOTICE")
            zi.external_attr = 0o120777 << 16
            zf.writestr(zi, b"target")
        for trap_zip in (zip64, trav_zip, abs_zip, bs_zip, drv_zip, unc_zip, nul_zip, zsym_zip):
            assert_parity(
                binary,
                ws,
                ["verify", "--binary", "demo", "--target", WIN, "--archive", str(trap_zip)],
                env=env,
            )
            compared += 1

        # Refusals zipfile and tarfile make that the port must keep.
        entries = [(b"demo.exe", b"demo.exe", b"x"), (b"LICENSE", b"LICENSE", b"l"),
                   (b"README.md", b"README.md", b"r")]
        good = stored_zip(entries)
        first, last, end = good.find(b"PK\x01\x02"), good.rfind(b"PK\x01\x02"), len(good) - 22

        def patched(at: int, data: bytes) -> bytes:
            return good[:at] + data + good[at + len(data):]

        lying = stored_zip([(b"demo.exe", b"../evil.exe", b"x"), *entries[1:]])
        sizes = struct.pack("<II", 2, 2)
        for label, raw, same_text in (
            ("lying", lying, True),
            ("overlap", patched(first + 20, sizes), True),
            ("overlap_cd", patched(last + 20, sizes), True),
            ("bit5", patched(first + 8, b"\x20\x00"), False),
            ("bit6", patched(first + 8, b"\x40\x00"), False),
            ("version", patched(first + 6, b"\x40"), False),
            ("gap", good[:end] + b"junk" + good[end:], False),
        ):
            trap_zip = ws / f"{label}.zip"
            trap_zip.write_bytes(raw)
            args = ["verify", "--binary", "demo", "--target", WIN, "--archive", str(trap_zip)]
            if same_text:
                assert_parity(binary, ws, args, env=env)
            else:
                assert_same_exit(binary, ws, args, env=env)
            compared += 1

        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for name, data, mode in (("demo", b"x", 0o755), ("LICENSE", b"l", 0o644),
                                     ("README.md", b"r", 0o644)):
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), mode
                tf.addfile(info, io.BytesIO(data))
        pax = tarfile.TarInfo("PaxHeaders/x")
        pax.type = tarfile.XHDTYPE
        trailing_pax = ws / "trailing_pax.tar.gz"
        trailing_pax.write_bytes(
            gzip.compress(b.getvalue()[: 3 * 1024] + pax.tobuf(tarfile.USTAR_FORMAT) + bytes(1024))
        )
        assert_parity(
            binary,
            ws,
            ["verify", "--binary", "demo", "--target", LINUX, "--archive", str(trailing_pax)],
            env=env,
        )
        compared += 1

        for triple, epoch, check in ((LINUX, "8589934592", assert_parity),
                                     (WIN, "4354819200", assert_same_exit)):
            check(
                binary,
                ws,
                ["package", "--binary", "demo", "--target", triple, "--stem", "demo-app",
                 "--version", "1.2.3", "--epoch", epoch, "--executables", str(execs),
                 "--source", str(src), "--root", str(ws), "--output-dir",
                 str(ws / f"late_{triple}")],
                env=env,
            )
            compared += 1

        smoke_exe = execs / ("demo.cmd" if os.name == "nt" else "demo")
        for ver in ("1.2.3", "9.9.9"):
            assert_parity(
                binary,
                ws,
                ["smoke", "--version", ver, "--executable", str(smoke_exe)],
                env=env,
            )
            compared += 1

        for label, txt, target in (
            ("musl_ok", "Format: elf64-x86-64\nArch: x86_64\nNeededLibraries [\n]\n", LINUX),
            (
                "musl_dyn",
                "Format: elf64-x86-64\nArch: x86_64\nNeededLibraries [\n  libc.so.6\n]\n",
                LINUX,
            ),
            (
                "win_ok",
                "Format: COFF-x86-64\nArch: x86_64\n"
                "NeededLibraries [\n  KERNEL32.dll\n  api-ms-win-crt-math-l1-1-0.dll\n]\n",
                WIN,
            ),
            (
                "win_crt",
                "Format: COFF-x86-64\nArch: x86_64\nNeededLibraries [\n  VCRUNTIME140.dll\n]\n",
                WIN,
            ),
            (
                "win_foreign",
                "Format: COFF-x86-64\nArch: x86_64\nNeededLibraries [\n  evil.dll\n]\n",
                WIN,
            ),
        ):
            ro = ws / f"{label}.txt"
            ro.write_text(txt, encoding="utf-8")
            assert_parity(
                binary,
                ws,
                ["linkage", "--target", target, "--readobj-output", str(ro)],
                env=env,
            )
            compared += 1

        macho_ok = ws / "mach_ok"
        macho_ok.write_bytes(
            macho_file(
                0x0100000C,
                [
                    (0xE, macho_str(b"/usr/lib/dyld")),
                    (0xC, macho_str(b"/usr/lib/libSystem.B.dylib")),
                ],
            )
        )
        macho_bad = ws / "mach_rpath"
        macho_bad.write_bytes(macho_file(0x0100000C, [(0x8000001C, macho_str(b"@rpath/x"))]))
        for mp in (macho_ok, macho_bad):
            assert_parity(
                binary,
                ws,
                ["macho-linkage", "--target", MACOS_ARM, "--executable", str(mp)],
                env=env,
            )
            compared += 1

        sbom = ws / "demo.spdx.json"
        sbom.write_text(json.dumps({"packages": [{"name": "demo"}]}), encoding="utf-8")
        for pkg in ("demo", "other"):
            assert_parity(
                binary,
                ws,
                ["sbom-lists", "--package", pkg, "--sbom", str(sbom)],
                env=env,
            )
            compared += 1

        arc_src = ws / f"py_out_{LINUX}" / f"demo-app-1.2.3-{LINUX}.tar.gz"
        inc = ws / "inc"
        inc.mkdir()
        shutil.copy2(arc_src, inc / arc_src.name)
        digest = hashlib.sha256(arc_src.read_bytes()).hexdigest()
        (inc / f"{arc_src.name}.sha256").write_text(
            f"{digest}  {arc_src.name}\n", encoding="utf-8"
        )
        py_dist = ws / "py_dist"
        rs_dist = ws / "rs_dist"
        recv_common = [
            "receive",
            "--stem",
            "demo-app",
            "--version",
            "1.2.3",
            "--binary",
            "demo",
            "--target",
            LINUX,
            "--incoming",
            str(inc),
            "--source",
            str(src),
            "--root",
            str(ws),
            "--data-files",
            "sub/data.txt",
        ]
        py_r = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                *recv_common,
                "--dist",
                str(py_dist),
                "--extract-dir",
                str(ws / "py_ext"),
            ],
            cwd=ws,
            env=env,
            text=True,
            encoding="utf-8",
            capture_output=True,
        )
        rs_r = subprocess.run(
            [
                str(binary),
                "binary-release",
                *recv_common,
                "--dist",
                str(rs_dist),
                "--extract-dir",
                str(ws / "rs_ext"),
            ],
            cwd=ws,
            env=env,
            text=True,
            encoding="utf-8",
            capture_output=True,
        )
        assert py_r.returncode == rs_r.returncode == 0, (py_r, rs_r)
        assert Path(py_r.stdout.strip()).name == Path(rs_r.stdout.strip()).name
        compared += 1

        admit = ws / "admit"
        admit.mkdir()
        pub_py = ws / "pub_py"
        pub_rs = ws / "pub_rs"
        pub_py.mkdir()
        pub_rs.mkdir()
        inc_acc = ws / "inc_acc"
        inc_acc.mkdir()
        assets_list = subprocess.run(
            [sys.executable, str(SCRIPT), "assets", "--stem", "demo-app", "--version", "1.2.3"],
            cwd=ws,
            env=env,
            text=True,
            encoding="utf-8",
            capture_output=True,
            check=True,
        ).stdout.splitlines()
        for fname in assets_list:
            data = (
                json.dumps({"packages": [{"name": "demo"}]}).encode("utf-8")
                if fname.endswith(".spdx.json")
                else f"bytes:{fname}".encode("utf-8")
            )
            (admit / fname).write_bytes(data)
            (inc_acc / fname).write_bytes(data)
            if not fname.endswith(".spdx.json"):
                (pub_py / fname).write_bytes(data)
                (pub_rs / fname).write_bytes(data)
        d_cmd = ["digests", "--stem", "demo-app", "--version", "1.2.3", "--dist", str(admit)]
        assert_parity(binary, ws, d_cmd, env=env)
        compared += 1
        d_lines = subprocess.run(
            [str(binary), "binary-release", *d_cmd],
            cwd=ws,
            env=env,
            text=True,
            encoding="utf-8",
            capture_output=True,
            check=True,
        ).stdout.splitlines()
        acc_args = ["accept", "--stem", "demo-app", "--version", "1.2.3", "--incoming", str(inc_acc)]
        for dl in d_lines:
            acc_args.extend(["--digest", dl])
        py_a = subprocess.run(
            [sys.executable, str(SCRIPT), *acc_args, "--dist", str(pub_py)],
            cwd=ws,
            env=env,
            text=True,
            encoding="utf-8",
            capture_output=True,
        )
        rs_a = subprocess.run(
            [str(binary), "binary-release", *acc_args, "--dist", str(pub_rs)],
            cwd=ws,
            env=env,
            text=True,
            encoding="utf-8",
            capture_output=True,
        )
        assert py_a.returncode == rs_a.returncode == 0
        assert py_a.stdout == rs_a.stdout
        compared += 1

        link = ws / "sym_cargo.toml"
        try:
            link.symlink_to(manifest)
            has_symlink = True
        except OSError:
            has_symlink = False
        if has_symlink:
            assert_parity(
                binary,
                ws,
                ["cargo-package", "--version", "1.2.3", "--binary", "demo", "--manifest", str(link)],
                env=env,
            )
            compared += 1
        outside = (
            str(
                Path(os.environ.get("SystemRoot", r"C:\Windows"))
                / "System32"
                / "drivers"
                / "etc"
                / "hosts"
            )
            if os.name == "nt"
            else "/etc/hosts"
        )
        assert_parity(
            binary,
            ws,
            ["sbom-lists", "--package", "demo", "--sbom", outside],
            env=env,
        )
        compared += 1

    print(f"binary-release parity: {compared} inputs compared, 0 unexplained differences")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
