# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Differential check of the archive corpus that tests/rust/archive_corpus.rs writes.

For every archive the port accepts, Python's zipfile or tarfile, bsdtar (also
streaming a ZIP), UnZip, 7-Zip and GNU tar, where installed, must exit 0 and
write exactly the port's files; and scripts/binary_release.py must accept it.

usage: ARCHIVE_CORPUS_DIR=<dir> cargo test --test archive_corpus
       python3.14 tests/parity/archive_corpus.py <dir>
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WIN, LINUX = "x86_64-pc-windows-msvc", "x86_64-unknown-linux-musl"


def load_script():
    spec = importlib.util.spec_from_file_location("binary_release", ROOT / "scripts" / "binary_release.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["binary_release"] = module
    spec.loader.exec_module(module)
    return module


def tree(root: Path) -> dict[str, bytes | str]:
    found: dict[str, bytes | str] = {}
    # Extractors apply the archive's modes; make everything readable first.
    subprocess.run(["chmod", "-R", "u+rwX", str(root)], check=True)
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            found[rel] = f"symlink to {path.readlink()}"
        elif path.is_dir():
            found[rel] = "directory"
        else:
            found[rel] = path.read_bytes()
    return found


def run_tool(command: list[str], archive: Path, out: Path, stdin: bool) -> int:
    with archive.open("rb") as handle:
        return subprocess.run(
            command, cwd=out, stdin=handle if stdin else subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
        ).returncode


def extractors(is_zip: bool) -> list[tuple[str, object]]:
    """(name, how): how is a command (the archive path and out dir are filled in) or a function."""
    def with_zipfile(archive: Path, out: Path) -> int:
        with zipfile.ZipFile(archive) as opened:
            opened.extractall(out)
        return 0

    def with_tarfile(archive: Path, out: Path) -> int:
        with tarfile.open(archive, "r:gz") as opened:
            opened.extractall(out, filter="fully_trusted")
        return 0

    tools: list[tuple[str, object]] = [("zipfile", with_zipfile) if is_zip else ("tarfile", with_tarfile)]
    have = {name: shutil.which(name) for name in ("bsdtar", "unzip", "7z", "tar")}
    if have["bsdtar"]:
        tools.append(("bsdtar", ["bsdtar", "-xf", "{archive}"]))
        if is_zip:
            tools.append(("bsdtar-stream", ["bsdtar", "-xf", "-"]))
    if is_zip and have["unzip"]:
        tools.append(("unzip", ["unzip", "-qq", "-o", "{archive}"]))
    if is_zip and have["7z"]:
        tools.append(("7z", ["7z", "x", "-y", "{archive}"]))
    if not is_zip and have["tar"]:
        tools.append(("gnu-tar", ["tar", "-xzf", "{archive}"]))
    return tools


def main() -> int:
    corpus = Path(sys.argv[1]).resolve()
    script = load_script()
    counts = {"cases": 0, "accepted": 0, "refused": 0, "stricter": 0, "extractions": 0}
    problems: list[str] = []
    tools_seen: set[str] = set()
    for line in (corpus / "outcomes.txt").read_text(encoding="utf-8").splitlines():
        case, verdict = line.split("\t", 1)
        is_zip = case.startswith("zip-")
        archive = corpus / f"{case}.{'zip' if is_zip else 'tar.gz'}"
        counts["cases"] += 1
        with tempfile.TemporaryDirectory() as scratch:
            try:
                script.verify(archive=archive, binary="app", triple=WIN if is_zip else LINUX,
                              extract_dir=Path(scratch) / "x")
                script_accepts = True
            except BaseException:  # noqa: BLE001 - any refusal counts
                script_accepts = False
        if verdict.startswith("refuse "):
            counts["refused"] += 1
            counts["stricter"] += script_accepts
            continue
        counts["accepted"] += 1
        if not script_accepts:
            problems.append(f"{case}: the port accepts what the script refuses")
        expected = tree(corpus / f"{case}.port")
        for name, how in extractors(is_zip):
            tools_seen.add(name)
            with tempfile.TemporaryDirectory() as scratch:
                out = Path(scratch)
                try:
                    if callable(how):
                        code = how(archive, out)
                    else:
                        command = [str(archive) if part == "{archive}" else part for part in how]
                        code = run_tool(command, archive, out, stdin="-" in command)
                except BaseException as error:  # noqa: BLE001
                    code = f"{type(error).__name__}: {error}"
                got = tree(out)
            counts["extractions"] += 1
            if code != 0 or got != expected:
                problems.append(f"{case}: {name} exit {code}, wrote {sorted(got)}"
                                f"{'' if got.keys() != expected.keys() else ' (other bytes)'}")
    print("archive corpus:", ", ".join(f"{v} {k}" for k, v in counts.items()),
          "| tools:", ", ".join(sorted(tools_seen)))
    for problem in problems:
        print("MISMATCH", problem)
    print(f"{len(problems)} mismatches")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
