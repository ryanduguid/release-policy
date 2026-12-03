# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Compare a pinned Python skill bundle builder with a Rust release-policy binary."""

from __future__ import annotations

import argparse
import errno
import io
import os
import random
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Case:
    name: str
    mtime: int | str
    archives: tuple[str, ...]
    files: dict[str, bytes]
    status: int = 0
    diagnostic: str = ""
    entries: int | None = None
    use_absolute_paths: bool = False
    output: str = "bundle.zip"
    output_absent: bool = False
    prefix_options: tuple[str, ...] = ()


def inner_zip(rng: random.Random, name: str, count: int) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr(zipfile.ZipInfo(f"{name}/SKILL.md"), "# Fabricated skill\n")
        for index in range(count):
            archive.writestr(
                zipfile.ZipInfo(f"{name}/data-{index}.bin"),
                rng.randbytes(rng.randrange(0, 8193)),
                compress_type=rng.choice((zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED)),
            )
    return stream.getvalue()


def cases() -> list[Case]:
    rng = random.Random(20261120)
    corpus: list[Case] = []
    for index in range(64):
        names = ("a", "a-two", "b", "C", "data_1", "data.2", "small-pack", "z")
        stems = rng.sample(names, 1 if index == 0 else rng.randrange(1, len(names) + 1))
        files = {
            f"input {index}/example-1.2.3-{stem}.zip": inner_zip(rng, stem, rng.randrange(4))
            for stem in stems
        }
        mtime = (
            (315_532_800, 4_354_819_199, 951_827_697)[index]
            if index < 3
            else rng.randrange(315_532_800, 4_354_819_200)
        )
        corpus.append(Case(f"generated-{index}", mtime, tuple(files), files))
        if index == 9:
            corpus.append(Case("reversed-order", mtime, tuple(reversed(files)), files))
    one = {"a/skill.zip": inner_zip(rng, "a", 0)}
    three = one | {
        "b/skill.zip": inner_zip(rng, "b", 1),
        "c/skill.zip": inner_zip(rng, "c", 2),
    }
    normal = 1_234_567_891
    unicode_files = {
        f"inputs/example-1.2.3-{name}.zip": inner_zip(rng, name, 1)
        for name in ("ascii", "café", "Ω", "🧪")
    }
    corpus.append(Case("unicode", normal, tuple(unicode_files), unicode_files))
    corpus.append(Case("absolute-paths", "1_234_567_891", tuple(one), one, use_absolute_paths=True))
    corpus.append(
        Case("repeated-options", normal, tuple(one), one, prefix_options=("--mtime", "1", "--output", "unused.zip"))
    )
    corpus.extend(
        [
            Case("duplicate", normal, tuple(three), three, diagnostic="duplicate"),
            Case("existing", normal, tuple(one), one | {"bundle.zip": b"keep"}, 1, "exists"),
            Case("missing-first", normal, ("absent.zip", *one), one, 1, "missing", 0),
            Case("missing-later", normal, ("z.zip", *one), one, 1, "missing", 1),
            Case("parent-basename", normal, ("dir/..", "!.zip"), {"!.zip": next(iter(one.values())), "dir/a.zip": b""},
                 1, "directory", 1),
            Case("before-1980", 315_532_799, tuple(one), one, 1, "before-1980", 0),
            Case("after-2107", 4_354_819_200, tuple(one), one, 1, "after-2107", 0),
            Case("after-2107-missing-input", 4_354_819_200, ("absent.zip",), {}, 1, "missing", 0),
            Case("gmtime-overflow", 2**63 - 1, tuple(one), one, 1, "gmtime", output_absent=True),
        ]
    )
    # Windows rejects these in gmtime(); POSIX gets as far as writing the ZIP.
    for name, mtime in (("end-of-year-9999", 253_402_300_799), ("year-10000", 253_402_300_800)):
        if os.name == "nt":
            corpus.append(Case(name, mtime, tuple(one), one, 1, "gmtime", output_absent=True))
        else:
            corpus.append(Case(name, mtime, tuple(one), one, 1, "after-2107", 0))
    # The publisher uses Python 3.14. Windows 3.15 added pre-epoch FILETIME support.
    if os.name == "nt" and sys.version_info[:2] == (3, 14):
        corpus.extend([
            Case("windows-before-utc-range", -43_201, tuple(one), one, 1, "gmtime", output_absent=True),
            Case("windows-utc-range-start", -43_200, tuple(one), one, 1, "before-1980", 0),
            Case("windows-utc-range-end", 32_536_850_399, tuple(one), one, 1, "after-2107", 0),
            Case("windows-after-utc-range", 32_536_850_400, tuple(one), one, 1, "gmtime", output_absent=True),
        ])
    if sys.platform == "linux" and sys.maxsize == 2**63 - 1:
        lower = -67_768_040_609_740_800
        rollover = 67_767_976_233_532_800
        upper = 67_768_036_191_676_800
        corpus.extend([
            Case("linux-before-utc-range", lower - 1, tuple(one), one, 1, "gmtime", output_absent=True),
            Case("linux-utc-range-start", lower, tuple(one), one, 1, "before-1980", 0),
            Case("linux-before-year-wrap", rollover - 1, tuple(one), one, 1, "after-2107", 0),
            Case("linux-year-wrap", rollover, tuple(one), one, 1, "before-1980", 0),
            Case("linux-utc-range-end", upper - 1, tuple(one), one, 1, "before-1980", 0),
            Case("linux-after-utc-range", upper, tuple(one), one, 1, "gmtime", output_absent=True),
        ])
    corpus.append(Case("output-is-an-input", normal, ("bundle.zip", "a.zip"), {"a.zip": next(iter(one.values()))}))
    if os.name == "posix":
        raw = os.fsdecode(b"raw-\xff")
        nested = {f"{raw}/skill.zip": next(iter(one.values()))}
        # pathlib removes the trailing slash even from a native-byte path.
        paths = tuple(f"{path}/" for path in nested)
        corpus.append(Case("native-paths", normal, paths, nested, output=f"{raw}.zip"))
        invalid_basename = {f"{raw}.zip": next(iter(one.values()))}
        corpus.append(
            Case("non-utf8-basename", normal, tuple(invalid_basename), invalid_basename, 1, "basename", 0)
        )
    return corpus


def tree(root: Path) -> dict[str, bytes | None]:
    entries: dict[str, bytes | None] = {}
    for path in root.rglob("*"):
        if path.is_symlink():
            raise AssertionError(f"unexpected symlink {path}")
        entries[path.relative_to(root).as_posix()] = None if path.is_dir() else path.read_bytes()
    return entries


def run(command: list[str], case: Case) -> tuple[int, bytes, bytes, bytes | None]:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for filename, data in case.files.items():
            path = root / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        before = tree(root)
        output = case.output
        archives = case.archives
        if case.use_absolute_paths:
            output = str(root / output)
            archives = tuple(str(root / archive) for archive in archives)
        result = subprocess.run(
            [*command, *case.prefix_options, "--mtime", str(case.mtime), "--output", output, *archives],
            cwd=root,
            capture_output=True,
            check=False,
            timeout=20,
            env=os.environ | {"PYTHONUTF8": "1", "PYTHONWARNINGS": "default", "PYTHON_COLORS": "0"},
        )
        after = tree(root)
        old_bundle = before.pop(case.output, None)
        label = f"{case.name} ({command[0]})"
        if case.output_absent:
            assert case.output not in after, f"{label}: output must be absent"
            bundle = None
        else:
            assert case.output in after, f"{label}: expected output is absent"
            bundle = after.pop(case.output)
            assert bundle is not None, f"{label}: output must be a file"
            if old_bundle is not None:
                assert bundle == old_bundle, label
            else:
                with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
                    expected = len(case.archives) if case.entries is None else case.entries
                    assert len(archive.infolist()) == expected, label
                    assert archive.testzip() is None, label
        assert after == before, f"{case.name}: unexpected writes ({command[0]})"
        return result.returncode, result.stdout, result.stderr, bundle


def assert_diagnostic(case: Case, python: bytes, rust: bytes) -> None:
    newline = os.linesep.encode()
    if case.diagnostic == "duplicate":
        assert python.count(b"UserWarning: Duplicate name: 'skill.zip'" + newline) == 1, python
        assert rust == b"build-skill-bundle: Duplicate name: 'skill.zip'" + newline, rust
        return
    assert python.startswith(b"Traceback (most recent call last):" + newline), python
    if case.diagnostic == "directory":
        message = b"Permission denied" if os.name == "nt" else b"Is a directory"
        assert message.lower() in python.lower() and message.lower() in rust.lower(), (python, rust)
        return
    message = {
        "exists": "[Errno 17] File exists: 'bundle.zip'",
        "missing": f"[Errno 2] No such file or directory: '{case.archives[0]}'",
        "before-1980": "ZIP does not support timestamps before 1980",
        "after-2107": "ZIP does not support timestamps after 2107",
        "gmtime": "timestamp is out of range for UTC conversion",
        "basename": "ZIP archive basename must be valid UTF-8",
    }[case.diagnostic].encode()
    assert rust == b"release-policy: " + message + newline, rust
    if case.diagnostic == "after-2107":
        assert python.splitlines()[-1].startswith(b"struct.error: "), python
    elif case.diagnostic == "gmtime":
        number = errno.EINVAL if os.name == "nt" else errno.EOVERFLOW
        error = str(OSError(number, os.strerror(number))).encode()
        assert python.endswith(b"OSError: " + error + newline), python
    elif case.diagnostic == "basename":
        assert python.splitlines()[-1].startswith(b"UnicodeEncodeError: "), python
    else:
        assert python.endswith(b": " + message + newline), python


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("python_script", type=Path, help="build_skill_bundle.py from the pinned base")
    parser.add_argument("rust_binary", type=Path)
    args = parser.parse_args()
    old = [sys.executable, "-B", str(args.python_script.resolve(strict=True))]
    new = [str(args.rust_binary.resolve(strict=True)), "build-skill-bundle"]
    exact = 0
    documented = 0
    for case in cases():
        py_status, py_stdout, py_stderr, py_bundle = run(old, case)
        rs_status, rs_stdout, rs_stderr, rs_bundle = run(new, case)
        assert (py_status, py_stdout) == (rs_status, rs_stdout) == (case.status, b""), case.name
        assert py_bundle == rs_bundle, f"{case.name}: bundle bytes differ"
        if case.diagnostic:
            assert_diagnostic(case, py_stderr, rs_stderr)
            documented += 1
        else:
            assert py_stderr == rs_stderr == b"", case.name
            exact += 1
    print(f"{exact} exact cases, {documented} documented stderr differences, 0 unexpected writes")


if __name__ == "__main__":
    main()
