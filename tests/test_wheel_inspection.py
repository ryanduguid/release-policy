# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Deterministic wheel and source distribution inspection fixture tests.

Exercises the real pinned twine and check-wheel-contents tools against locally
constructed valid and defective distributions, asserting both exit status and
expected check identifiers or diagnostics.
"""

from __future__ import annotations

import base64
import hashlib
import io
import shutil
import subprocess  # nosec B404: invokes pinned twine and check-wheel-contents on fixtures
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

VALID_METADATA = (
    "Metadata-Version: 2.1\n"
    "Name: sample-pkg\n"
    "Version: 1.0.0\n"
    "Summary: Deterministic fixture package\n"
    "Description-Content-Type: text/x-rst\n"
    "\n"
    "Sample Package\n"
    "==============\n"
    "\n"
    "A valid reStructuredText description.\n"
)

INVALID_RST_METADATA = (
    "Metadata-Version: 2.1\n"
    "Name: sample-pkg\n"
    "Version: 1.0.0\n"
    "Summary: Broken reStructuredText fixture\n"
    "Description-Content-Type: text/x-rst\n"
    "\n"
    "Broken\n"
    "===\n"
    "\n"
    ".. unknown-directive-xyz::\n"
    "   :bad-option:\n"
)

INVALID_REQUIRED_METADATA = (
    "Metadata-Version: 2.1\n"
    "Summary: Missing Name and Version\n"
)

WHEEL_META = (
    "Wheel-Version: 1.0\n"
    "Generator: fixture\n"
    "Root-Is-Purelib: true\n"
    "Tag: py3-none-any\n"
)


def _record_line(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"{name},sha256={digest},{len(data)}"


def _build_wheel(
    path: Path,
    files: dict[str, bytes],
    *,
    metadata: str = VALID_METADATA,
    dist_info: str = "sample_pkg-1.0.0.dist-info",
) -> Path:
    members = dict(files)
    members[f"{dist_info}/METADATA"] = metadata.encode("utf-8")
    members[f"{dist_info}/WHEEL"] = WHEEL_META.encode("utf-8")
    record_path = f"{dist_info}/RECORD"
    record_lines = [_record_line(name, data) for name, data in sorted(members.items())]
    record_lines.append(f"{record_path},,")
    members[record_path] = ("\n".join(record_lines) + "\n").encode("utf-8")
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(members.items()):
            zf.writestr(name, data)
    return path


def _build_sdist(path: Path, *, metadata: str = VALID_METADATA) -> Path:
    prefix = "sample_pkg-1.0.0"
    entries = {
        f"{prefix}/PKG-INFO": metadata.encode("utf-8"),
        f"{prefix}/pyproject.toml": (
            b'[project]\nname = "sample-pkg"\nversion = "1.0.0"\n'
        ),
        f"{prefix}/sample_pkg/__init__.py": b'__version__ = "1.0.0"\n',
    }
    with tarfile.open(path, "w:gz") as tf:
        for name, data in sorted(entries.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 1700000000
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return path


def _tool_cmd(name: str) -> list[str] | None:
    if name == "twine":
        probe = subprocess.run(  # nosec B603
            [sys.executable, "-c", "import twine"],
            capture_output=True,
            check=False,
        )
        if probe.returncode == 0:
            return [sys.executable, "-m", "twine"]
    else:
        probe = subprocess.run(  # nosec B603
            [sys.executable, "-c", "import check_wheel_contents"],
            capture_output=True,
            check=False,
        )
        if probe.returncode == 0:
            return [sys.executable, "-m", "check_wheel_contents"]
    found = shutil.which(name)
    return [found] if found else None


class WheelInspectionFixtureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.twine = _tool_cmd("twine")
        self.cwc = _tool_cmd("check-wheel-contents")
        if self.twine is None or self.cwc is None:
            self.skipTest("twine and check-wheel-contents are required")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _run(self, cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # nosec B603
            cmd,
            cwd=cwd or self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_valid_wheel_and_sdist_pass_both_checks(self) -> None:
        assert self.twine is not None and self.cwc is not None
        whl = _build_wheel(
            self.root / "sample_pkg-1.0.0-py3-none-any.whl",
            {"sample_pkg/__init__.py": b'__version__ = "1.0.0"\n'},
        )
        sdist = _build_sdist(self.root / "sample_pkg-1.0.0.tar.gz")
        twine_res = self._run([*self.twine, "check", "--strict", str(whl), str(sdist)])
        self.assertEqual(twine_res.returncode, 0, twine_res.stdout + twine_res.stderr)
        self.assertIn("PASSED", twine_res.stdout)
        cwc_res = self._run([*self.cwc, "--no-config", str(whl)])
        self.assertEqual(cwc_res.returncode, 0, cwc_res.stdout + cwc_res.stderr)
        self.assertIn("OK", cwc_res.stdout)

    def test_invalid_required_metadata_fails_twine(self) -> None:
        assert self.twine is not None
        whl = _build_wheel(
            self.root / "sample_pkg-1.0.0-py3-none-any.whl",
            {"sample_pkg/__init__.py": b'__version__ = "1.0.0"\n'},
            metadata=INVALID_REQUIRED_METADATA,
        )
        res = self._run([*self.twine, "check", "--strict", str(whl)])
        self.assertNotEqual(res.returncode, 0)
        combined = res.stdout + res.stderr
        self.assertRegex(combined, r"(?i)missing required|name|version|FAILED")

    def test_invalid_rst_description_fails_twine_strict(self) -> None:
        assert self.twine is not None
        whl = _build_wheel(
            self.root / "sample_pkg-1.0.0-py3-none-any.whl",
            {"sample_pkg/__init__.py": b'__version__ = "1.0.0"\n'},
            metadata=INVALID_RST_METADATA,
        )
        res = self._run([*self.twine, "check", "--strict", str(whl)])
        self.assertNotEqual(res.returncode, 0)
        combined = res.stdout + res.stderr
        self.assertRegex(combined, r"(?i)FAILED|unknown-directive-xyz|warning")

    def test_unexpected_top_level_tests_fails_wheel_contents_w005(self) -> None:
        assert self.cwc is not None
        whl = _build_wheel(
            self.root / "sample_pkg-1.0.0-py3-none-any.whl",
            {
                "sample_pkg/__init__.py": b'__version__ = "1.0.0"\n',
                "tests/__init__.py": b"",
                "tests/test_sample.py": b"def test_ok():\n    assert True\n",
            },
        )
        res = self._run([*self.cwc, "--no-config", str(whl)])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("W005", res.stdout + res.stderr)

    def test_duplicate_non_trivial_file_contents_fails_wheel_contents_w002(self) -> None:
        assert self.cwc is not None
        payload = b"def duplicated_helper(x: int) -> int:\n    return x + 1\n"
        whl = _build_wheel(
            self.root / "sample_pkg-1.0.0-py3-none-any.whl",
            {
                "sample_pkg/__init__.py": b'__version__ = "1.0.0"\n',
                "sample_pkg/a.py": payload,
                "sample_pkg/b.py": payload,
            },
        )
        res = self._run([*self.cwc, "--no-config", str(whl)])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("W002", res.stdout + res.stderr)

    def test_consumer_config_suppression_is_ignored_with_no_config(self) -> None:
        assert self.cwc is not None
        (self.root / "pyproject.toml").write_text(
            '[tool.check-wheel-contents]\nignore = ["W002", "W005", "W009"]\n',
            encoding="utf-8",
            newline="\n",
        )
        whl = _build_wheel(
            self.root / "sample_pkg-1.0.0-py3-none-any.whl",
            {
                "sample_pkg/__init__.py": b'__version__ = "1.0.0"\n',
                "tests/__init__.py": b"",
                "tests/test_sample.py": b"def test_ok():\n    assert True\n",
            },
        )
        # Control: without --no-config, consumer pyproject.toml suppresses W005.
        suppressed = self._run([*self.cwc, str(whl)], cwd=self.root)
        self.assertEqual(suppressed.returncode, 0, suppressed.stdout + suppressed.stderr)
        # Policy invocation: --no-config refuses consumer suppression.
        enforced = self._run([*self.cwc, "--no-config", str(whl)], cwd=self.root)
        self.assertNotEqual(enforced.returncode, 0)
        self.assertIn("W005", enforced.stdout + enforced.stderr)


if __name__ == "__main__":
    unittest.main()
