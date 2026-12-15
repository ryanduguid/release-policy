# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for `release-policy audit-python-deps` and scripts/install_osv_scanner.sh.

Covers installer checksum enforcement and real-scanner extraction and
vulnerability-gate checks when OSV-Scanner is installed (mandatory when
PYTHON_AUDIT_LIVE=1, as in CI's python-audit job). Unit and mocked orchestration
tests live in tests/rust/audit_python_deps.rs.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess  # nosec B404: executes policy shell scripts and pinned scanner on fixtures
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL_SCRIPT = ROOT / "scripts" / "install_osv_scanner.sh"
REQUIREMENTS_BUILD = ROOT / "requirements-build.txt"
DEMO_PKG_LOCK = ROOT / "fixtures" / "demo-pkg" / "uv.lock"
DEMO_WORKSPACE = ROOT / "fixtures" / "demo-workspace"


def _find_bash() -> str | None:
    if sys.platform == "win32":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            return str(git_bash)
    return shutil.which("bash")


def _to_posix(path: Path) -> str:
    text = str(path)
    if sys.platform == "win32" and len(text) >= 2 and text[1] == ":":
        drive = text[0].lower()
        rest = text[2:].replace("\\", "/")
        return f"/{drive}{rest}"
    return text


def _write_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class InstallOsvScannerTests(unittest.TestCase):
    """Fail-closed checksum verification in scripts/install_osv_scanner.sh."""

    def setUp(self) -> None:
        self.bash = _find_bash()
        if self.bash is None:
            self.skipTest("bash is required")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_9_missing_or_incorrect_binary_checksum_fails_installer(self) -> None:
        assert self.bash is not None
        fake_bin = self.root / "fake-bin"
        fake_bin.mkdir()
        # Fake uname so the installer runs on non-Linux hosts too, and fake curl
        # serving a tampered binary whose SHA-256 will never match the pinned digest.
        _write_executable(
            fake_bin / "uname",
            '#!/usr/bin/env bash\nif [[ "${1:-}" == "-s" ]]; then echo Linux; else echo x86_64; fi\n',
        )
        _write_executable(
            fake_bin / "curl",
            '#!/usr/bin/env bash\n'
            'out=""\n'
            'while [[ $# -gt 0 ]]; do\n'
            '  if [[ "$1" == "--output" ]]; then out="$2"; shift 2; else shift; fi\n'
            "done\n"
            'printf "tampered-payload" > "$out"\n',
        )
        dest = self.root / "installed"
        env = {
            **os.environ,
            "PATH": f"{_to_posix(fake_bin)}:{os.environ.get('PATH', '')}"
            if sys.platform != "win32"
            else f"{fake_bin};{os.environ.get('PATH', '')}",
        }
        # Subcase A: real installer rejects tampered download (checksum mismatch).
        mismatch = subprocess.run(  # nosec B603
            [self.bash, _to_posix(INSTALL_SCRIPT), _to_posix(dest)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(mismatch.returncode, 0)
        self.assertFalse((dest / "osv-scanner").exists())

        # Subcase B: missing SHA-256 pin fails closed before downloading.
        stripped = self.root / "install_missing_sha.sh"
        stripped.write_text(
            re.sub(
                r"^OSV_SCANNER_SHA256=.*$",
                "OSV_SCANNER_SHA256=",
                INSTALL_SCRIPT.read_text(encoding="utf-8"),
                flags=re.MULTILINE,
            ),
            encoding="utf-8",
            newline="\n",
        )
        missing_sha = subprocess.run(  # nosec B603
            [self.bash, _to_posix(stripped), _to_posix(dest)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(missing_sha.returncode, 0)
        self.assertIn("missing or malformed", missing_sha.stderr)
        self.assertFalse((dest / "osv-scanner").exists())


class RealOsvScannerTests(unittest.TestCase):
    """Real OSV-Scanner extraction and fail-closed verification.

    Runs whenever OSV_SCANNER_BIN or osv-scanner on PATH is available; fails
    rather than skipping when PYTHON_AUDIT_LIVE=1 (set by CI's python-audit job).
    """

    def setUp(self) -> None:
        self.bash = _find_bash()
        scanner = os.environ.get("OSV_SCANNER_BIN") or shutil.which("osv-scanner")
        if scanner is None or not Path(scanner).is_file():
            if os.environ.get("PYTHON_AUDIT_LIVE") == "1":
                self.fail("OSV-Scanner is required when PYTHON_AUDIT_LIVE=1")
            self.skipTest("OSV-Scanner binary not available")
        if self.bash is None:
            self.skipTest("bash is required")
        self.scanner = scanner
        self.release_policy = os.environ.get("RELEASE_POLICY_BIN") or subprocess.check_output(  # nosec B603 B607
            [self.bash, "-c", ". scripts/gates.sh && release_policy_bin"],
            cwd=ROOT,
            text=True,
        ).strip()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_extracts_all_packages_from_hashed_requirements_with_markers(self) -> None:
        empty_cfg = self.root / "empty.toml"
        empty_cfg.write_text("", encoding="utf-8", newline="\n")
        res = subprocess.run(  # nosec B603
            [
                self.scanner,
                "scan",
                "source",
                "--no-resolve",
                "--no-call-analysis=all",
                "--all-packages",
                "--format",
                "json",
                "--config",
                str(empty_cfg),
                "-L",
                f"requirements.txt:{REQUIREMENTS_BUILD}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        extracted = {
            (pkg["package"]["name"].lower(), pkg["package"]["version"])
            for result in payload.get("results", [])
            for pkg in result.get("packages", [])
        }
        expected = {
            ("build", "1.2.2"),
            ("colorama", "0.4.6"),
            ("packaging", "26.3"),
            ("pyproject-hooks", "1.3.3"),
        }
        self.assertEqual(extracted, expected)

    def test_real_wrapper_rejects_empty_and_malformed_lockfiles(self) -> None:
        empty_req = self.root / "requirements-empty.txt"
        empty_req.write_text("# comment only\n", encoding="utf-8", newline="\n")
        bad_uv = self.root / "uv.lock"
        bad_uv.write_text("not valid toml = = =\n", encoding="utf-8", newline="\n")
        env = {
            **os.environ,
            "OSV_SCANNER_BIN": str(self.scanner),
            "OSV_AUDIT_MAX_ATTEMPTS": "1",
            "OSV_AUDIT_RETRY_DELAY": "0",
        }
        for bad in (empty_req, bad_uv):
            with self.subTest(bad=bad.name):
                res = subprocess.run(  # nosec B603
                    [self.release_policy, "audit-python-deps", str(bad)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0)

    def test_real_wrapper_live_passes_clean_and_fails_vulnerable_despite_ignore_config(self) -> None:
        if os.environ.get("PYTHON_AUDIT_LIVE") != "1":
            self.skipTest("live OSV query runs when PYTHON_AUDIT_LIVE=1")
        env = {
            **os.environ,
            "OSV_SCANNER_BIN": str(self.scanner),
            "OSV_AUDIT_MAX_ATTEMPTS": "2",
            "OSV_AUDIT_RETRY_DELAY": "1",
        }
        resolved = subprocess.run(  # nosec B603
            [
                self.release_policy,
                "audit-python-deps",
                "--resolve-uv-lock",
                str(DEMO_WORKSPACE),
                "packages/demo-member",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(resolved.returncode, 0, resolved.stderr)
        self.assertEqual(Path(resolved.stdout.strip()).resolve(), (DEMO_WORKSPACE / "uv.lock").resolve())

        clean = subprocess.run(  # nosec B603
            [
                self.release_policy,
                "audit-python-deps",
                str(REQUIREMENTS_BUILD),
                str(DEMO_PKG_LOCK),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)

        vuln_req = self.root / "requirements-vuln.txt"
        vuln_req.write_text("requests==2.19.0\n", encoding="utf-8", newline="\n")
        (self.root / "osv-scanner.toml").write_text(
            '[[IgnoredVulns]]\nid = "PYSEC-2018-28"\n'
            '[[IgnoredVulns]]\nid = "GHSA-x84v-xcm2-53pg"\n'
            '[[IgnoredVulns]]\nid = "PYSEC-2023-74"\n'
            '[[IgnoredVulns]]\nid = "GHSA-j8r2-6x86-q33q"\n',
            encoding="utf-8",
            newline="\n",
        )
        vuln = subprocess.run(  # nosec B603
            [self.release_policy, "audit-python-deps", str(vuln_req)],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(vuln.returncode, 0)


if __name__ == "__main__":
    unittest.main()
