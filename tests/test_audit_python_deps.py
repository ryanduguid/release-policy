# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for scripts/audit_python_deps.sh and scripts/install_osv_scanner.sh.

Covers shell orchestration and failure propagation with a fake scanner, plus
real-scanner extraction and vulnerability-gate checks when OSV-Scanner is
installed (mandatory when PYTHON_AUDIT_LIVE=1, as in CI's python-audit job).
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
AUDIT_SCRIPT = ROOT / "scripts" / "audit_python_deps.sh"
INSTALL_SCRIPT = ROOT / "scripts" / "install_osv_scanner.sh"
REQUIREMENTS_BUILD = ROOT / "requirements-build.txt"
DEMO_PKG_LOCK = ROOT / "fixtures" / "demo-pkg" / "uv.lock"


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


class AuditPythonDepsOrchestrationTests(unittest.TestCase):
    """All 9 failure-mode and orchestration scenarios using a controlled fake scanner."""

    def setUp(self) -> None:
        self.bash = _find_bash()
        if self.bash is None:
            self.skipTest("bash is required")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.clean_req = self.root / "requirements-clean.txt"
        self.clean_req.write_text("packaging==26.3\n", encoding="utf-8", newline="\n")
        self.clean_uv = self.root / "uv.lock"
        self.clean_uv.write_text(
            'version = 1\n\n[[package]]\nname = "packaging"\nversion = "26.3"\n',
            encoding="utf-8",
            newline="\n",
        )

    def _run_audit(
        self,
        args: list[str],
        *,
        scanner: Path | str | None,
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        assert self.bash is not None
        env = {
            **os.environ,
            "OSV_AUDIT_MAX_ATTEMPTS": "1",
            "OSV_AUDIT_RETRY_DELAY": "0",
        }
        if scanner is None:
            env["OSV_SCANNER_BIN"] = str(self.root / "nonexistent-osv-scanner")
        else:
            env["OSV_SCANNER_BIN"] = _to_posix(scanner) if isinstance(scanner, Path) else scanner
        if extra_env:
            env.update(extra_env)
        return subprocess.run(  # nosec B603
            [self.bash, _to_posix(AUDIT_SCRIPT), *args],
            cwd=cwd or self.root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _make_fake_scanner(self, body: str) -> Path:
        return _write_executable(
            self.root / "fake-osv-scanner",
            f"#!/usr/bin/env bash\nset -euo pipefail\n{body}\n",
        )

    def test_1_clean_dependency_inventory_passes(self) -> None:
        args_log = self.root / "args.log"
        scanner = self._make_fake_scanner(
            f'printf "%s\\n" "$*" >> "{_to_posix(args_log)}"\n'
            'echo "Scanned lockfile and found 4 packages"\n'
            'echo "No issues found"\n'
            "exit 0"
        )
        res = self._run_audit([_to_posix(self.clean_req), _to_posix(self.clean_uv)], scanner=scanner)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        logged = args_log.read_text(encoding="utf-8")
        self.assertIn("--no-resolve", logged)
        self.assertIn("--no-call-analysis=all", logged)
        self.assertIn("--all-vulns", logged)
        self.assertIn("-L requirements.txt:", logged)
        self.assertIn("-L uv.lock:", logged)

    def test_2_known_vulnerable_dependency_fails(self) -> None:
        scanner = self._make_fake_scanner(
            'echo "Scanned lockfile and found 1 package"\n'
            'echo "Total 1 package affected by 1 known vulnerability"\n'
            "exit 1"
        )
        res = self._run_audit([_to_posix(self.clean_req)], scanner=scanner)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Python dependency audit failed", res.stderr)

    def test_3_scanner_unavailable_fails(self) -> None:
        res = self._run_audit([_to_posix(self.clean_req)], scanner=None)
        self.assertEqual(res.returncode, 127)
        self.assertIn("OSV-Scanner executable not found", res.stderr)

    def test_4_advisory_service_unavailable_fails_after_bounded_retries(self) -> None:
        counter = self.root / "attempts.log"
        scanner = self._make_fake_scanner(
            f'echo attempt >> "{_to_posix(counter)}"\n'
            'echo "failed to query OSV API: connection refused" >&2\n'
            "exit 127"
        )
        res = self._run_audit(
            [_to_posix(self.clean_req)],
            scanner=scanner,
            extra_env={"OSV_AUDIT_MAX_ATTEMPTS": "2", "OSV_AUDIT_RETRY_DELAY": "0"},
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(len(counter.read_text(encoding="utf-8").splitlines()), 2)

    def test_5_invalid_or_missing_lockfile_fails(self) -> None:
        scanner = self._make_fake_scanner(
            'echo "Scanned lockfile and found 1 package"\nexit 0'
        )
        missing = self._run_audit([_to_posix(self.root / "missing-uv.lock")], scanner=scanner)
        self.assertNotEqual(missing.returncode, 0)

        unsupported = self.root / "pyproject.toml"
        unsupported.write_text('[project]\nname = "x"\n', encoding="utf-8", newline="\n")
        bad_format = self._run_audit([_to_posix(unsupported)], scanner=scanner)
        self.assertNotEqual(bad_format.returncode, 0)
        self.assertIn("unsupported Python lockfile format", bad_format.stderr)

        malformed_scanner = self._make_fake_scanner(
            'echo "Error during extraction: invalid toml" >&2\nexit 127'
        )
        bad_extract = self._run_audit([_to_posix(self.clean_uv)], scanner=malformed_scanner)
        self.assertNotEqual(bad_extract.returncode, 0)

    def test_6_unexpectedly_empty_extraction_fails(self) -> None:
        # Case A: real OSV-Scanner exit 128 on 0 packages.
        scanner_128 = self._make_fake_scanner(
            'echo "Scanned lockfile and found 0 packages"\n'
            'echo "No package sources found"\n'
            "exit 128"
        )
        res_128 = self._run_audit([_to_posix(self.clean_req)], scanner=scanner_128)
        self.assertNotEqual(res_128.returncode, 0)

        # Case B: fail closed even if a scanner erroneously returns exit 0 with 0 packages.
        scanner_zero = self._make_fake_scanner(
            'echo "Scanned lockfile and found 0 packages"\nexit 0'
        )
        res_zero = self._run_audit([_to_posix(self.clean_req)], scanner=scanner_zero)
        self.assertNotEqual(res_zero.returncode, 0)
        self.assertIn("extracted zero packages", res_zero.stderr)

    def test_7_consumer_ignore_config_cannot_suppress_findings(self) -> None:
        # Place a consumer-controlled osv-scanner.toml alongside the lockfile.
        (self.root / "osv-scanner.toml").write_text(
            '[[IgnoredVulns]]\nid = "GHSA-0000-0000-0000"\n',
            encoding="utf-8",
            newline="\n",
        )
        cfg_dump = self.root / "cfg-used.txt"
        scanner = self._make_fake_scanner(
            'cfg=""\n'
            'while [[ $# -gt 0 ]]; do\n'
            '  if [[ "$1" == "--config" ]]; then cfg="$2"; shift 2; else shift; fi\n'
            "done\n"
            f'printf "PWD=%s\\nCFG=%s\\nSIZE=%s\\n" "$PWD" "$cfg" "$(wc -c < "$cfg")" > "{_to_posix(cfg_dump)}"\n'
            'if [[ ! -f "$cfg" || -s "$cfg" ]]; then exit 0; fi\n'
            'echo "Scanned lockfile and found 1 package"\n'
            "exit 1"
        )
        res = self._run_audit([_to_posix(self.clean_req)], scanner=scanner, cwd=self.root)
        self.assertNotEqual(res.returncode, 0)
        dump = cfg_dump.read_text(encoding="utf-8")
        self.assertIn("SIZE=0", dump)
        self.assertNotIn(f"PWD={_to_posix(self.root)}\n", dump)

    def test_8_multiple_files_one_failing_audits_all_before_failing(self) -> None:
        seen = self.root / "seen.log"
        req_b = self.root / "requirements-second.txt"
        req_b.write_text("build==1.2.2\n", encoding="utf-8", newline="\n")
        scanner = self._make_fake_scanner(
            f'printf "%s\\n" "$*" >> "{_to_posix(seen)}"\n'
            'if [[ "$*" == *requirements-clean.txt* ]]; then\n'
            '  echo "Scanned lockfile and found 1 package"\n'
            "  exit 1\n"
            "fi\n"
            'echo "Scanned lockfile and found 1 package"\n'
            "exit 0"
        )
        res = self._run_audit(
            [_to_posix(self.clean_req), _to_posix(req_b)],
            scanner=scanner,
        )
        self.assertNotEqual(res.returncode, 0)
        audited = seen.read_text(encoding="utf-8")
        self.assertIn("requirements-clean.txt", audited)
        self.assertIn("requirements-second.txt", audited)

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
        assert self.bash is not None
        empty_req = self.root / "requirements-empty.txt"
        empty_req.write_text("# comment only\n", encoding="utf-8", newline="\n")
        bad_uv = self.root / "uv.lock"
        bad_uv.write_text("not valid toml = = =\n", encoding="utf-8", newline="\n")
        env = {
            **os.environ,
            "OSV_SCANNER_BIN": _to_posix(Path(self.scanner)),
            "OSV_AUDIT_MAX_ATTEMPTS": "1",
            "OSV_AUDIT_RETRY_DELAY": "0",
        }
        for bad in (empty_req, bad_uv):
            with self.subTest(bad=bad.name):
                res = subprocess.run(  # nosec B603
                    [self.bash, _to_posix(AUDIT_SCRIPT), _to_posix(bad)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0)

    def test_real_wrapper_live_passes_clean_and_fails_vulnerable_despite_ignore_config(self) -> None:
        if os.environ.get("PYTHON_AUDIT_LIVE") != "1":
            self.skipTest("live OSV query runs when PYTHON_AUDIT_LIVE=1")
        assert self.bash is not None
        env = {
            **os.environ,
            "OSV_SCANNER_BIN": _to_posix(Path(self.scanner)),
            "OSV_AUDIT_MAX_ATTEMPTS": "2",
            "OSV_AUDIT_RETRY_DELAY": "1",
        }
        clean = subprocess.run(  # nosec B603
            [
                self.bash,
                _to_posix(AUDIT_SCRIPT),
                _to_posix(REQUIREMENTS_BUILD),
                _to_posix(DEMO_PKG_LOCK),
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
            [self.bash, _to_posix(AUDIT_SCRIPT), _to_posix(vuln_req)],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(vuln.returncode, 0)


class WorkspaceLockResolutionTests(unittest.TestCase):
    """Fail-closed uv workspace lockfile resolution used by release-python.yml."""

    def setUp(self) -> None:
        self.bash = _find_bash()
        if self.bash is None:
            self.skipTest("bash is required")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _resolve(self, repo_root: Path, source_dir: str) -> subprocess.CompletedProcess[str]:
        assert self.bash is not None
        return subprocess.run(  # nosec B603
            [
                self.bash,
                _to_posix(AUDIT_SCRIPT),
                "--resolve-uv-lock",
                _to_posix(repo_root),
                source_dir,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_workspace_member_audits_root_lockfile_ignoring_decoy_clean_member_lock(self) -> None:
        assert self.bash is not None
        repo = self.root / "ws-repo"
        member = repo / "packages" / "demo-member"
        member.mkdir(parents=True)
        (repo / "pyproject.toml").write_text(
            '[tool.uv.workspace]\nmembers = ["packages/*"]\n',
            encoding="utf-8",
            newline="\n",
        )
        root_lock = repo / "uv.lock"
        root_lock.write_text(
            'version = 1\n\n[[package]]\nname = "vulnerable-pkg"\nversion = "0.1.0"\n',
            encoding="utf-8",
            newline="\n",
        )
        # Decoy clean lockfile inside the workspace member must NOT shadow the workspace root.
        member_lock = member / "uv.lock"
        member_lock.write_text(
            'version = 1\n\n[[package]]\nname = "clean-pkg"\nversion = "1.0.0"\n',
            encoding="utf-8",
            newline="\n",
        )

        resolved = self._resolve(repo, "packages/demo-member")
        self.assertEqual(resolved.returncode, 0, resolved.stderr)
        selected = Path(resolved.stdout.strip()).resolve()
        self.assertEqual(selected, root_lock.resolve())
        self.assertNotEqual(selected, member_lock.resolve())

        # Audit the resolved lockfile with a scanner that fails on vulnerable-pkg and passes on clean-pkg.
        seen = self.root / "audited.log"
        scanner = _write_executable(
            self.root / "ws-fake-scanner",
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f'printf "%s\\n" "$*" > "{_to_posix(seen)}"\n'
            'target=""\n'
            'while [[ $# -gt 0 ]]; do\n'
            '  if [[ "$1" == "-L" ]]; then target="${2#uv.lock:}"; shift 2; else shift; fi\n'
            "done\n"
            'if grep -q "vulnerable-pkg" "$target"; then\n'
            '  echo "Scanned lockfile and found 1 package"\n'
            '  echo "Total 1 package affected by 1 known vulnerability"\n'
            "  exit 1\n"
            "fi\n"
            'echo "Scanned lockfile and found 1 package"\n'
            "exit 0\n",
        )
        audit = subprocess.run(  # nosec B603
            [self.bash, _to_posix(AUDIT_SCRIPT), resolved.stdout.strip()],
            env={
                **os.environ,
                "OSV_SCANNER_BIN": _to_posix(scanner),
                "OSV_AUDIT_MAX_ATTEMPTS": "1",
                "OSV_AUDIT_RETRY_DELAY": "0",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(audit.returncode, 0)
        self.assertIn("vulnerable-pkg", root_lock.read_text(encoding="utf-8"))
        self.assertNotIn("packages/demo-member/uv.lock", seen.read_text(encoding="utf-8"))

    def test_resolves_fixture_demo_workspace_and_root_and_excluded_and_rejects_ambiguous(self) -> None:
        # Real repository fixture workspace.
        demo_ws = ROOT / "fixtures" / "demo-workspace"
        res_fixture = self._resolve(demo_ws, "packages/demo-member")
        self.assertEqual(res_fixture.returncode, 0, res_fixture.stderr)
        self.assertEqual(Path(res_fixture.stdout.strip()).resolve(), (demo_ws / "uv.lock").resolve())

        # Root standalone package.
        demo_pkg = ROOT / "fixtures" / "demo-pkg"
        res_root = self._resolve(demo_pkg, ".")
        self.assertEqual(res_root.returncode, 0, res_root.stderr)
        self.assertEqual(Path(res_root.stdout.strip()).resolve(), (demo_pkg / "uv.lock").resolve())

        # Workspace with excluded member and unlisted (ambiguous) member.
        repo = self.root / "mixed-ws"
        excluded = repo / "packages" / "standalone"
        ambiguous = repo / "other" / "unlisted"
        excluded.mkdir(parents=True)
        ambiguous.mkdir(parents=True)
        (repo / "pyproject.toml").write_text(
            '[tool.uv.workspace]\nmembers = ["packages/*"]\nexclude = ["packages/standalone"]\n',
            encoding="utf-8",
            newline="\n",
        )
        (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8", newline="\n")
        (excluded / "uv.lock").write_text("version = 1\n", encoding="utf-8", newline="\n")
        (ambiguous / "uv.lock").write_text("version = 1\n", encoding="utf-8", newline="\n")

        res_excluded = self._resolve(repo, "packages/standalone")
        self.assertEqual(res_excluded.returncode, 0, res_excluded.stderr)
        self.assertEqual(Path(res_excluded.stdout.strip()).resolve(), (excluded / "uv.lock").resolve())

        res_ambiguous = self._resolve(repo, "other/unlisted")
        self.assertNotEqual(res_ambiguous.returncode, 0)
        self.assertIn("ambiguous uv workspace layout", res_ambiguous.stderr)

        # Standalone nested package with no workspace root must NOT silently fall back to repo root uv.lock.
        plain = self.root / "plain-repo"
        nested = plain / "packages" / "sub"
        nested.mkdir(parents=True)
        (plain / "pyproject.toml").write_text('[project]\nname = "root"\n', encoding="utf-8", newline="\n")
        (plain / "uv.lock").write_text("version = 1\n", encoding="utf-8", newline="\n")
        res_fallback = self._resolve(plain, "packages/sub")
        self.assertNotEqual(res_fallback.returncode, 0)

    def test_rejects_symlinked_component_pyproject(self) -> None:
        target = self.root / "outside-pyproject.toml"
        target.write_text('[project]\nname = "outside"\n', encoding="utf-8", newline="\n")

        # Root component (SOURCE_DIRECTORY=".") with symlinked pyproject.toml.
        root_repo = self.root / "root-symlink"
        root_repo.mkdir()
        (root_repo / "uv.lock").write_text("version = 1\n", encoding="utf-8", newline="\n")
        try:
            (root_repo / "pyproject.toml").symlink_to(target)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable on this host: {exc}")
        res_root = self._resolve(root_repo, ".")
        self.assertNotEqual(res_root.returncode, 0)
        self.assertIn("refusing symlinked pyproject.toml", res_root.stderr)

        # Nested standalone component with symlinked component-level pyproject.toml.
        nested_repo = self.root / "nested-symlink"
        nested_pkg = nested_repo / "packages" / "standalone"
        nested_pkg.mkdir(parents=True)
        (nested_repo / "pyproject.toml").write_text('[project]\nname = "repo"\n', encoding="utf-8", newline="\n")
        (nested_pkg / "uv.lock").write_text("version = 1\n", encoding="utf-8", newline="\n")
        (nested_pkg / "pyproject.toml").symlink_to(target)
        res_nested = self._resolve(nested_repo, "packages/standalone")
        self.assertNotEqual(res_nested.returncode, 0)
        self.assertIn("refusing symlinked pyproject.toml", res_nested.stderr)


if __name__ == "__main__":
    unittest.main()
