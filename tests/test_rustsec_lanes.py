# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""What each RustSec audit lane denies, and how CI audits the Cargo lockfiles.

A vulnerable, unsound or yanked crate fails pull requests and pushes (the
change lane), a binary release (the release lane) and the weekly run (the
scheduled lane). An unmaintained crate fails only the weekly run (Ryan, 18
November 2026). The verdicts come from the pinned cargo-audit itself: against
a fixture advisory database for advisories, and against crates.io for a
yanked crate. CI's rustsec job sets RUSTSEC_LANES_LIVE, which requires the
tool and runs the yanked case, which needs the network.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404: runs bash, git, cargo-audit and release-policy on fixtures
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.test_audit_python_deps import _find_bash  # noqa: E402
from tests.test_skill_workflows import YamlContractAssertions  # noqa: E402

RUSTSEC_SRC = ROOT / "src" / "audit" / "rustsec.rs"
CI = ROOT / ".github" / "workflows" / "ci.yml"
LANE_NAMES = ("change", "release", "scheduled")
# Each fixture advisory against the locked crate, by its informational kind
# (None for a vulnerability), and each lane's expected exit status in
# LANE_NAMES order.
VERDICTS = {
    "unmaintained": (0, 0, 1),
    "unsound": (1, 1, 1),
    None: (1, 1, 1),
}
LOCKFILE = """version = 4

[[package]]
name = "itoa"
version = "1.0.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
YANKED_LOCKFILE = LOCKFILE.replace('"itoa"', '"memchr"').replace('"1.0.11"', '"2.3.1"')


def advisory(package: str, informational: str | None) -> str:
    kind = f'informational = "{informational}"\n' if informational else ""
    return (
        "```toml\n[advisory]\n"
        'id = "RUSTSEC-2099-0001"\n'
        f'package = "{package}"\n'
        'date = "2026-11-18"\n'
        'url = "https://example.invalid/RUSTSEC-2099-0001"\n'
        f"{kind}\n[versions]\npatched = []\n```\n\n# Fixture advisory\n"
    )


def deny_arguments(lane: str) -> list[str]:
    source = RUSTSEC_SRC.read_text(encoding="utf-8")
    body = source.split("pub fn deny_arguments(lane: Lane)", 1)[1].split("\n}\n", 1)[0]
    if lane in ("change", "release"):
        pattern = r"Lane::Change \| Lane::Release => &\[([^\]]+)\]"
    elif lane == "scheduled":
        pattern = r"Lane::Scheduled => &\[([^\]]+)\]"
    else:
        raise ValueError(f"unknown lane: {lane}")
    match = re.search(pattern, body)
    if match is None:
        raise AssertionError(f"deny_arguments arm missing for {lane}")
    return re.findall(r'"([^"]+)"', match.group(1))


def release_policy_bin() -> str:
    env_bin = os.environ.get("RELEASE_POLICY_BIN")
    if env_bin:
        return env_bin
    bash = _find_bash()
    if bash is None:
        raise unittest.SkipTest("bash required")
    return subprocess.check_output(  # nosec B603 B607  # nosemgrep
        [bash, "-c", ". scripts/gates.sh && release_policy_bin"],
        cwd=ROOT, text=True,
    ).strip()


@unittest.skipUnless(_find_bash() and shutil.which("git"), "bash and git required")
class LaneVerdictTests(unittest.TestCase):
    """The pinned cargo-audit's verdict on each lane's --deny arguments."""

    def setUp(self) -> None:
        self.cargo_audit = shutil.which("cargo-audit")
        if self.cargo_audit is None:
            if os.environ.get("RUSTSEC_LANES_LIVE") == "1":
                self.fail("cargo-audit is required here but is not on PATH")
            self.skipTest("cargo-audit not installed")
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.lockfile = self.root / "Cargo.lock"
        self.lockfile.write_text(LOCKFILE, encoding="utf-8", newline="\n")
        # Its own Cargo home, so no audit.toml or index cache of the caller's applies.
        self.env = {**os.environ, "CARGO_HOME": str(self.root / "cargo-home")}

    def database(self, package: str, informational: str | None) -> Path:
        db = self.root / f"db-{package}-{informational}"
        crate = db / "crates" / package
        crate.mkdir(parents=True)
        (crate / "RUSTSEC-2099-0001.md").write_text(
            advisory(package, informational), encoding="utf-8", newline="\n")
        for command in (["init", "-q"], ["add", "-A"],
                        ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                         "-c", "commit.gpgsign=false", "commit", "-q", "-m", "fixture"]):
            subprocess.run(["git", "-C", str(db), *command],  # nosec B603 B607  # nosemgrep
                           check=True, capture_output=True)
        return db

    def verdict(self, db: Path, lane: str) -> subprocess.CompletedProcess[str]:
        assert self.cargo_audit is not None
        work = Path(tempfile.mkdtemp(dir=self.root))
        return subprocess.run(  # nosec B603  # nosemgrep
            [self.cargo_audit, "audit", "--no-fetch", "--db", str(db), *deny_arguments(lane),
             "--file", str(self.lockfile)],
            cwd=work, env=self.env, check=False, capture_output=True, text=True,
        )

    def test_an_advisory_for_another_crate_passes_every_lane(self) -> None:
        db = self.database("not-in-the-lockfile", None)
        for lane in LANE_NAMES:
            with self.subTest(lane=lane):
                result = self.verdict(db, lane)
                self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_each_lane_fails_exactly_the_kinds_it_denies(self) -> None:
        for informational, expected in VERDICTS.items():
            db = self.database("itoa", informational)
            for lane, status in zip(LANE_NAMES, expected, strict=True):
                with self.subTest(advisory=informational or "vulnerability", lane=lane):
                    result = self.verdict(db, lane)
                    self.assertEqual(status, result.returncode, result.stdout + result.stderr)
                    self.assertIn("RUSTSEC-2099-0001", result.stdout + result.stderr)

    @unittest.skipUnless(os.environ.get("RUSTSEC_LANES_LIVE") == "1",
                         "fetches the advisory database and crates.io index")
    def test_a_yanked_crate_fails_every_lane(self) -> None:
        # memchr 2.3.1 is yanked on crates.io and has no advisory. The change and
        # scheduled lanes run the lockfile audit itself; the release lane's
        # arguments run with the same fresh fetch.
        self.lockfile.write_text(YANKED_LOCKFILE, encoding="utf-8", newline="\n")
        for lane in LANE_NAMES:
            with self.subTest(lane=lane):
                db = (self.root / f"live-{lane}").as_posix()
                if lane == "release":
                    assert self.cargo_audit is not None
                    command = [self.cargo_audit, "audit", "--db", db, *deny_arguments(lane),
                               "--file", str(self.lockfile)]
                else:
                    command = [release_policy_bin(), "audit-lockfiles", lane, db, str(self.lockfile)]
                result = subprocess.run(  # nosec B603 B607  # nosemgrep
                    command, cwd=Path(tempfile.mkdtemp(dir=self.root)), env=self.env,
                    check=False, capture_output=True, text=True,
                )
                output = result.stdout + result.stderr
                self.assertEqual(1, result.returncode, output)
                self.assertIn("yanked", output)
                self.assertNotIn("couldn't", output)


class CiLaneTests(YamlContractAssertions, unittest.TestCase):
    def setUp(self) -> None:
        self.jobs = self.mapping_block(CI.read_text(encoding="utf-8"), "jobs", indent=0)

    def test_the_lockfile_audit_runs_on_every_event_and_gates_ci(self) -> None:
        job = self.mapping_block(self.jobs, "rustsec", indent=2)
        self.assertNotIn("\n    if:", job)
        self.assertIn("rustsec", self.needs_values_of("ci-gates"))
        self.assertNotIn("--exempt rustsec", self.mapping_block(self.jobs, "ci-gates", indent=2))
        install = self.step_block(job, "Install the pinned cargo-audit")
        self.assertIn("tool: cargo-audit@0.23.0\n", install)
        self.assertIn("fallback: none\n", install)
        verdicts = self.step_block(job, "Check each lane's verdicts with the pinned cargo-audit")
        self.assertIn('RUSTSEC_LANES_LIVE: "1"\n', verdicts)
        self.assertIn("run: python -m unittest tests.test_rustsec_lanes\n", verdicts)
        audit = self.step_block(job, "Audit each Cargo lockfile")
        self.assertIn(
            "LANE: ${{ github.event_name == 'schedule' && 'scheduled' || 'change' }}\n", audit)
        self.assertIn("unset RELEASE_POLICY_BIN\n", audit)
        self.assertIn(". scripts/gates.sh\n", audit)
        self.assertIn('rp="$(release_policy_bin)"\n', audit)
        self.assertIn('"$rp" audit-lockfiles "$LANE" "$RUNNER_TEMP/advisory-db"', audit)
        self.assertNotIn("audit_lockfiles.sh", audit)
        self.assertLess(job.index(install), job.index(verdicts))
        self.assertLess(job.index(verdicts), job.index(audit))

    def test_every_tracked_lockfile_is_audited(self) -> None:
        tracked = subprocess.run(  # nosec B603 B607  # nosemgrep
            ["git", "-C", str(ROOT), "ls-files", "--", "Cargo.lock", "*/Cargo.lock"],
            check=True, capture_output=True, text=True,
        ).stdout.split()
        self.assertTrue(tracked)
        audit = self.step_block(self.mapping_block(self.jobs, "rustsec", indent=2),
                                "Audit each Cargo lockfile")
        self.assertEqual(sorted(tracked),
                         sorted(word for word in audit.split() if word.endswith("Cargo.lock")))

    def step_block(self, job: str, name: str) -> str:
        marker = f"      - name: {name}\n"
        self.assertEqual(1, job.count(marker), f"step is missing or repeated: {name}")
        start = job.index(marker)
        end = job.find("\n      - name:", start + len(marker))
        return job[start:] if end < 0 else job[start:end]

    def needs_values_of(self, job: str) -> list[str]:
        block = self.mapping_block(self.jobs, job, indent=2)
        line = next(line for line in block.splitlines() if line.startswith("    needs: ["))
        return [name.strip() for name in line.split("[", 1)[1].rstrip("]").split(",")]


if __name__ == "__main__":
    unittest.main()
