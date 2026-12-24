# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Contract of ci.yml's canary-audit and release-record jobs.

A newer release that verifies becomes 1 draft pull request; every other
finding fails the run. The steps run against a stub GitHub, a stub
release-policy executable and a local Git remote.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess  # nosec B404: runs the workflow's own steps and git on fixtures
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.test_audit_python_deps import _find_bash  # noqa: E402
from tests.test_skill_workflows import YamlContractAssertions  # noqa: E402

CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
BRANCH = "automation/release-record"
AUDIT_STEP = "Audit live canary pins and successful-run evidence"
HAND_OVER_STEP = "Hand over the refreshed record"
PROPOSE_STEP = "Open or update the draft pull request"
SCHEDULE_OR_DISPATCH = (
    "      (github.event_name == 'schedule' ||\n"
    "      (github.event_name == 'workflow_dispatch' && inputs.live-canary-audit))\n"
)
# Writes the refreshed manifest when STUB_REFRESH is set, as a verified refresh does.
STUB_RELEASE_POLICY = """\
#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$CALLS"
echo "audit output"
while [ $# -gt 0 ]; do
  if [ "$1" = --refresh ] && [ -n "$STUB_REFRESH" ]; then echo refreshed > "$2"; [ "$STUB_REFRESH" = partial ] || echo "REFRESH python"; fi
  shift
done
exit "$STUB_STATUS"
"""
# Answers the pull request list with STUB_PR and logs every call.
STUB_GH = """\
#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$CALLS"
case "$1 $2" in
  "pr list") printf '%s' "$STUB_PR" ;;
  "pr create") echo https://github.com/ryanduguid/release-policy/pull/7 ;;
  "auth setup-git" | "pr ready" | "api --method") ;;
  *) echo "unexpected gh call: $*" >&2; exit 99 ;;
esac
"""


class ReleaseRecordCase(YamlContractAssertions, unittest.TestCase):
    def setUp(self) -> None:
        self.jobs = self.mapping_block(CI, "jobs", indent=0)
        self.audit = self.mapping_block(self.jobs, "canary-audit", indent=2)
        self.propose = self.mapping_block(self.jobs, "release-record", indent=2)

    def step(self, job: str, name: str) -> str:
        self.assertEqual(1, job.count(f"      - name: {name}\n"), name)
        return job.split(f"      - name: {name}\n", 1)[1].split("\n      - ", 1)[0]

    def script(self, job: str, name: str) -> str:
        return textwrap.dedent(self.step(job, name).split("        run: |\n", 1)[1])


class ReleaseRecordContractTests(ReleaseRecordCase):
    def test_only_the_schedule_or_a_manual_run_on_main_can_write(self) -> None:
        self.assertIn(
            "    needs: [rust, release-audit, canary-audit]\n"
            "    if: >-\n"
            "      !cancelled() &&\n"
            "      github.ref == 'refs/heads/main' &&\n"
            "      (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') &&\n"
            "      needs.rust.result == 'success' &&\n"
            "      needs.release-audit.result == 'success' &&\n"
            "      needs.canary-audit.outputs.record-sha256 != ''\n",
            self.propose)
        self.assertIn("    environment: release-record\n", self.propose)
        self.assertEqual(
            "contents: read", self.mapping_block(self.propose, "permissions", indent=4).strip())
        granted = [line.strip() for line in self.propose.splitlines() if "permission-" in line]
        self.assertEqual(["permission-contents: write", "permission-pull-requests: write"], granted)
        self.assertEqual(1, CI.count("secrets.RELEASE_RECORD_APP_PRIVATE_KEY"))
        self.assertNotRegex(CI, r"(?m)^\s+(contents|pull-requests): write$")
        # It moves data the audit verified and runs nothing the repository built.
        for absent in ("release-policy-linux", "scripts/", "cargo", "pr merge", "--auto"):
            self.assertNotIn(absent, self.propose)

    def test_the_audit_reads_only_and_never_runs_on_a_pull_request(self) -> None:
        self.assertIn(
            "    needs: rust\n    if: >-\n      !cancelled() &&\n" + SCHEDULE_OR_DISPATCH, self.audit)
        self.assertNotIn("secrets.", self.audit)
        self.assertNotIn("permissions:", self.audit)
        self.assertIn("\npermissions:\n  contents: read\n", CI)
        # Pull requests and pushes keep the offline manifest check.
        rust = self.mapping_block(self.jobs, "rust", indent=2)
        self.assertIn("run: target/debug/release-policy check-canaries\n", rust)

    def test_newer_executables_are_audited_before_the_record_is_handed_over(self) -> None:
        audit = self.step(self.audit, "Audit the newer releases' executables against RustSec")
        self.assertIn('audit-binary-canaries \\\n'
                      '            "$RUNNER_TEMP/release-record/canaries.json" \\\n', audit)
        self.assertLess(self.audit.index(audit), self.audit.index(f"- name: {HAND_OVER_STEP}\n"))
        self.assertNotIn("continue-on-error", self.audit + self.propose)

    def test_the_gate_names_both_jobs_as_exempt(self) -> None:
        gate = self.mapping_block(self.jobs, "ci-gates", indent=2)
        for job in ("canary-audit", "release-record"):
            self.assertIn(f"--exempt {job}", gate)


@unittest.skipUnless(_find_bash(), "bash required")
class ReleaseRecordStepTests(ReleaseRecordCase):
    def setUp(self) -> None:
        super().setUp()
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        self.temp = self.work / "temp"
        self.temp.mkdir()
        self.executable(self.work / "bin" / "gh", STUB_GH)
        self.calls = self.work / "calls.log"
        self.summary = self.work / "summary.md"
        self.output = self.work / "output"
        self.checkout = self.work / "checkout"

    def executable(self, path: Path, content: str) -> None:
        path.parent.mkdir(exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        path.chmod(0o755)

    def run_step(self, script: str, cwd: Path, **env: str) -> subprocess.CompletedProcess[str]:
        for path in (self.calls, self.summary, self.output):
            path.write_text("", encoding="utf-8")
        values = {
            **os.environ, "RUNNER_TEMP": self.temp.as_posix(), "CALLS": self.calls.as_posix(),
            "GITHUB_STEP_SUMMARY": self.summary.as_posix(), "GITHUB_OUTPUT": self.output.as_posix(),
            "GITHUB_REPOSITORY": "ryanduguid/release-policy", **env,
        }
        # Git Bash puts its own directories first, so the stubs go on PATH inside it.
        prefix = 'PATH="$(cd "$RUNNER_TEMP/../bin" && pwd):$PATH"\n'
        return subprocess.run(  # nosec B603
            [str(_find_bash()), "-e", "-c", prefix + script], cwd=cwd, env=values,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)

    def run_audit(self, ref: str, *, refresh: str = "", status: int = 0) -> subprocess.CompletedProcess[str]:
        shutil.rmtree(self.temp / "release-record", ignore_errors=True)
        self.executable(self.temp / "release-policy-bin" / "release-policy", STUB_RELEASE_POLICY)
        return self.run_step(self.script(self.audit, AUDIT_STEP), self.work, GITHUB_REF=ref,
                             STUB_REFRESH=refresh, STUB_STATUS=str(status))

    def test_only_main_asks_for_a_refresh(self) -> None:
        strict = "check-canaries --live --require-current-evidence"
        self.assertEqual(self.run_audit("refs/heads/topic").returncode, 0)
        self.assertEqual(self.calls.read_text(encoding="utf-8"), strict + "\n")
        self.assertEqual(self.run_audit("refs/heads/main").returncode, 0)
        self.assertRegex(self.calls.read_text(encoding="utf-8"),
                         rf"^{strict} --refresh \S+/release-record/canaries\.json\n$")
        self.assertEqual(self.output.read_text(encoding="utf-8"), "audit_status=0\n")

    def test_a_refused_audit_fails_and_hands_nothing_over(self) -> None:
        result = self.run_audit("refs/heads/main", status=1)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("audit output", result.stdout)
        self.assertIn("audit output", self.summary.read_text(encoding="utf-8"))
        self.assertEqual(self.output.read_text(encoding="utf-8"), "audit_status=1\n")

    def test_a_verified_refresh_with_an_unrelated_warning_hands_over_then_fails(self) -> None:
        result = self.run_audit("refs/heads/main", refresh="1", status=1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.output.read_text(encoding="utf-8"),
            "audit_status=1\nrefreshed=true\n",
        )
        gate = self.step(self.audit, "Fail when the live audit reported warnings or errors")
        self.assertIn("if: steps.audit.outputs.audit_status != '0'\n", gate)
        self.assertIn("AUDIT_STATUS: ${{ steps.audit.outputs.audit_status }}\n", gate)
        self.assertIn('run: exit "${AUDIT_STATUS:-1}"\n', gate)
        order = [self.audit.index(f"- name: {name}\n") for name in (
            "Keep the refreshed record for the pull request",
            HAND_OVER_STEP,
            "Fail when the live audit reported warnings or errors",
        )]
        self.assertEqual(order, sorted(order))

    def test_a_record_the_cli_failed_to_finish_is_not_handed_over(self) -> None:
        self.assertEqual(self.run_audit("refs/heads/main", refresh="partial", status=1).returncode, 1)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "audit_status=1\n")

    def test_a_verified_refresh_is_handed_over_only_once_the_app_is_set_up(self) -> None:
        self.assertEqual(self.run_audit("refs/heads/main", refresh="1").returncode, 0)
        self.assertEqual(
            self.output.read_text(encoding="utf-8"),
            "audit_status=0\nrefreshed=true\n",
        )
        script = self.script(self.audit, HAND_OVER_STEP)
        missing = self.run_step(script, self.work, APP_CLIENT_ID="")
        self.assertEqual(missing.returncode, 1)
        self.assertIn("::error title=Release record not proposed::", missing.stdout)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "")
        ready = self.run_step(script, self.work, APP_CLIENT_ID="Iv1.example")
        self.assertEqual(ready.returncode, 0, ready.stderr)
        self.assertEqual(self.output.read_text(encoding="utf-8"), f"sha256={self.digest()}\n")

    def digest(self) -> str:
        # sha256sum marks a binary read with * on Windows.
        mark = "*" if os.name == "nt" else " "
        lines = "".join(
            f"{hashlib.sha256((self.temp / 'release-record' / name).read_bytes()).hexdigest()} {mark}{name}\n"
            for name in ("canaries.json", "audit.txt"))
        return hashlib.sha256(lines.encode()).hexdigest()

    def git(self, *arguments: str, cwd: Path | None = None) -> str:
        return subprocess.run(  # nosec B603 B607
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
             *arguments], cwd=cwd or self.checkout, capture_output=True, text=True, check=True).stdout.strip()

    def run_propose(self, record: str, *, pull_request: str = "",
                    digest: str | None = None) -> subprocess.CompletedProcess[str]:
        remote = self.work / "remote.git"
        if not remote.exists():
            self.git("init", "--quiet", "--bare", "--initial-branch=main", str(remote), cwd=self.work)
            seed = self.work / "seed"
            self.git("clone", "--quiet", str(remote), str(seed), cwd=self.work)
            (seed / "canaries.json").write_text("recorded\n", encoding="utf-8", newline="\n")
            self.git("add", "canaries.json", cwd=seed)
            self.git("commit", "--quiet", "-m", "seed", cwd=seed)
            self.git("push", "--quiet", "origin", "HEAD:refs/heads/main", cwd=seed)
        self.checkout = Path(tempfile.mkdtemp(dir=self.work))
        self.git("clone", "--quiet", "--branch", "main", str(remote), str(self.checkout), cwd=self.work)
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.autocrlf", "false")
        directory = self.temp / "release-record"
        directory.mkdir(exist_ok=True)
        (directory / "canaries.json").write_text(record, encoding="utf-8", newline="\n")
        (directory / "audit.txt").write_text("REFRESH python\n", encoding="utf-8", newline="\n")
        return self.run_step(
            self.script(self.propose, PROPOSE_STEP), self.checkout, BRANCH=BRANCH, STUB_PR=pull_request,
            GH_TOKEN="stub", RECORD_SHA256=digest or self.digest(), RUN_URL="https://example.invalid/run")

    def proposed(self) -> str:
        return self.git("ls-remote", "origin", f"refs/heads/{BRANCH}").split("\t")[0]

    def test_a_new_record_opens_1_draft_that_changes_only_the_manifest(self) -> None:
        result = self.run_propose("newer\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls.read_text(encoding="utf-8").splitlines()
        created = [call for call in calls if call.startswith("pr create")]
        self.assertEqual(len(created), 1)
        self.assertIn(f"--draft --base main --head {BRANCH}", created[0])
        self.assertFalse(any("merge" in call for call in calls))
        self.git("fetch", "--quiet", "origin", BRANCH)
        self.assertEqual(self.git("diff", "--name-only", "origin/main", "FETCH_HEAD"), "canaries.json")
        self.assertEqual(self.git("show", "FETCH_HEAD:canaries.json"), "newer")
        self.assertEqual(self.git("rev-parse", "FETCH_HEAD^"), self.git("rev-parse", "origin/main"))
        self.assertIn("REFRESH python", (self.temp / "release-record.md").read_text(encoding="utf-8"))
        self.assertIn("/pull/7", self.summary.read_text(encoding="utf-8"))

    def test_an_open_pull_request_is_updated_as_a_draft(self) -> None:
        self.assertEqual(self.run_propose("newer\n").returncode, 0)
        first = self.proposed()
        # The same record leaves the pull request alone.
        same = self.run_propose("newer\n", pull_request="7")
        self.assertEqual(same.returncode, 0, same.stderr)
        self.assertEqual(self.proposed(), first)
        self.assertNotIn("pr ready", self.calls.read_text(encoding="utf-8"))
        self.assertIn("#7 already proposes this record", self.summary.read_text(encoding="utf-8"))
        # A newer one replaces it, after the pull request is a draft again.
        updated = self.run_propose("newest\n", pull_request="7")
        self.assertEqual(updated.returncode, 0, updated.stderr)
        self.assertNotEqual(self.proposed(), first)
        calls = self.calls.read_text(encoding="utf-8")
        self.assertIn("pr ready --undo 7\n", calls)
        self.assertIn("api --method PATCH repos/ryanduguid/release-policy/pulls/7 ", calls)
        self.assertNotIn("pr create", calls)

    def test_a_branch_left_by_a_closed_pull_request_is_reused(self) -> None:
        self.assertEqual(self.run_propose("newer\n").returncode, 0)
        again = self.run_propose("newest\n")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("pr create --draft", self.calls.read_text(encoding="utf-8"))

    def test_a_record_the_audit_did_not_pass_is_refused(self) -> None:
        result = self.run_propose("newer\n", digest="0" * 64)
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::The record is not the one the audit passed", result.stdout)
        self.assertEqual(self.calls.read_text(encoding="utf-8"), "")
        self.assertEqual(self.proposed(), "")


if __name__ == "__main__":
    unittest.main()
