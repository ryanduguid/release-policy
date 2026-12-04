# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Contract of ci.yml's pin-lag job: lag warns, an unmeasured pin fails.

The comparison step uses a stub GitHub and a stub release-policy executable.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404: runs the workflow's own step under bash
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"
STEP = "      - name: Compare each family's consumer pin with main\n"
KEEP, LAG, MISSING, SILENT, TRUNCATED, NOISY = (c * 40 for c in "abcdef")
POLICY = "ryanduguid/release-policy"
# The pin each family's stand-in consumer declares, unless a case overrides it.
CALLERS = {
    "ryanduguid/au-fpa-pack/.github/workflows/release.yml": "release-python",
    "ryanduguid/australian-accounting-skills/.github/workflows/no-ai-attribution.yml": "attribution-policy",
    "ryanduguid/australian-accounting-skills/.github/workflows/virustotal.yml": "virustotal-release",
}
STUB_RELEASE_POLICY = f"""\
#!/usr/bin/env python
import os
import sys
if sys.argv[1:] == ["check-canaries"]:
    sys.exit(os.environ["MANIFEST_ERROR"] or None)
assert len(sys.argv) == 4 and sys.argv[1] == "pin-families" and sys.argv[3] == "origin/main"
old = sys.argv[2]
if old == "{MISSING}":
    sys.exit("pin_families: revision is not a commit in this checkout: " + old)
families = ["release-python", "attribution", "virustotal-release"]
if old == "{SILENT}":
    families.remove("release-python")
for family in families:
    if old == "{TRUNCATED}" and family == "release-python":
        print("release-python: re-pin (")
        continue
    print(family + (": re-pin (scripts/x.py)" if old == "{LAG}" else ": keep the pin"))
if old == "{NOISY}":
    print("warning: unrelated output")
"""
STUB_RESOLVER = """\
set -euo pipefail
release_policy_bin() {
    [ -z "$TEST_RESOLVER_FAILURE" ]
    [ -z "${RELEASE_POLICY_BIN+x}" ] && [ -x "$TEST_POLICY_BIN" ] && printf '%s\\n' "$TEST_POLICY_BIN"
}
"""
STUB_GH = """\
#!/usr/bin/env bash
# gh api -H <header> repos/<owner>/<repo>/contents/<path>?ref=main
# It drains stdin, as a real client may, so the step must not feed its loop there.
cat > /dev/null
endpoint="${@: -1}"
endpoint="${endpoint#repos/}"
file="$CONSUMERS/${endpoint%%\\?*}"
[ -f "$file" ] || { echo "HTTP 404: Not Found" >&2; exit 1; }
cat "$file"
# A marker file makes the read fail after it printed the content.
[ ! -f "$file.fail" ] || { echo "HTTP 502: Bad Gateway" >&2; exit 1; }
"""


def step_script() -> str:
    lines = CI.read_text(encoding="utf-8").splitlines(keepends=True)
    start = lines.index(STEP)
    run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    body = []
    for line in lines[run + 1:]:
        if line.strip() and not line.startswith(" " * 10):
            break
        body.append(line)
    return textwrap.dedent("".join(body))


@unittest.skipUnless(os.name == "posix" and shutil.which("bash") and shutil.which("jq"),
                     "POSIX bash and jq required")
class PinLagStepTests(unittest.TestCase):
    def run_step(self, pins: dict[str, str], *, files: dict[str, str] | None = None,
                 failing_read: str = "", manifest_error: str | None = None,
                 missing_binary: bool = False,
                 resolver_failure: bool = False,
                 ) -> subprocess.CompletedProcess[str]:
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        (work / "scripts").mkdir()
        (work / "scripts" / "gates.sh").write_text(STUB_RESOLVER, encoding="utf-8")
        (work / "canaries.json").write_text(json.dumps({"families": [{
            "policy_workflow": ".github/workflows/release-python.yml",
            "repository": "ryanduguid/au-fpa-pack",
            "workflow_path": ".github/workflows/release.yml",
        }]}), encoding="utf-8")
        for caller, workflow in CALLERS.items():
            pin = pins.get(workflow, KEEP)
            content = (files or {}).get(
                workflow, f"    uses: {POLICY}/.github/workflows/{workflow}.yml@{pin}\n")
            if pin:
                path = work / "consumers" / caller.replace("/.github/", "/contents/.github/", 1)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
                if workflow == failing_read:
                    path.with_name(path.name + ".fail").touch()
        bin_dir = work / "bin"
        bin_dir.mkdir()
        (bin_dir / "gh").write_text(STUB_GH, encoding="utf-8")
        (bin_dir / "python").symlink_to(sys.executable)
        (bin_dir / "gh").chmod(0o755)
        policy = bin_dir / "release-policy"
        if not missing_binary:
            policy.write_text(STUB_RELEASE_POLICY, encoding="utf-8")
            policy.chmod(0o755)
        env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
               "CONSUMERS": str(work / "consumers"), "GITHUB_REPOSITORY": POLICY,
               "GITHUB_STEP_SUMMARY": str(work / "summary.md"), "MANIFEST_ERROR": manifest_error or "",
               "RELEASE_POLICY_BIN": str(bin_dir / "untrusted"), "TEST_POLICY_BIN": str(policy),
               "TEST_RESOLVER_FAILURE": "1" if resolver_failure else ""}
        # -e as the runner's default shell, bash -e {0}, sets it.
        result = subprocess.run(["bash", "-e", "-c", step_script()], cwd=work, env=env,  # nosec B603 B607
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
        summary = work / "summary.md"
        self.summary = summary.read_text(encoding="utf-8") if summary.exists() else ""
        return result

    def test_current_pins_report_no_lag(self) -> None:
        result = self.run_step({})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("::", result.stdout)
        self.assertEqual(self.summary.count("keep the pin"), 3)

    def test_lag_warns_and_passes(self) -> None:
        result = self.run_step({"attribution-policy": LAG})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"::warning title=Re-pin owed::attribution "
                      f"(ryanduguid/australian-accounting-skills) pins {LAG}; re-pin (scripts/x.py)",
                      result.stdout)
        self.assertNotIn("::error", result.stdout)

    def test_a_pin_missing_from_the_checkout_fails(self) -> None:
        result = self.run_step({"release-python": MISSING})
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error title=Pin lag not measured::release-python (ryanduguid/au-fpa-pack): "
                      "not measured: pin_families: revision is not a commit", result.stdout)
        # The other families are still reported.
        self.assertEqual(self.summary.count("keep the pin"), 2)

    def test_a_missing_consumer_workflow_fails(self) -> None:
        result = self.run_step({"virustotal-release": ""})
        self.assertEqual(result.returncode, 1)
        self.assertIn("virustotal-release (ryanduguid/australian-accounting-skills): not measured: "
                      "ryanduguid/australian-accounting-skills/.github/workflows/virustotal.yml could not be read",
                      result.stdout)

    def test_a_missing_family_verdict_fails(self) -> None:
        result = self.run_step({"release-python": SILENT})
        self.assertEqual(result.returncode, 1)
        self.assertIn("not measured: pin-families gave no single well-formed release-python verdict",
                      result.stdout)

    def test_a_malformed_or_noisy_report_fails(self) -> None:
        for pin in (TRUNCATED, NOISY):
            with self.subTest(pin=pin[0]):
                result = self.run_step({"release-python": pin})
                self.assertEqual(result.returncode, 1)
                self.assertIn("release-python (ryanduguid/au-fpa-pack): not measured: pin-families "
                              "gave no single well-formed release-python verdict", result.stdout)

    def test_a_step_level_pin_with_a_comment_counts(self) -> None:
        result = self.run_step({}, files={"virustotal-release": (
            f"      - uses: {POLICY}/.github/workflows/virustotal-release.yml@{KEEP} # v0.3.0\n")})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"virustotal-release (ryanduguid/australian-accounting-skills) {KEEP}: keep the pin",
                      result.stdout)

    def test_only_an_active_exact_reference_counts(self) -> None:
        workflow = ".github/workflows/virustotal-release.yml"
        for name, line in (("commented out", f"    # uses: {POLICY}/{workflow}@{KEEP}"),
                           ("41 hex digits", f"    uses: {POLICY}/{workflow}@{KEEP}0"),
                           ("another path", f"    uses: {POLICY}/Xgithub/workflows/virustotal-release.yml@{KEEP}")):
            with self.subTest(name):
                result = self.run_step({}, files={"virustotal-release": line + "\n"})
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"virustotal-release (ryanduguid/australian-accounting-skills) none: not measured: "
                              f"ryanduguid/australian-accounting-skills/.github/workflows/virustotal.yml has no "
                              f"single {workflow} pin", result.stdout)

    def test_a_read_that_fails_after_output_fails(self) -> None:
        result = self.run_step({}, failing_read="virustotal-release")
        self.assertEqual(result.returncode, 1)
        self.assertIn("virustotal-release (ryanduguid/australian-accounting-skills) none: not measured: "
                      "ryanduguid/australian-accounting-skills/.github/workflows/virustotal.yml could not be read",
                      result.stdout)

    def test_an_invalid_manifest_fails_before_any_read(self) -> None:
        result = self.run_step({}, manifest_error="canary manifest must cover 4 families")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error title=Pin lag not measured::canaries.json is not a valid canary manifest",
                      result.stdout)
        self.assertIn("canary manifest must cover 4 families", result.stderr)
        self.assertEqual(self.summary, "")

    def test_a_binary_resolver_failure_stops_before_any_read(self) -> None:
        for missing_binary in (False, True):
            with self.subTest(missing_binary=missing_binary):
                result = self.run_step({}, missing_binary=missing_binary, resolver_failure=not missing_binary)
                self.assertEqual(result.returncode, 1)
                self.assertIn("::error title=Pin lag not measured::Could not resolve the release-policy binary", result.stdout)
                self.assertEqual(self.summary, "")


if __name__ == "__main__":
    unittest.main()
