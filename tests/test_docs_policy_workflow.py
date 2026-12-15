# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Workflow contracts for docs-policy.yml and docs/attribution-policy-stage2.yml."""

from __future__ import annotations

import os
import stat
import subprocess  # nosec B404: executes the extracted workflow shell step on fixtures
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.test_skill_workflows import CHECKOUT_SHA, YamlContractAssertions  # noqa: E402


class DocsPolicyWorkflowTests(YamlContractAssertions, unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = self.read_workflow("docs-policy.yml")
        self.stage2 = (ROOT / "docs" / "attribution-policy-stage2.yml").read_text(encoding="utf-8")

    def test_closed_interface_permissions_and_pin_checks(self) -> None:
        self.assertEqual(
            self.mapping_keys(self.workflow, indent=0),
            ("name", "on", "permissions", "jobs"),
        )
        trigger = self.mapping_block(self.workflow, "on", indent=0)
        self.assertEqual(self.mapping_keys(trigger, indent=2), ("workflow_call",))
        call = self.mapping_block(trigger, "workflow_call", indent=2)
        self.assertEqual(self.mapping_keys(call, indent=4), ("inputs",))
        inputs = self.mapping_block(call, "inputs", indent=4)
        self.assertEqual(
            self.mapping_keys(inputs, indent=6),
            ("config", "changed-from", "json-output"),
        )
        self.assertEqual(self.permission_map(self.workflow, indent=0), {"contents": "read"})

        jobs = self.mapping_block(self.workflow, "jobs", indent=0)
        self.assertEqual(self.mapping_keys(jobs, indent=2), ("docs-policy",))
        job = self.mapping_block(jobs, "docs-policy", indent=2)
        self.assertEqual(self.permission_map(job, indent=4), {"contents": "read"})
        self.assertEqual(self.mapping_value(job, "runs-on", indent=4), "ubuntu-24.04")
        self.assertEqual(self.mapping_value(job, "timeout-minutes", indent=4), "10")
        self.assertEqual(job.count(f"uses: actions/checkout@{CHECKOUT_SHA}"), 2)
        self.assertIn('[[ "$MODULE_SHA" =~ ^[0-9a-f]{40}$ ]]', job)
        self.assertIn('test "$(git -C policy rev-parse HEAD)" = "$MODULE_SHA"', job)
        self.assertIn(
            'test "$MODULE_REF" = '
            '"ryanduguid/release-policy/.github/workflows/docs-policy.yml@$MODULE_SHA"',
            job,
        )

    def test_runs_pinned_binary_without_python_or_cargo(self) -> None:
        for forbidden in ("actions/setup-python", "check_docs_policy.py", "cargo", "python"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.workflow)
        step = self.workflow.rsplit("        run: |\n", 1)[1]
        order = (
            "unset RELEASE_POLICY_BIN",
            '. "$GITHUB_WORKSPACE/policy/scripts/gates.sh"',
            'rp="$(release_policy_bin)"',
            "printf '::stop-commands::%s\\n' \"$marker\"",
            'trap \'printf "\\n::%s::\\n" "$marker"\' EXIT',
            '"$rp" check-docs-policy "${args[@]}"',
        )
        positions = [step.find(marker) for marker in order]
        self.assertNotIn(-1, positions, f"missing expected line in step: {order}")
        self.assertEqual(positions, sorted(positions))

    @unittest.skipUnless(sys.platform == "linux", "the reusable workflow runs on Ubuntu")
    def test_workflow_step_unsets_override_wraps_output_and_forwards_flags(self) -> None:
        step = textwrap.dedent(self.workflow.rsplit("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as td:
            workspace = Path(td)
            consumer = workspace / "consumer"
            consumer.mkdir()
            scripts = workspace / "policy" / "scripts"
            scripts.mkdir(parents=True)
            fake_bin = workspace / "fake-rp"
            fake_bin.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'printf "args:%s\\n" "$*"\n'
                'printf "::notice::consumer-controlled\\n"\n'
                'exit "${FAKE_EXIT:-0}"\n',
                encoding="utf-8",
                newline="\n",
            )
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            (scripts / "gates.sh").write_text(
                "release_policy_bin() {\n"
                '  if [ -n "${RELEASE_POLICY_BIN:-}" ]; then\n'
                '    echo "override leaked" >&2; return 99\n'
                "  fi\n"
                '  printf "%s\\n" "$TEST_RP_BIN"\n'
                "}\n",
                encoding="utf-8",
                newline="\n",
            )
            for code, changed_from, as_json, expected_args in (
                (0, "", "false", "check-docs-policy --repo . --config docs-standard.json"),
                (
                    1,
                    "origin/main",
                    "true",
                    "check-docs-policy --repo . --config custom.json "
                    "--changed-from origin/main --json",
                ),
                (2, "", "false", "check-docs-policy --repo . --config missing.json"),
            ):
                config = (
                    "docs-standard.json"
                    if code == 0
                    else "custom.json"
                    if code == 1
                    else "missing.json"
                )
                result = subprocess.run(  # nosec B603 B607
                    ["bash", "-c", step],
                    cwd=consumer,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    check=False,
                    env=dict(
                        os.environ,
                        GITHUB_WORKSPACE=str(workspace),
                        RELEASE_POLICY_BIN="/nonexistent/poison",
                        TEST_RP_BIN=str(fake_bin),
                        FAKE_EXIT=str(code),
                        DOCS_CONFIG=config,
                        DOCS_CHANGED_FROM=changed_from,
                        DOCS_JSON=as_json,
                    ),
                )
                self.assertEqual(result.returncode, code, result.stdout)
                lines = result.stdout.splitlines()
                self.assertRegex(lines[0], r"^::stop-commands::[a-f0-9-]{36}$")
                self.assertEqual(lines[-1], f"::{lines[0].split('::')[-1]}::")
                body = "\n".join(lines[1:-1])
                self.assertIn(f"args:{expected_args}", body)
                self.assertIn("::notice::consumer-controlled", body)

    def test_stage2_attribution_draft_uses_gates_sh_and_rust_binary(self) -> None:
        for forbidden in ("attribution_status.py", "cargo", "python"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.stage2)
        self.assertIn('cp policy/scripts/gates.sh "$RUNNER_TEMP/gates.sh"', self.stage2)
        self.assertEqual(self.stage2.count("unset RELEASE_POLICY_BIN"), 2)
        self.assertEqual(self.stage2.count('. "$RUNNER_TEMP/gates.sh"'), 2)
        self.assertEqual(self.stage2.count('rp="$(release_policy_bin)"'), 2)
        self.assertRegex(self.stage2, r'"\$rp" attribution-status prepare \\')
        self.assertRegex(self.stage2, r'"\$rp" attribution-status finish \\')
        self.assertFalse((ROOT / "scripts" / "check_docs_policy.py").exists())
        self.assertFalse((ROOT / "scripts" / "attribution_status.py").exists())


if __name__ == "__main__":
    unittest.main()
