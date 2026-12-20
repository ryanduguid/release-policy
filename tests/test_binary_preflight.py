# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Contract of release-binary-preflight.yml: the binary release's manifest check
without a tag, held to the same inputs and steps as release-binary.yml's build job.
"""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404: runs git and the workflow's own shell step
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests import test_binary_workflow as binary  # noqa: E402
from tests.test_skill_workflows import YamlContractAssertions  # noqa: E402

INPUTS = ("artifact-stem", "crate-registry", "binary", "source-directory", "tag-prefix")
SHARED_STEPS = (
    "Check out release-policy at the calling pin",
    "Require an immutable policy pin",
    "Validate the component release inputs",
)
CHECK = "Check the Cargo manifest against the release inputs"


class BinaryPreflightWorkflowTests(YamlContractAssertions, unittest.TestCase):
    step = binary.BinaryReleaseWorkflowTests.step
    step_body = binary.BinaryReleaseWorkflowTests.step_body

    def setUp(self) -> None:
        self.release = (binary.WORKFLOWS / "release-binary.yml").read_text(encoding="utf-8")
        self.workflow = (binary.WORKFLOWS / "release-binary-preflight.yml").read_text(encoding="utf-8")

    def job(self, workflow: str, name: str) -> str:
        return self.mapping_block(self.mapping_block(workflow, "jobs", indent=0), name, indent=2)

    def inputs(self, workflow: str) -> str:
        trigger = self.mapping_block(workflow, "on", indent=0)
        return self.mapping_block(self.mapping_block(trigger, "workflow_call", indent=2), "inputs", indent=4)

    def test_closed_read_only_interface_with_the_release_inputs(self) -> None:
        self.assertEqual(("name", "on", "permissions", "jobs"), self.mapping_keys(self.workflow, indent=0))
        inputs, release_inputs = self.inputs(self.workflow), self.inputs(self.release)
        self.assertEqual(INPUTS, self.mapping_keys(inputs, indent=6))
        for name in INPUTS:
            with self.subTest(input=name):
                self.assertEqual(self.mapping_block(release_inputs, name, indent=6).rstrip("\n"),
                                 self.mapping_block(inputs, name, indent=6).rstrip("\n"))
        self.assertEqual({"contents": "read"}, self.permission_map(self.workflow, indent=0))
        jobs = self.mapping_block(self.workflow, "jobs", indent=0)
        self.assertEqual(("manifest",), self.mapping_keys(jobs, indent=2))
        job = self.job(self.workflow, "manifest")
        self.assertEqual({"contents": "read"}, self.permission_map(job, indent=4))
        self.assertEqual("ubuntu-24.04", self.mapping_value(job, "runs-on", indent=4))
        self.assertEqual(2, self.workflow.count("persist-credentials: false\n"))
        for forbidden in ("secrets", "id-token", "write", "pull_request_target", "continue-on-error"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.workflow)

    def test_runs_the_build_jobs_manifest_check(self) -> None:
        job, build = self.job(self.workflow, "manifest"), self.job(self.release, "build")
        for name in SHARED_STEPS:
            with self.subTest(step=name):
                self.assertEqual(self.step_body(build, name), self.step_body(job, name))
        check = self.step(job, CHECK).split("run: |\n", 1)[1]
        release = self.step(build, "Read the release version and binary").split("run: |\n", 1)[1]
        self.assertEqual(release.split('          epoch="$(', 1)[0], check)

    def run_check(self, publish: str, registry: str) -> subprocess.CompletedProcess[str]:
        bash = shutil.which("bash")
        if os.name == "nt" or bash is None:
            self.skipTest("POSIX bash required")
        script = self.step(self.job(self.workflow, "manifest"), CHECK).split("run: |\n", 1)[1]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            consumer = root / "ws" / "consumer"
            crate = consumer / "packages" / "tool"
            crate.mkdir(parents=True)
            (crate / "VERSION").write_text("1.2.3\n", encoding="utf-8")
            (crate / "Cargo.toml").write_text(
                f'[package]\nname = "tool"\nversion = "1.2.3"\npublish = {publish}\n', encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=consumer, check=True)  # nosec B603 B607
            subprocess.run(["git", "add", "."], cwd=consumer, check=True)  # nosec B603 B607
            shutil.copytree(ROOT / "scripts", root / "ws" / "policy" / "scripts")
            (root / "check.sh").write_text(
                "\n".join(line[10:] for line in script.splitlines()) + "\n", encoding="utf-8")
            env = {
                **os.environ,
                "GITHUB_WORKSPACE": str(root / "ws"),
                "ARTIFACT_STEM": "tool",
                "BINARY": "",
                "CRATE_REGISTRY": registry,
                "SOURCE_DIRECTORY": "packages/tool",
            }
            return subprocess.run([bash, str(root / "check.sh")], cwd=consumer,  # nosec B603
                                  env=env, capture_output=True, text=True, check=False)

    def test_a_publish_setting_that_matches_the_registry_passes(self) -> None:
        for publish, registry in (("false", "none"), ('["crates-io"]', "crates-io")):
            with self.subTest(registry=registry):
                result = self.run_check(publish, registry)
                self.assertEqual((0, "tool\n"), (result.returncode, result.stdout), result.stderr)

    def test_a_publish_setting_that_disagrees_with_the_registry_fails(self) -> None:
        for publish, registry, message in (
            ('["crates-io"]', "none", "must set publish = false: binaries ship on GitHub Releases only"),
            ("false", "crates-io", 'must set publish = ["crates-io"] for crate-registry crates-io'),
        ):
            with self.subTest(registry=registry):
                result = self.run_check(publish, registry)
                self.assertNotEqual(0, result.returncode)
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main()
