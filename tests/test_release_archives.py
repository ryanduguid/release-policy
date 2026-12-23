# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.test_skill_workflows import YAML_KEY, YamlContractAssertions  # noqa: E402

# The consumer-facing adapter takes no version-file input; the privileged core
# it calls keeps its own, defaulted to VERSION.
ADAPTER_INPUTS = ("artifact-stem", "source-directory", "tag-prefix", "required-checks", "dry-run")
CORE_INPUTS = (
    "required-checks",
    "artifact-stem",
    "source-directory",
    "tag-prefix",
    "version-file",
    "skill-archives",
)


def _zip_files(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {
            item.filename: archive.read(item.filename)
            for item in archive.infolist()
            if not item.is_dir()
        }


class ReleaseArchiveWorkflowTests(YamlContractAssertions, unittest.TestCase):
    @staticmethod
    def named_step(workflow: str, name: str) -> str:
        marker = f"      - name: {name}\n"
        start = workflow.index(marker)
        end = workflow.find("\n      - name:", start + len(marker))
        return workflow[start:] if end < 0 else workflow[start:end]

    def sequence_mapping_keys(self, text: str, *, indent: int) -> tuple[str, ...]:
        keys: list[str] = []
        pattern = re.compile(rf"^-\s+(?P<key>{YAML_KEY})\s*:")
        for raw_line in text.splitlines():
            active = self.uncomment_yaml_line(raw_line)
            if not active.strip():
                continue
            leading = len(active) - len(active.lstrip(" "))
            if leading != indent or not active[indent:].startswith("-"):
                continue
            content = active[indent:]
            match = pattern.match(content)
            self.assertIsNotNone(
                match,
                f"unsupported sequence mapping syntax at indentation {indent}: "
                f"{content}",
            )
            key = match.group("key")
            if key[:1] in {"'", '"'}:
                key = key[1:-1]
            keys.append(key)
        return tuple(keys)

    def assert_source_consumer_contract(self, adapter: str) -> None:
        jobs = self.mapping_block(adapter, "jobs", indent=0)
        consumer_job = self.mapping_block(jobs, "consumer-tests", indent=2)
        job_keys = self.mapping_keys(consumer_job, indent=4)
        step_keys = self.sequence_mapping_keys(
            consumer_job,
            indent=6,
        ) + self.mapping_keys(consumer_job, indent=8)

        self.assertEqual(
            (
                "timeout-minutes",
                "name",
                "needs",
                "runs-on",
                "outputs",
                "permissions",
                "steps",
            ),
            job_keys,
        )
        self.assertNotIn("continue-on-error", job_keys)
        self.assertNotIn("continue-on-error", step_keys)
        self.assertEqual(
            {"contents": "read"},
            self.permission_map(consumer_job, indent=4),
        )
        self.assertIn("fetch-depth: 0", consumer_job)
        self.assertRegex(
            consumer_job,
            r"(?s)Check out the tagged consumer source.*?path: consumer",
        )
        self.assertRegex(
            consumer_job,
            r"(?s)Check out release-policy at the calling pin.*?"
            r"repository: ryanduguid/release-policy.*?"
            r"ref: \$\{\{ job\.workflow_sha \}\}.*?path: policy",
        )
        self.assertRegex(consumer_job, r"\^\[0-9a-f\]\{40\}\$")
        self.assertIn(
            'test "$(git -C policy rev-parse HEAD)" = "$MODULE_SHA"',
            consumer_job,
        )
        consumer_checkout = consumer_job.index("Check out the tagged consumer source")
        policy_checkout = consumer_job.index(
            "Check out release-policy at the calling pin"
        )
        python_setup = consumer_job.index("Set up Python")
        pin_check = consumer_job.index("Require an immutable policy pin")
        test_command = "python -B -m unittest discover -s tests -v"
        self.assertLess(consumer_checkout, policy_checkout)
        self.assertLess(policy_checkout, python_setup)
        self.assertLess(python_setup, pin_check)
        # The gate runs in its own job, which holds the Actions read scope and
        # never fetches the consumer tree; this job runs the consumer's code.
        checks_job = self.mapping_block(
            self.mapping_block(adapter, "jobs", indent=0), "checks", indent=2
        )
        native_check = 'gate_required_checks "$GITHUB_SHA" "$GITHUB_REPOSITORY" "$REQUIRED_CHECKS"'
        self.assertIn(native_check, checks_job)
        self.assertIn("actions: read", checks_job)
        self.assertNotIn("path: consumer", checks_job)
        # The strict head check runs first, before the wait; the publish job's
        # later gates accept an ancestor that leaves the component untouched.
        head_check = '"$rp" gates main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY"'
        self.assertIn(head_check, checks_job)
        self.assertLess(
            checks_job.index(head_check), checks_job.index(native_check)
        )
        self.assertNotIn("gates main-matches", consumer_job)
        self.assertEqual(self.mapping_value(consumer_job, "needs", indent=4), "checks")
        self.assertNotIn("gate_required_checks", consumer_job)
        self.assertNotIn("actions: read", consumer_job)
        core = self.read_workflow("publish-archives.yml")
        self.assertIn(native_check, core)
        core_jobs = self.mapping_block(core, "jobs", indent=0)
        core_publish = self.mapping_block(core_jobs, "publish", indent=2)
        self.assertEqual(self.mapping_value(core_publish, "needs", indent=4), "checks")
        self.assertNotIn("actions: read", core_publish)
        self.assertIn('python-version: "3.14"', consumer_job)
        self.assertIn("working-directory: consumer", consumer_job)
        self.assertEqual(1, consumer_job.count(test_command))

    def assert_workflow_call_input_contract(
        self,
        workflow: str,
        expected: tuple[str, ...],
    ) -> None:
        trigger = self.mapping_block(workflow, "on", indent=0)
        workflow_call = self.mapping_block(trigger, "workflow_call", indent=2)
        inputs = self.mapping_block(workflow_call, "inputs", indent=4)

        self.assertEqual(expected, self.mapping_keys(inputs, indent=6))

    def assert_source_adapter_release_contract(self, adapter: str) -> None:
        jobs = self.mapping_block(adapter, "jobs", indent=0)
        self.assertEqual(
            self.mapping_keys(jobs, indent=2),
            ("checks", "consumer-tests", "release", "dry-run"),
        )
        release_job = self.mapping_block(jobs, "release", indent=2)
        self.assertEqual(
            self.mapping_keys(release_job, indent=4),
            ("needs", "if", "permissions", "uses", "with"),
        )
        self.assertEqual(
            self.mapping_value(release_job, "needs", indent=4),
            "consumer-tests",
        )
        self.assertEqual(
            self.mapping_value(release_job, "if", indent=4),
            "${{ !inputs.dry-run }}",
        )
        self.assertEqual(
            self.permission_map(release_job, indent=4),
            {
                "actions": "read",
                "attestations": "write",
                "contents": "write",
                "id-token": "write",
            },
        )
        self.assertEqual(
            self.mapping_value(release_job, "uses", indent=4),
            "./.github/workflows/publish-archives.yml",
        )
        inputs = self.mapping_block(release_job, "with", indent=4)
        self.assertEqual(
            self.mapping_keys(inputs, indent=6),
            ("required-checks", "artifact-stem", "source-directory", "tag-prefix"),
        )
        self.assertEqual(
            self.mapping_value(inputs, "artifact-stem", indent=6),
            "${{ inputs.artifact-stem }}",
        )
        self.assertEqual(
            self.mapping_value(inputs, "source-directory", indent=6),
            "${{ needs.consumer-tests.outputs.source-directory }}",
        )
        self.assertEqual(
            self.mapping_value(inputs, "tag-prefix", indent=6),
            "${{ needs.consumer-tests.outputs.tag-prefix }}",
        )
        dry_run_job = self.mapping_block(jobs, "dry-run", indent=2)
        self.assertEqual(
            self.mapping_value(dry_run_job, "needs", indent=4),
            "consumer-tests",
        )
        self.assertEqual(
            self.mapping_value(dry_run_job, "if", indent=4),
            "${{ inputs.dry-run }}",
        )
        self.assertEqual(
            {"contents": "read"},
            self.permission_map(dry_run_job, indent=4),
        )
        for forbidden in (
            "contents: write",
            "attestations: write",
            "id-token: write",
            "publish-archives.yml",
            "actions/attest",
            "actions/upload-artifact",
            "no-existing-release",
            "git ls-remote",
            "secrets: inherit",
            "gh release upload",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, dry_run_job)
        self.assertIn("build-release-archives", dry_run_job)
        self.assertIn("anchore/sbom-action", dry_run_job)
        self.assertIn("sha256sum --check SHA256SUMS", dry_run_job)
        self.assertIn("no tag, attestation or release created", dry_run_job)

    def assert_publication_core_permission_contract(self, core: str) -> None:
        jobs = self.mapping_block(core, "jobs", indent=0)
        self.assertEqual(self.mapping_keys(jobs, indent=2), ("checks", "publish"))
        checks = self.mapping_block(jobs, "checks", indent=2)
        self.assertEqual(self.permission_map(checks, indent=4), {"contents": "read", "actions": "read"})
        self.assertIn("gate_required_checks", checks)
        self.assertNotIn("Check out the tagged consumer", checks)
        publish_job = self.mapping_block(jobs, "publish", indent=2)
        self.assertEqual(
            self.mapping_keys(publish_job, indent=4),
            (
                "needs",
                "timeout-minutes",
                "name",
                "runs-on",
                "permissions",
                "concurrency",
                "steps",
            ),
        )
        self.assertEqual(
            self.permission_map(publish_job, indent=4),
            {
                "attestations": "write",
                "contents": "write",
                "id-token": "write",
            },
        )

    def test_source_adapter_preserves_its_closed_input_and_fixed_test_contract(self) -> None:
        adapter = self.read_workflow("release-archive.yml")

        self.assert_workflow_call_input_contract(adapter, ADAPTER_INPUTS)
        dry_run = self.mapping_block(
            self.mapping_block(
                self.mapping_block(
                    self.mapping_block(adapter, "on", indent=0),
                    "workflow_call",
                    indent=2,
                ),
                "inputs",
                indent=4,
            ),
            "dry-run",
            indent=6,
        )
        self.assertEqual("false", self.mapping_value(dry_run, "required", indent=8))
        self.assertEqual("boolean", self.mapping_value(dry_run, "type", indent=8))
        self.assertEqual("false", self.mapping_value(dry_run, "default", indent=8))
        self.assert_source_consumer_contract(adapter)

    def test_an_archive_dry_run_runs_every_step_but_publication_with_read_scopes(self) -> None:
        self.assert_dry_run_skips_only(self.read_workflow("release-archive.yml"), "release")

    def test_archive_dry_run_shares_the_publication_core_steps(self) -> None:
        def job(workflow: str, name: str) -> str:
            jobs = self.mapping_block(self.read_workflow(workflow), "jobs", indent=0)
            return self.mapping_block(jobs, name, indent=2)

        core, dry_run = job("publish-archives.yml", "publish"), job("release-archive.yml", "dry-run")
        for name in (
            "Check out release-policy at the calling pin",
            "Set up Python",
            "Require an immutable policy pin",
            "Validate the component release inputs",
            "Generate an SPDX SBOM for the ZIP archive",
        ):
            with self.subTest(step=name):
                self.assertEqual(
                    self.named_step(core, name).rstrip(), self.named_step(dry_run, name).rstrip()
                )

        # The dry run's inventory is the core's without the skill archives this family never builds.
        inventory = "Write and verify the exact release asset inventory"
        core_script, dry_script = (
            re.sub(r"(?m)^ +#.*\n", "", self.named_step(text, inventory).split("        run: |\n", 1)[1])
            for text in (core, dry_run)
        )
        core_script, loops = re.subn(
            r"(?ms)^ {10}while IFS= read -r skill; do\n.*?^ {10}done <<<\"\$SKILL_ARCHIVES\"\n", "", core_script
        )
        self.assertEqual(1, loops)
        core_script = core_script.replace(
            'base="${{ steps.release.outputs.stem }}-${{ steps.release.outputs.version }}"',
            'base="$STEM-$VERSION"',
        )
        self.assertEqual(core_script.rstrip(), dry_script.rstrip())

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "POSIX bash required")
    def test_archive_dry_run_gate_rehearses_main_without_a_tag(self) -> None:
        adapter = self.read_workflow("release-archive.yml")
        dry_run = self.mapping_block(
            self.mapping_block(adapter, "jobs", indent=0), "dry-run", indent=2
        )
        step = self.named_step(dry_run, "Rehearse the archive release contract without a tag")
        script = re.search(r"(?s)\n        run: \|\n((?:          .*\n)+)", step)
        assert script is not None
        code = re.sub(r"(?m)^ {10}", "", script.group(1))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "ws"
            (ws / "policy" / "scripts").mkdir(parents=True)
            consumer = ws / "consumer"
            consumer.mkdir(parents=True)
            calls = root / "calls"
            out_file = root / "output"
            sha = "b" * 40
            (ws / "policy" / "scripts" / "gates.sh").write_text(
                'release_policy_bin() { echo "$FAKE_RP"; }\n'
                'validate_release_inputs() { printf "%s\\n%s\\n" "$1" "$2"; }\n',
                encoding="utf-8",
            )
            fake_rp = root / "rp"
            fake_rp.write_text(
                "#!/usr/bin/env bash\n"
                'echo "$*" >> "$CALLS"\n'
                'case "$1 $2" in\n'
                '  "gates archive-metadata") printf "example-archive\\n2.0.0\\n" ;;\n'
                '  "gates main-contains"|"gates clean-tree"|"gates notes-header"|"gates component-identity") exit 0 ;;\n'
                '  *) echo "unexpected: $*" >&2; exit 9 ;;\n'
                'esac\n',
                encoding="utf-8",
            )
            fake_rp.chmod(0o755)
            res = subprocess.run(
                ["bash", "-c", code],
                cwd=consumer,
                env={
                    **os.environ,
                    "FAKE_RP": str(fake_rp),
                    "CALLS": str(calls),
                    "GITHUB_WORKSPACE": str(ws),
                    "GITHUB_OUTPUT": str(out_file),
                    "GITHUB_REF": "refs/heads/main",
                    "GITHUB_SHA": sha,
                    "GITHUB_REPOSITORY": "owner/repo",
                    "ARTIFACT_STEM": "example-archive",
                    "SOURCE_DIRECTORY": "adapters/example-archive",
                    "TAG_PREFIX": "example-archive",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(0, res.returncode, res.stderr)
            self.assertEqual(
                [
                    f"gates main-contains {sha} owner/repo adapters/example-archive",
                    "gates clean-tree",
                    "gates archive-metadata example-archive VERSION adapters/example-archive",
                    "gates notes-header v2.0.0 adapters/example-archive",
                    "gates component-identity adapters/example-archive example-archive example-archive artifact-stem",
                ],
                calls.read_text(encoding="utf-8").splitlines(),
            )
            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual("refs/heads/main", outputs["source-ref"])
            self.assertEqual("example-archive-2.0.0/", outputs["prefix"])
            self.assertEqual("example-archive", outputs["stem"])
            self.assertEqual("2.0.0", outputs["version"])
            self.assertEqual(sha, outputs["commit"])

    def test_component_inputs_are_validated_before_archive_test_or_publication_use(
        self,
    ) -> None:
        adapter = self.read_workflow("release-archive.yml")
        core = self.read_workflow("publish-archives.yml")
        jobs = self.mapping_block(adapter, "jobs", indent=0)
        consumer = self.mapping_block(jobs, "consumer-tests", indent=2)

        self.assertLess(
            consumer.index("Validate the component release inputs"),
            consumer.index("steps.inputs.outputs.source-path"),
        )
        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}",
            consumer,
        )
        self.assertIn(
            "source-directory: ${{ needs.consumer-tests.outputs.source-directory }}",
            adapter,
        )
        self.assertLess(
            core.index("Validate the component release inputs"),
            core.index("steps.inputs.outputs.source-path"),
        )
        self.assertIn(
            '--source-directory "${{ steps.inputs.outputs.source-directory }}"',
            core,
        )
        self.assertIn(
            "name: ${{ steps.release.outputs.artifact-tag }}-",
            core,
        )
        self.assertNotIn(
            "name: ${{ steps.release.outputs.tag }}-",
            core,
        )

    def test_nested_publication_scopes_every_local_asset_to_the_component(self) -> None:
        core = self.read_workflow("publish-archives.yml")
        build = self.named_step(core, "Build deterministic source archives")
        sbom = self.named_step(core, "Generate an SPDX SBOM for the ZIP archive")
        inventory = self.named_step(core, "Write and verify the exact release asset inventory")
        upload = self.named_step(core, "Preserve the exact candidate assets")
        provenance = self.named_step(core, "Attest release asset provenance")
        sbom_attestation = self.named_step(
            core, "Attest the SPDX SBOM for both source archives"
        )
        verify = self.named_step(
            core, "Verify provenance and SBOM attestations before publication"
        )
        recheck = self.named_step(core, "Re-check the remote tag, main and release absence")
        publish = self.named_step(core, "Create, inspect and publish the immutable release")

        output_match = re.search(r'--output-base "([^"]+)"', build)
        self.assertIsNotNone(output_match)
        output_template = output_match.group(1)  # type: ignore[union-attr]
        self.assertEqual(
            "${{ steps.inputs.outputs.source-path }}/dist/$stem-$version",
            output_template,
        )
        action_base = (
            "${{ steps.inputs.outputs.source-root }}/dist/"
            "${{ steps.release.outputs.stem }}-${{ steps.release.outputs.version }}"
        )
        self.assertIn(f"file: {action_base}.zip", sbom)
        self.assertIn(f"output-file: {action_base}.spdx.json", sbom)
        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}", inventory
        )
        for block in (upload, provenance):
            for suffix in (".zip", ".tar.gz", ".spdx.json"):
                self.assertIn(f"{action_base}{suffix}", block)
            self.assertIn(
                "${{ steps.inputs.outputs.source-root }}/dist/SHA256SUMS", block
            )
        self.assertIn(f"{action_base}.zip", sbom_attestation)
        self.assertIn(f"{action_base}.tar.gz", sbom_attestation)
        self.assertIn(f"sbom-path: {action_base}.spdx.json", sbom_attestation)
        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}", verify
        )
        self.assertIn("working-directory: consumer", recheck)
        self.assertIn("working-directory: consumer", publish)
        self.assertIn(
            "SOURCE_PATH: ${{ steps.inputs.outputs.source-path }}", publish
        )
        self.assertIn('"$SOURCE_PATH"', publish)
        self.assertNotIn("consumer/dist/", core)
        # tests/rust/release_archives.rs
        # nested_publication_output_template_lands_in_the_component builds
        # archives through this template and checks where they land.

    def test_publication_core_delegates_the_release_state_machine_to_policy_code(
        self,
    ) -> None:
        core = self.read_workflow("publish-archives.yml")
        publish = self.named_step(core, "Create, inspect and publish the immutable release")

        self.assertIn("working-directory: consumer", publish)
        self.assertIn("unset RELEASE_POLICY_BIN", publish)
        self.assertIn('. "$GITHUB_WORKSPACE/policy/scripts/gates.sh"', publish)
        self.assertIn('rp="$(release_policy_bin)"', publish)
        self.assertIn('"$rp" publish-archives', publish)
        self.assertNotIn("publish_archives.sh", core)
        self.assertNotIn("publish_common.sh", core)
        self.assertNotIn("cleanup_current_draft()", publish)
        self.assertIn("SOURCE_DIRECTORY: ${{ steps.release.outputs.source-directory }}", publish)
        recheck = self.named_step(core, "Re-check the remote tag, main and release absence")
        self.assertIn(
            '"$rp" gates main-contains "$expected_commit" "$GITHUB_REPOSITORY" \\\n'
            '            "${{ steps.release.outputs.source-directory }}"',
            recheck,
        )

    def test_source_adapter_delegates_release_without_an_execution_surface(self) -> None:
        adapter = self.read_workflow("release-archive.yml")

        self.assert_source_adapter_release_contract(adapter)

    def test_publication_core_has_the_narrow_privileged_contract(self) -> None:
        core = self.read_workflow("publish-archives.yml")
        jobs = self.mapping_block(core, "jobs", indent=0)
        publish_job = self.mapping_block(jobs, "publish", indent=2)

        self.assert_workflow_call_input_contract(core, CORE_INPUTS)
        self.assert_publication_core_permission_contract(core)
        self.assertIn("group: release-${{ github.repository }}-${{ github.ref }}", publish_job)
        self.assertIn("cancel-in-progress: false", publish_job)

    def test_direct_test_entry_point_loads(self) -> None:
        result = subprocess.run(
            [sys.executable, "-B", str(Path(__file__).resolve()), "--help"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("usage:", result.stdout)
        self.assertNotIn("ModuleNotFoundError", result.stderr)

    def test_publication_core_uses_sibling_checkouts_and_only_policy_programs(self) -> None:
        core = self.read_workflow("publish-archives.yml")
        policy_code = core

        self.assertRegex(
            core,
            r"(?s)Check out the tagged consumer source.*?path: consumer",
        )
        self.assertRegex(
            core,
            r"(?s)Check out release-policy at the calling pin.*?"
            r"repository: ryanduguid/release-policy.*?"
            r"ref: \$\{\{ job\.workflow_sha \}\}.*?path: policy",
        )
        self.assertRegex(core, r"\^\[0-9a-f\]\{40\}\$")
        self.assertIn('test "$(git -C policy rev-parse HEAD)" = "$MODULE_SHA"', core)
        self.assertIn('$GITHUB_WORKSPACE/policy/scripts/gates.sh', core)
        self.assertIn("unset RELEASE_POLICY_BIN", core)
        self.assertIn('rp="$(release_policy_bin)"', core)
        self.assertEqual(core.count('"$rp" build-release-archives'), 2)
        self.assertNotIn("build_release_archives.py", core)
        self.assertIn('"$rp" build-skill-bundle', core)
        self.assertNotIn("build_skill_bundle.py", core)
        self.assertIn('"$rp" publish-archives', core)
        self.assertNotIn("../policy/scripts/", policy_code)
        for forbidden in (
            "pip install",
            "unittest discover",
            "scripts/validate_validation.py",
            "tests/verify_skills_cli.py",
            "python scripts/",
            "python tests/",
            "./scripts/",
            "./tests/",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, policy_code)

    def test_publication_core_preserves_candidates_assets_and_signer_identity(self) -> None:
        core = self.read_workflow("publish-archives.yml")
        upload_start = core.index("uses: actions/upload-artifact@")
        upload_end = core.index("      - name:", upload_start)
        upload = core[upload_start:upload_end]
        action_asset_paths = re.findall(
            r"^            (\$\{\{ steps\.inputs\.outputs\.source-root \}\}/dist/[^\r\n]+)$",
            core,
            re.MULTILINE,
        )

        self.assertIn(
            "name: ${{ steps.release.outputs.artifact-tag }}-${{ github.run_id }}-"
            "${{ github.run_attempt }}-candidate-assets",
            upload,
        )
        self.assertIn("overwrite: false", upload)
        # The 4 fixed assets and the skill upload ZIP glob.
        self.assertEqual(5, len(set(action_asset_paths)))
        self.assertNotIn("consumer/dist/", core)
        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}",
            core,
        )
        self.assertIn(
            'signer="ryanduguid/release-policy/.github/workflows/publish-archives.yml"',
            core,
        )
        self.assertNotIn("github.repository_owner", core)

    def test_provenance_bundle_is_verified_and_published_outside_the_checksums(
        self,
    ) -> None:
        core = self.read_workflow("publish-archives.yml")
        inventory = self.named_step(core, "Write and verify the exact release asset inventory")
        provenance = self.named_step(core, "Attest release asset provenance")
        bundle_step = self.named_step(core, "Write the provenance bundle as a release asset")
        verify = self.named_step(
            core, "Verify provenance and SBOM attestations before publication"
        )

        self.assertIn("id: provenance", provenance)
        self.assertLess(core.index(provenance), core.index(bundle_step))
        self.assertLess(core.index(bundle_step), core.index(verify))
        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}", bundle_step
        )
        self.assertIn(
            "BUNDLE_PATH: ${{ steps.provenance.outputs.bundle-path }}", bundle_step
        )
        self.assertIn(
            'bundle="dist/${{ steps.release.outputs.stem }}-'
            '${{ steps.release.outputs.version }}.intoto.jsonl"',
            bundle_step,
        )
        self.assertIn("jq -se 'length == 1'", bundle_step)
        self.assertIn('--bundle "$base.intoto.jsonl"', verify)
        self.assertNotIn("intoto", inventory)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "POSIX bash required")
    def test_inventory_refuses_any_unlisted_entry_the_skill_zip_globs_match(self) -> None:
        core = self.read_workflow("publish-archives.yml")
        step = self.named_step(core, "Write and verify the exact release asset inventory")
        script = re.search(r"(?s)\n        run: \|\n((?:          .*\n)+)", step)
        assert script is not None
        code = (
            re.sub(r"(?m)^ {10}", "", script.group(1))
            .replace("${{ steps.release.outputs.stem }}", "example")
            .replace("${{ steps.release.outputs.version }}", "1.2.3")
        )
        # The upload, attestation and publication steps glob these names, so a
        # directory the inventory's file listing skips would reach them unchecked.
        for listed, skill_asset, extra_directory, accepted in (
            ("skills/example-skill", "example-1.2.3-example-skill.zip", None, True),
            ("skills/*", "example-1.2.3-skills.bundle.zip", None, True),
            ("skills/*", "example-1.2.3-example-skill.zip", None, False),
            ("", None, "example-1.2.3-extra.zip", False),
            ("skills/example-skill", "example-1.2.3-example-skill.zip",
             "example-1.2.3-extra.zip", False),
        ):
            with self.subTest(listed=listed, skill_asset=skill_asset,
                              extra_directory=extra_directory):
                workspace = Path(self.enterContext(TemporaryDirectory()))
                dist = workspace / "dist"
                dist.mkdir()
                names = ["example-1.2.3.zip", "example-1.2.3.tar.gz", "example-1.2.3.spdx.json"]
                if skill_asset:
                    names.append(skill_asset)
                for name in names:
                    (dist / name).write_bytes(name.encode())
                if extra_directory:
                    (dist / extra_directory).mkdir()
                result = subprocess.run(  # nosec B603 B607  # nosemgrep
                    ["bash", "-c", code],
                    cwd=workspace,
                    env={**os.environ, "SKILL_ARCHIVES": listed},
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(accepted, result.returncode == 0, result.stderr)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "POSIX bash required")
    def test_build_step_ships_a_parent_line_as_one_deterministic_bundle(self) -> None:
        core = self.read_workflow("publish-archives.yml")
        step = self.named_step(core, "Build deterministic source archives")
        script = re.search(r"(?s)\n        run: \|\n((?:          .*\n)+)", step)
        assert script is not None
        workspace = Path(self.enterContext(TemporaryDirectory())).resolve()
        consumer = workspace / "consumer"
        consumer.mkdir()

        def git(*args: str) -> str:
            return subprocess.run(
                ["git", *args], cwd=consumer, check=True, capture_output=True, text=True
            ).stdout.strip()

        git("init", "--quiet", "-b", "main")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "Release Policy Test")
        for relative in (
            "skills/b-skill/SKILL.md",
            "skills/a-skill/SKILL.md",
            "skills/a-skill/references/notes.md",
            "skills/README.md",
        ):
            (consumer / relative).parent.mkdir(parents=True, exist_ok=True)
            (consumer / relative).write_text(f"{relative}\n", encoding="utf-8")
        git("add", "-A")
        git("commit", "--quiet", "-m", "skills")
        commit = git("rev-parse", "HEAD")
        timestamp = int(git("show", "-s", "--format=%ct", commit))
        code = re.sub(r"(?m)^ {10}", "", script.group(1))
        for expression, value in (
            ("${{ steps.release.outputs.stem }}", "example"),
            ("${{ steps.release.outputs.version }}", "1.2.3"),
            ("${{ steps.release.outputs.commit }}", commit),
            ("${{ steps.release.outputs.prefix }}", "example-1.2.3/"),
            ("${{ steps.inputs.outputs.source-directory }}", "."),
            ("${{ steps.inputs.outputs.source-path }}", str(consumer)),
            ('"$GITHUB_WORKSPACE/policy/', f'"{ROOT}/'),
        ):
            self.assertIn(expression, code)
            code = code.replace(expression, value)
        self.assertNotIn("${{", code)

        def run_step(listed: str, run: str) -> subprocess.CompletedProcess[str]:
            runner_temp = workspace / f"runner-{run}"
            runner_temp.mkdir()
            return subprocess.run(  # nosec B603 B607  # nosemgrep
                ["bash", "-c", code],
                cwd=consumer,
                env={**os.environ, "SKILL_ARCHIVES": listed,
                     "RUNNER_TEMP": str(runner_temp), "TZ": "UTC"},
                check=False,
                capture_output=True,
                text=True,
            )

        def build(listed: str, run: str) -> Path:
            result = run_step(listed, run)
            self.assertEqual(0, result.returncode, result.stderr)
            return (consumer / "dist").rename(workspace / f"dist-{run}")

        first = build("skills/*", "first")
        second = build("skills/*", "second")
        listed = build("skills/a-skill\nskills/b-skill", "listed")
        # A parent line mixed with another line stops the step before any skill ZIP or bundle.
        mixed = run_step("skills/*\nskills/a-skill", "mixed")
        self.assertNotEqual(0, mixed.returncode)
        self.assertIn("must be the only skill-archives line", mixed.stderr)
        self.assertEqual(
            ["example-1.2.3.tar.gz", "example-1.2.3.zip"],
            sorted(path.name for path in (consumer / "dist").iterdir()),
        )

        bundle = "example-1.2.3-skills.bundle.zip"
        skill_zips = ["example-1.2.3-a-skill.zip", "example-1.2.3-b-skill.zip"]
        self.assertEqual(
            [bundle, "example-1.2.3.tar.gz", "example-1.2.3.zip"],
            sorted(path.name for path in first.iterdir()),
        )
        self.assertEqual(
            [*skill_zips, "example-1.2.3.tar.gz", "example-1.2.3.zip"],
            sorted(path.name for path in listed.iterdir()),
        )
        self.assertEqual((first / bundle).read_bytes(), (second / bundle).read_bytes())
        self.assertEqual(
            {"a-skill/SKILL.md", "a-skill/references/notes.md"},
            set(_zip_files(listed / skill_zips[0])),
        )
        # The commit time, at the 2-second resolution ZIP keeps.
        *day, second_of_minute = time.gmtime(timestamp)[:6]
        with zipfile.ZipFile(first / bundle) as archive:
            self.assertEqual(skill_zips, archive.namelist())
            for entry in archive.infolist():
                with self.subTest(entry=entry.filename):
                    self.assertEqual((listed / entry.filename).read_bytes(), archive.read(entry))
                    self.assertEqual((*day, second_of_minute // 2 * 2), entry.date_time)

    def test_publication_core_preserves_exact_asset_and_publication_gates(self) -> None:
        core = self.read_workflow("publish-archives.yml")

        for required in (
            "SHA256SUMS",
            ".spdx.json",
            ".tar.gz",
            ".zip",
            "actions/attest@",
            "actions/upload-artifact@",
            "gh attestation verify",
            '"$rp" gates main-contains',
            '"$rp" gates no-existing-release',
            '"$rp" publish-archives',
        ):
            with self.subTest(required=required):
                self.assertIn(required, core)

    def test_neither_archive_workflow_uses_forbidden_handoff_or_upload_paths(self) -> None:
        workflows = tuple(
            self.read_workflow(name)
            for name in ("release-archive.yml", "publish-archives.yml")
        )

        for workflow in workflows:
            for forbidden in (
                ".release-policy-verified",
                "secrets: inherit",
                "gh release upload",
            ):
                with self.subTest(forbidden=forbidden):
                    self.assertNotIn(forbidden, workflow)



if __name__ == "__main__":
    unittest.main()
