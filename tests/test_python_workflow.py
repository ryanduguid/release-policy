# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "release-python.yml"


def step_run_script(job: str, step_name: str) -> str:
    pattern = (
        rf"(?ms)^      - name: {re.escape(step_name)}\n"
        rf".*?^        run: \|\n(.*?)(?=\n      - name: |\n  [a-zA-Z0-9_-]+:\n|\Z)"
    )
    match = re.search(pattern, job)
    if match is None:
        raise AssertionError(f"step {step_name!r} run block is missing")
    return textwrap.dedent(match.group(1)) + "\n"


def job_block(workflow: str, name: str) -> str:
    match = re.search(
        rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
        workflow,
    )
    if match is None:
        raise AssertionError(f"job {name!r} is missing")
    return match.group(0)


class PythonWorkflowBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = WORKFLOW.read_text(encoding="utf-8")

    def test_pypi_handoff_carries_bound_candidate_evidence(self) -> None:
        upload = self.workflow.split("- name: Upload the distribution for a caller-side publish", 1)[1].split("\n  publish:", 1)[0]
        for name in (".whl", ".tar.gz", ".spdx.json", "release-manifest.json", "SHA256SUMS"):
            self.assertIn(name, upload)
        self.assertIn("id: dist", upload)
        for output in ("dist-id", "dist-digest", "policy-sha"):
            self.assertIn(f"value: ${{{{ jobs.candidate.outputs.{output} }}}}", self.workflow)
        guide = (ROOT / "docs/pypi-publishing.md").read_text(encoding="utf-8")
        self.assertIn("artifact-ids: ${{ needs.release.outputs.dist-id }}", guide)
        self.assertIn("release_policy_bin", guide)
        self.assertIn("python-release verify-candidate", guide)
        self.assertNotIn("python_release.py", guide)
        self.assertNotIn("python_release.py", self.workflow)
        build = job_block(self.workflow, "build")
        candidate = job_block(self.workflow, "candidate")
        publish = job_block(self.workflow, "publish")
        self.assertEqual(build.count("unset RELEASE_POLICY_BIN"), 2)
        self.assertNotIn("create-candidate", build)
        self.assertNotIn("verify-candidate", build)
        self.assertNotIn("anchore/sbom-action", build)
        self.assertIn("python-release create-candidate", candidate)
        self.assertIn("python-release verify-candidate", candidate)
        self.assertEqual(candidate.count("unset RELEASE_POLICY_BIN"), 3)
        candidate_step = candidate.split(
            "- name: Write and verify the exact candidate inventory",
            1,
        )[1].split("\n      - name:", 1)[0]
        self.assertIn("unset RELEASE_POLICY_BIN", candidate_step)
        self.assertIn("python-release verify-candidate", publish)
        self.assertNotIn("actions/setup-python", publish)
        self.assertIn("gh attestation verify", guide)
        pypi_permissions = guide.split("\n      pypi:", 1)[1].split("        steps:", 1)[0]
        self.assertIn("attestations: read", pypi_permissions)

    def test_pypi_guide_reads_the_publication_back_without_publishing_authority(self) -> None:
        guide = (ROOT / "docs/pypi-publishing.md").read_text(encoding="utf-8")
        readback = guide.split("\n      pypi-readback:", 1)[1].split("\nThe `required-checks`", 1)[0]
        self.assertIn("needs: [release, pypi]", readback)
        self.assertNotIn("id-token", readback)
        self.assertIn("artifact-ids: ${{ needs.release.outputs.dist-id }}", readback)
        self.assertIn("--require-hashes --only-binary :all:", readback)
        self.assertIn("--requirement policy/requirements-pypi-verify.txt", readback)
        self.assertIn('RELEASE_POLICY="$(release_policy_bin)"', readback)
        self.assertIn('"$RELEASE_POLICY" verify-pypi --project', readback)
        self.assertIn('--commit "$GITHUB_SHA" --workflow release.yml', readback)
        lock = (ROOT / "requirements-pypi-verify.txt").read_text(encoding="utf-8")
        self.assertRegex(lock, r"(?m)^pypi-attestations==\S+ \\\n    --hash=sha256:[0-9a-f]{64}")

    def test_exposes_only_closed_release_inputs_with_root_compatible_defaults(self) -> None:
        self.assertNotIn("version-command", self.workflow)
        self.assertNotIn("bash -c", self.workflow)
        self.assertIn("source-directory:", self.workflow)
        self.assertRegex(
            self.workflow,
            r"(?ms)^      source-directory:\n.*?^        default: \.$",
        )
        self.assertIn("tag-prefix:", self.workflow)
        self.assertRegex(
            self.workflow,
            r'(?ms)^      tag-prefix:\n.*?^        default: ""$',
        )
        self.assertIn("version-parser:", self.workflow)
        self.assertIn("default: pyproject", self.workflow)
        self.assertIn("version-file:", self.workflow)
        self.assertIn("default: pyproject.toml", self.workflow)
        self.assertIn("dry-run:", self.workflow)
        self.assertRegex(
            self.workflow,
            r"(?ms)^      dry-run:\n.*?^        required: false\n"
            r"^        type: boolean\n^        default: false$",
        )

    def test_every_job_a_dry_run_reaches_is_read_only(self) -> None:
        jobs = re.findall(r"(?m)^  ([a-z-]+):$", self.workflow.split("\njobs:\n", 1)[1])
        skipped = []
        for name in jobs:
            body = job_block(self.workflow, name)
            if "    if: ${{ !inputs.dry-run }}\n" in body:
                skipped.append(name)
                continue
            with self.subTest(job=name):
                self.assertRegex(body, r"(?m)^    permissions:\n(?:      [a-z-]+: read\b.*\n)+    \S")
                self.assertNotRegex(body, r"(?m)^    (?:environment|secrets|uses):")
                self.assertNotIn("secrets.", body)
        self.assertEqual(["publish"], skipped)

    def test_dry_run_guide_keeps_the_caller_side_publisher_out(self) -> None:
        guide = (ROOT / "docs" / "python-consumers.md").read_text(encoding="utf-8")
        self.assertIn("if: ${{ needs.release.outputs.dist-id != '' }}", guide)
        self.assertIn("dry-run: ${{ github.event_name == 'workflow_dispatch' }}", guide)
        self.assertIn("including skipped ones", guide)

    def test_dry_run_cannot_reach_publish_dist_upload_or_write_scopes(self) -> None:
        publish = job_block(self.workflow, "publish")
        dry_run = job_block(self.workflow, "dry-run")
        candidate = job_block(self.workflow, "candidate")
        test_job = job_block(self.workflow, "test")
        build = job_block(self.workflow, "build")

        self.assertIn("    if: ${{ !inputs.dry-run }}\n", publish)
        self.assertIn("    if: ${{ inputs.dry-run }}\n", dry_run)
        self.assertIn("    needs: candidate\n", dry_run)
        self.assertRegex(
            dry_run, r"(?m)^    permissions:\n      actions: read # .+\n      contents: read\n    steps:$"
        )
        for forbidden in (
            "contents: write",
            "attestations: write",
            "id-token: write",
            "actions/attest",
            "actions/upload-artifact",
            "publish-python",
            "no-existing-release",
            "git ls-remote",
            "uv run",
            "python -m build",
            "pytest",
            "secrets: inherit",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, dry_run)

        dist_step = candidate.split(
            "- name: Upload the distribution for a caller-side publish", 1
        )[1].split("\n  publish:", 1)[0]
        self.assertIn("if: inputs.upload-dist-artifact && !inputs.dry-run\n", dist_step)
        self.assertNotIn("if: inputs.upload-dist-artifact\n", candidate)

        for name, body in (("test", test_job), ("build", build), ("candidate", candidate)):
            with self.subTest(job=name):
                self.assertIn("DRY_RUN: ${{ inputs.dry-run }}\n", body)
                self.assertIn('if [ "${DRY_RUN:-false}" = "true" ]; then', body)
                self.assertIn('"$rp" gates main-contains "$GITHUB_SHA" "$GITHUB_REPOSITORY" "$source_directory"', body)
                self.assertIn('"$rp" gates clean-tree', body)
                self.assertIn('"$rp" python-release metadata', body)
                self.assertIn('"$rp" gates notes-header "v$version" "$source_directory"', body)
                self.assertIn('"$rp" gates component-identity "$source_directory" "$tag_prefix" "$identity" "distribution identity"', body)
                self.assertIn('"$rp" gates release', body)

        # Each job repeats the gate, so hold the copies together.
        gates = [
            step_run_script(body, "Require a release-ready tag and repository")
            for body in (test_job, build, candidate)
        ]
        self.assertEqual(gates[1], gates[2])
        outputs = gates[1][gates[1].index('  if [ -n "$tag_prefix" ]; then'):gates[1].index("\nelse\n") + 1]
        self.assertEqual(gates[0], gates[1].replace(outputs, ""))
        for step in (
            "Require an immutable policy pin",
            "Bind the candidate artefact to this run and source commit",
        ):
            with self.subTest(step=step):
                self.assertEqual(step_run_script(publish, step), step_run_script(dry_run, step))

        self.assertIn("repos/$GITHUB_REPOSITORY/actions/artifacts/$CANDIDATE_ID", dry_run)
        self.assertIn("artifact-ids: ${{ needs.candidate.outputs.candidate-id }}", dry_run)
        self.assertIn("python-release verify-candidate", dry_run)
        self.assertIn("no tag, attestation or release created", dry_run)

    @unittest.skipUnless(
        sys.platform != "win32" and shutil.which("bash"),
        "POSIX bash is required",
    )
    def test_dry_run_gate_rehearses_main_without_a_tag_and_non_dry_run_requires_one(self) -> None:
        build = job_block(self.workflow, "build")
        script = step_run_script(build, "Require a release-ready tag and repository")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "ws"
            (ws / "policy" / "scripts").mkdir(parents=True)
            source = ws / "source"
            source.mkdir(parents=True)
            calls = root / "calls"
            out_file = root / "output"
            sha = "a" * 40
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
                '  "python-release metadata") printf "demo_pkg\\n1.2.3\\n" ;;\n'
                '  "gates release") echo "refusing non-tag" >&2; exit 1 ;;\n'
                '  "gates main-contains"|"gates clean-tree"|"gates notes-header"|"gates component-identity") exit 0 ;;\n'
                '  *) echo "unexpected: $*" >&2; exit 9 ;;\n'
                'esac\n',
                encoding="utf-8",
            )
            fake_rp.chmod(0o755)
            base_env = {
                **os.environ,
                "FAKE_RP": str(fake_rp),
                "CALLS": str(calls),
                "GITHUB_WORKSPACE": str(ws),
                "GITHUB_OUTPUT": str(out_file),
                "GITHUB_REF_NAME": "main",
                "GITHUB_SHA": sha,
                "GITHUB_REPOSITORY": "owner/repo",
                "SOURCE_DIRECTORY": "packages/demo-pkg",
                "TAG_PREFIX": "demo-pkg",
                "VERSION_FILE": "pyproject.toml",
                "VERSION_PARSER": "pyproject",
            }
            dry = subprocess.run(
                ["bash", "-c", script],
                cwd=source,
                env={**base_env, "DRY_RUN": "true"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(0, dry.returncode, dry.stderr)
            recorded = calls.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                [
                    f"gates main-contains {sha} owner/repo packages/demo-pkg",
                    "gates clean-tree",
                    "python-release metadata --root packages/demo-pkg --version-parser pyproject --version-file pyproject.toml --format lines",
                    "gates notes-header v1.2.3 packages/demo-pkg",
                    "gates component-identity packages/demo-pkg demo-pkg demo-pkg distribution identity",
                ],
                recorded,
            )
            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual("demo-pkg/v1.2.3", outputs["tag"])
            self.assertEqual("demo-pkg-v1.2.3", outputs["artifact-tag"])
            self.assertEqual("demo_pkg", outputs["stem"])
            self.assertEqual("1.2.3", outputs["version"])
            self.assertEqual(sha, outputs["commit"])

            for flag in ("false", "", "TRUE"):
                with self.subTest(dry_run=flag):
                    calls.write_text("", encoding="utf-8")
                    out_file.unlink(missing_ok=True)
                    non_dry = subprocess.run(
                        ["bash", "-c", script],
                        cwd=source,
                        env={**base_env, "DRY_RUN": flag},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(0, non_dry.returncode)
                    self.assertEqual(
                        [f"gates release main {sha} owner/repo pyproject pyproject.toml packages/demo-pkg demo-pkg"],
                        calls.read_text(encoding="utf-8").splitlines(),
                    )

    def test_component_inputs_are_validated_before_package_local_use(self) -> None:
        test = job_block(self.workflow, "test")
        build = job_block(self.workflow, "build")
        candidate = job_block(self.workflow, "candidate")
        publish = job_block(self.workflow, "publish")

        for job in (test, build, publish):
            validation = job.index("Validate the component release inputs")
            first_component_path = job.index("steps.inputs.outputs.source-path")
            self.assertLess(validation, first_component_path)
            self.assertIn(
                'SOURCE_DIRECTORY: ${{ inputs.source-directory }}',
                job,
            )
            self.assertIn('TAG_PREFIX: ${{ inputs.tag-prefix }}', job)
            self.assertIn('$GITHUB_WORKSPACE/policy/scripts/gates.sh', job)

        self.assertLess(
            candidate.index("Validate the component release inputs"),
            candidate.index("steps.inputs.outputs.source-directory"),
        )
        self.assertIn('SOURCE_DIRECTORY: ${{ inputs.source-directory }}', candidate)
        self.assertIn('TAG_PREFIX: ${{ inputs.tag-prefix }}', candidate)
        self.assertIn('$GITHUB_WORKSPACE/policy/scripts/gates.sh', candidate)

        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}",
            test,
        )
        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}",
            build,
        )
        self.assertNotIn(". ../policy/scripts/gates.sh", self.workflow)
        self.assertNotIn("python ../policy/scripts/", self.workflow)

    def test_namespaced_full_tag_never_becomes_a_candidate_filesystem_name(self) -> None:
        build = job_block(self.workflow, "build")
        candidate = job_block(self.workflow, "candidate")
        publish = job_block(self.workflow, "publish")

        self.assertIn(
            "name: raw-python-${{ steps.release.outputs.artifact-tag }}-",
            build,
        )
        self.assertNotIn(
            "name: raw-python-${{ steps.release.outputs.tag }}-",
            build,
        )
        self.assertIn(
            "name: python-${{ steps.release.outputs.artifact-tag }}-",
            candidate,
        )
        self.assertIn(
            "RAW_NAME: raw-python-${{ steps.release.outputs.artifact-tag }}-",
            candidate,
        )
        self.assertIn(
            "CANDIDATE_NAME: python-${{ needs.candidate.outputs.artifact-tag }}-",
            publish,
        )
        self.assertNotIn(
            "name: python-${{ steps.release.outputs.tag }}-",
            candidate,
        )
        self.assertIn("TAG: ${{ steps.release.outputs.tag }}", candidate)
        self.assertIn('--tag "$TAG"', candidate)
        self.assertIn('--source-ref "refs/tags/$tag"', publish)
        self.assertIn("SOURCE_PATH: ${{ steps.inputs.outputs.source-path }}", publish)
        self.assertIn('"$SOURCE_PATH"', publish)

    def test_build_is_read_only_and_publish_is_the_only_authorised_job(self) -> None:
        test = job_block(self.workflow, "test")
        build = job_block(self.workflow, "build")
        candidate = job_block(self.workflow, "candidate")
        publish = job_block(self.workflow, "publish")

        self.assertIn("permissions:\n      contents: read", test)
        self.assertIn("uv run --locked --extra dev --python 3.14 pytest", test)
        for forbidden in ("contents: write", "attestations: write", "id-token: write"):
            self.assertNotIn(forbidden, test)

        self.assertIn("needs: test", build)
        self.assertIn("permissions:\n      contents: read", build)
        for forbidden in ("contents: write", "attestations: write", "id-token: write"):
            self.assertNotIn(forbidden, build)
        # The backend comes hashed from the lock, never from the index at release
        # time, and uv builds nothing before the release build.
        self.assertIn(
            "uv sync --locked --no-install-workspace --no-build --extra dev --python 3.14\n"
            "          uv run --no-sync --python 3.14 python -m build --no-isolation\n",
            build,
        )
        self.assertNotIn("pytest", build)

        self.assertIn("needs: build", candidate)
        self.assertIn("actions: read", candidate)
        self.assertIn("contents: read", candidate)
        for forbidden in (
            "contents: write",
            "attestations: write",
            "id-token: write",
            "uv run",
            "uv sync",
            "python -m build",
            "pytest",
            "astral-sh/setup-uv",
        ):
            self.assertNotIn(forbidden, candidate)

        self.assertIn("needs: candidate", publish)
        for required in (
            "actions: read",
            "attestations: write",
            "contents: write",
            "id-token: write",
        ):
            self.assertIn(required, publish)
        for forbidden in ("uv run", "python -m build", "pytest"):
            self.assertNotIn(forbidden, publish)

        self.assertEqual(
            self.workflow.count("group: release-${{ github.repository }}-${{ github.ref }}"),
            1,
        )
        self.assertRegex(
            self.workflow,
            r"(?m)^concurrency:\n  group: release-\$\{\{ github\.repository \}\}-"
            r"\$\{\{ github\.ref \}\}\n  cancel-in-progress: false$",
        )

    def test_mandatory_checks_gate_is_required_and_scoped_away_from_consumer_code(self) -> None:
        """The gate needs Actions read; no job that runs consumer code may hold it."""
        checks = job_block(self.workflow, "checks")
        test = job_block(self.workflow, "test")
        build = job_block(self.workflow, "build")
        candidate = job_block(self.workflow, "candidate")
        publish = job_block(self.workflow, "publish")

        self.assertRegex(
            self.workflow,
            r"(?ms)^      required-checks:\n.*?^        required: true$",
        )
        native_check = 'gate_required_checks "$GITHUB_SHA" "$GITHUB_REPOSITORY" "$REQUIRED_CHECKS"'
        self.assertIn(native_check, checks)
        self.assertIn("REQUIRED_CHECKS: ${{ inputs.required-checks }}", checks)
        self.assertIn("unset RELEASE_POLICY_BIN", checks)
        self.assertIn("actions: read", checks)
        self.assertIn("contents: read", checks)
        for forbidden in ("contents: write", "attestations: write", "id-token: write"):
            self.assertNotIn(forbidden, checks)
        # It never fetches, and so never runs, the consumer's tree.
        self.assertNotIn("path: source", checks)
        for forbidden in ("uv run", "pytest", "python -m build"):
            self.assertNotIn(forbidden, checks)

        # The strict head check runs before the wait; later jobs accept an ancestor.
        head_check = '"$rp" gates main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY"'
        self.assertIn(head_check, checks)
        self.assertLess(checks.index(head_check), checks.index(native_check))
        for job in (test, build, candidate, publish):
            self.assertNotIn("gates main-matches", job)

        self.assertIn("needs: checks", test)
        self.assertNotIn("actions: read", test)
        self.assertNotIn("actions: read", build)
        for job in (test, build, candidate, publish):
            self.assertNotIn("gate_required_checks", job)

    def test_release_dependencies_never_restore_shared_caches(self) -> None:
        self.assertNotIn("enable-cache: true", self.workflow)
        self.assertEqual(self.workflow.count("enable-cache: false"), 2)

    def test_candidate_is_bound_by_immutable_artifact_id_digest_run_and_source(self) -> None:
        build = job_block(self.workflow, "build")
        candidate = job_block(self.workflow, "candidate")
        publish = job_block(self.workflow, "publish")

        self.assertIn("id: raw", build)
        self.assertIn("raw-digest: ${{ steps.raw.outputs.artifact-digest }}", build)
        self.assertIn("raw-id: ${{ steps.raw.outputs.artifact-id }}", build)
        self.assertIn("overwrite: false", build)

        self.assertIn("repos/$GITHUB_REPOSITORY/actions/artifacts/$RAW_ID", candidate)
        self.assertIn("artifact-ids: ${{ needs.build.outputs.raw-id }}", candidate)
        self.assertIn("path: raw", candidate)
        self.assertIn("skip-decompress: true", candidate)
        self.assertIn("id: candidate", candidate)
        self.assertIn("artifact-id", candidate)
        self.assertIn("artifact-digest", candidate)
        self.assertIn("overwrite: false", candidate)
        self.assertIn("release-manifest.json", candidate)
        self.assertIn("SHA256SUMS", candidate)

        self.assertIn("repos/$GITHUB_REPOSITORY/actions/artifacts/$CANDIDATE_ID", publish)
        self.assertIn(".workflow_run.id == $run_id", publish)
        self.assertIn(".workflow_run.head_sha == $source_sha", publish)
        self.assertIn(".digest == $digest", publish)
        self.assertIn("artifact-ids: ${{ needs.candidate.outputs.candidate-id }}", publish)
        self.assertIn("verify-candidate", publish)

    def test_build_env_and_cache_poisoning_cannot_reach_candidate_tooling(self) -> None:
        """Consumer build code can write GITHUB_ENV/GITHUB_PATH/RUNNER_TEMP, so
        trusted release-policy candidate creation and SBOM generation must run in
        a separate fresh-runner job with zero consumer code execution."""
        build = job_block(self.workflow, "build")
        candidate = job_block(self.workflow, "candidate")
        publish = job_block(self.workflow, "publish")

        build_tail = build.split("- name: Build wheel and source distribution", 1)[1]
        for forbidden_post_build in (
            "gates.sh",
            "release_policy_bin",
            "python-release",
            "anchore/sbom-action",
            "twine",
            "check-wheel-contents",
            "requirements-python-check.txt",
        ):
            self.assertNotIn(forbidden_post_build, build_tail)

        # Candidate executes no consumer code, isolates build outputs on a fresh
        # runner, re-derives release metadata from the clean source checkout,
        # binds raw-id/raw-digest to this workflow run and commit, and validates
        # raw archive digest + members before extracting candidate files.
        self.assertIn("needs: build", candidate)
        self.assertIn('test "$SOURCE_SHA" = "$GITHUB_SHA"', candidate)
        self.assertIn(".workflow_run.id == $run_id", candidate)
        self.assertIn(".workflow_run.head_sha == $source_sha", candidate)
        self.assertIn(".digest == $digest", candidate)
        self.assertIn("skip-decompress: true", candidate)
        self.assertIn("sha256sum --check --strict -", candidate)
        self.assertIn('unzip -Z1 "$zip_file"', candidate)
        for job in (build, candidate):
            self.assertIn('test -f "$whl"\n', job)
            self.assertIn('test ! -L "$whl"\n', job)
            self.assertIn('test -f "$sdist"\n', job)
            self.assertIn('test ! -L "$sdist"\n', job)
            self.assertNotIn('test -f "$whl" &&', job)
            self.assertNotIn('test -f "$sdist" &&', job)
        self.assertNotIn('test "$whl" != "$sdist"', candidate)
        self.assertIn('test "${#entries[@]}" -eq 2', candidate)
        self.assertLess(
            candidate.index("- name: Require only the exact built wheel and source distribution"),
            candidate.index("- name: Generate SPDX SBOM for the wheel"),
        )
        self.assertLess(
            candidate.index("- name: Generate SPDX SBOM for the wheel"),
            candidate.index("- name: Write and verify the exact candidate inventory"),
        )
        self.assertNotIn("needs.build.outputs.stem", candidate)
        self.assertNotIn("needs.build.outputs.version", candidate)
        self.assertNotIn("needs.build.outputs.tag", candidate)
        self.assertNotIn("needs.build.outputs.commit", candidate)
        self.assertNotIn("needs.build.outputs", publish)

    @unittest.skipUnless(
        sys.platform != "win32" and shutil.which("bash") and shutil.which("jq"),
        "POSIX bash and jq are required",
    )
    def test_raw_binding_jq_predicate_rejects_mismatched_artefact_metadata(self) -> None:
        candidate = job_block(self.workflow, "candidate")
        bind_script = step_run_script(
            candidate, "Bind the raw distribution artefact to this run and source commit"
        )
        expr_match = re.search(r"'(\.id == .*?)'", bind_script, re.S)
        self.assertIsNotNone(expr_match)
        assert expr_match is not None
        jq_expr = expr_match.group(1)
        valid_digest = "a" * 64
        valid_sha = "b" * 40
        valid_payload = {
            "id": 12345,
            "name": "raw-python-pkg-v1.0.0-999-1",
            "expired": False,
            "digest": f"sha256:{valid_digest}",
            "workflow_run": {"id": 999, "head_sha": valid_sha},
        }

        def eval_jq(payload: dict[str, object]) -> int:
            proc = subprocess.run(
                [
                    "jq",
                    "-e",
                    "--argjson",
                    "artifact_id",
                    "12345",
                    "--arg",
                    "name",
                    "raw-python-pkg-v1.0.0-999-1",
                    "--arg",
                    "digest",
                    f"sha256:{valid_digest}",
                    "--argjson",
                    "run_id",
                    "999",
                    "--arg",
                    "source_sha",
                    valid_sha,
                    jq_expr,
                ],
                input=json.dumps(payload),
                text=True,
                capture_output=True,
                check=False,
            )
            return proc.returncode

        self.assertEqual(eval_jq(valid_payload), 0)
        for bad_patch in (
            {"id": 99999},
            {"name": "raw-python-other-v1.0.0-999-1"},
            {"expired": True},
            {"digest": f"sha256:{'c' * 64}"},
            {"workflow_run": {"id": 1000, "head_sha": valid_sha}},
            {"workflow_run": {"id": 999, "head_sha": "d" * 40}},
        ):
            with self.subTest(bad_patch=bad_patch):
                mutated = dict(valid_payload)
                mutated.update(bad_patch)
                self.assertNotEqual(eval_jq(mutated), 0)

    @unittest.skipUnless(
        sys.platform != "win32"
        and shutil.which("bash")
        and shutil.which("unzip")
        and shutil.which("sha256sum"),
        "POSIX bash, unzip and sha256sum are required",
    )
    def test_pre_sbom_distribution_guards_reject_missing_symlink_dir_and_traversal(self) -> None:
        build_script = step_run_script(
            job_block(self.workflow, "build"),
            "Verify only expected wheel and source distribution were built",
        )
        cand_script = step_run_script(
            job_block(self.workflow, "candidate"),
            "Require only the exact built wheel and source distribution",
        )
        whl_name = "pkg-1.0.0-py3-none-any.whl"
        sdist_name = "pkg-1.0.0.tar.gz"
        base_env = {"STEM": "pkg", "VERSION": "1.0.0"}

        def run_bash(script: str, cwd: Path, extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["bash", "-c", script],
                cwd=cwd,
                env={**os.environ, **base_env, **extra_env},
                text=True,
                capture_output=True,
                check=False,
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for case in ("valid", "missing_sdist", "dir_entry", "symlink_entry", "extra_file"):
                case_dir = root / f"build-{case}" / "dist"
                case_dir.mkdir(parents=True)
                (case_dir / whl_name).write_bytes(b"wheel")
                if case == "valid":
                    (case_dir / sdist_name).write_bytes(b"sdist")
                elif case == "missing_sdist":
                    (case_dir / "unrelated.txt").write_bytes(b"decoy")
                elif case == "dir_entry":
                    (case_dir / sdist_name).mkdir()
                elif case == "symlink_entry":
                    (case_dir / "target.txt").write_bytes(b"target")
                    (case_dir / sdist_name).symlink_to(case_dir / "target.txt")
                elif case == "extra_file":
                    (case_dir / sdist_name).write_bytes(b"sdist")
                    (case_dir / "extra.txt").write_bytes(b"extra")
                res = run_bash(build_script, case_dir.parent, {})
                if case == "valid":
                    self.assertEqual(res.returncode, 0, res.stderr)
                else:
                    self.assertNotEqual(res.returncode, 0, f"expected failure for {case}")

        def build_zip(path: Path, entries: list[tuple[str, bytes, int]]) -> str:
            with zipfile.ZipFile(path, "w") as zf:
                for name, data, mode in entries:
                    info = zipfile.ZipInfo(name)
                    if mode:
                        info.external_attr = (mode & 0xFFFF) << 16
                    zf.writestr(info, data)
            return hashlib.sha256(path.read_bytes()).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for case in (
                "valid",
                "digest_mismatch",
                "missing_sdist_decoy",
                "dir_member",
                "symlink_member",
                "traversal_member",
                "extra_member",
            ):
                work = root / f"cand-{case}"
                (work / "raw").mkdir(parents=True)
                zip_path = work / "raw" / "raw-python-pkg-v1.0.0-1-1.zip"
                if case in ("valid", "digest_mismatch"):
                    entries = [(whl_name, b"w", 0o100644), (sdist_name, b"s", 0o100644)]
                elif case == "missing_sdist_decoy":
                    entries = [(whl_name, b"w", 0o100644), ("unrelated.txt", b"d", 0o100644)]
                elif case == "dir_member":
                    entries = [(whl_name, b"w", 0o100644), (f"{sdist_name}/", b"", 0o040755)]
                elif case == "symlink_member":
                    entries = [(whl_name, b"w", 0o100644), (sdist_name, b"/etc/passwd", stat.S_IFLNK | 0o777)]
                elif case == "traversal_member":
                    entries = [(whl_name, b"w", 0o100644), (sdist_name, b"s", 0o100644), ("../escaped.txt", b"x", 0o100644)]
                else:
                    entries = [(whl_name, b"w", 0o100644), (sdist_name, b"s", 0o100644), ("extra.txt", b"x", 0o100644)]
                digest = build_zip(zip_path, entries)
                if case == "digest_mismatch":
                    digest = ("0" if digest[0] != "0" else "1") + digest[1:]
                res = run_bash(cand_script, work, {"RAW_DIGEST": digest})
                if case == "valid":
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertEqual(sorted(p.name for p in (work / "candidate").iterdir()), [whl_name, sdist_name])
                else:
                    self.assertNotEqual(res.returncode, 0, f"expected failure for {case}")
                    self.assertFalse((work / "candidate").exists(), f"candidate leaked on {case}")
                    self.assertFalse((root / "escaped.txt").exists())

    def test_consumer_policy_and_candidate_use_isolated_sibling_directories(self) -> None:
        test = job_block(self.workflow, "test")
        build = job_block(self.workflow, "build")
        candidate = job_block(self.workflow, "candidate")
        publish = job_block(self.workflow, "publish")

        for job in (test, build, candidate, publish):
            self.assertIn("path: source", job)
            self.assertIn("path: policy", job)
            self.assertNotIn("path: .release-policy", job)
        self.assertNotIn(".release-policy/", self.workflow)
        self.assertIn("working-directory: source", test)
        self.assertIn("working-directory: source", build)
        self.assertIn("working-directory: source", candidate)
        self.assertIn("path: raw", candidate)
        self.assertIn("--directory candidate", candidate)
        self.assertIn("path: candidate", publish)
        self.assertIn("--directory candidate", publish)
        self.assertIn("SOURCE_PATH: ${{ steps.inputs.outputs.source-path }}", publish)
        self.assertIn('"$SOURCE_PATH"', publish)

    def test_attestation_and_release_checks_bind_signer_source_ref_and_assets(self) -> None:
        publish = job_block(self.workflow, "publish")

        for required in (
            "--source-digest",
            "--source-ref",
            "--signer-workflow",
            "--signer-digest",
            '"$rp" gates main-contains',
            '"$rp" gates no-existing-release',
            '"$rp" publish-python',
        ):
            self.assertIn(required, publish)
        self.assertIn(
            'signer="ryanduguid/release-policy/.github/workflows/release-python.yml"',
            publish,
        )

    def test_provenance_bundle_is_verified_and_published_outside_the_checksums(self) -> None:
        publish = job_block(self.workflow, "publish")
        attest = publish.index("- name: Attest exact release asset provenance")
        write = publish.index("- name: Write the provenance bundle as a release asset")
        verify = publish.index("- name: Verify signer, source, ref and SBOM attestations")
        release = publish.index("- name: Create, inspect and publish the immutable release")
        self.assertLess(attest, write)
        self.assertLess(write, verify)
        self.assertLess(verify, release)
        self.assertIn("id: provenance", publish[attest:write])
        bundle_step = publish[write:verify]
        self.assertIn("BUNDLE_PATH: ${{ steps.provenance.outputs.bundle-path }}", bundle_step)
        self.assertIn(
            'bundle="candidate/${{ needs.candidate.outputs.stem }}-'
            '${{ needs.candidate.outputs.version }}.intoto.jsonl"',
            bundle_step,
        )
        self.assertIn("jq -se 'length == 1'", bundle_step)
        self.assertIn('--bundle "$base.intoto.jsonl"', publish[verify:release])
        # The candidate inventory, and so SHA256SUMS and the manifest, never list it.
        build = job_block(self.workflow, "build")
        candidate = job_block(self.workflow, "candidate")
        self.assertNotIn("intoto", build)
        self.assertNotIn("intoto", candidate)

    def test_publish_delegates_the_release_state_machine_to_policy_code(self) -> None:
        publish = job_block(self.workflow, "publish")

        self.assertIn("unset RELEASE_POLICY_BIN", publish)
        self.assertIn('. "$GITHUB_WORKSPACE/policy/scripts/gates.sh"', publish)
        self.assertIn('rp="$(release_policy_bin)"', publish)
        self.assertIn('"$rp" publish-python', publish)
        self.assertNotIn("publish_python.sh", self.workflow)
        self.assertNotIn("publish_common.sh", self.workflow)
        self.assertNotIn("cleanup_current_draft()", publish)
        self.assertIn("SOURCE_DIRECTORY: ${{ needs.candidate.outputs.source-directory }}", publish)
        self.assertIn(
            '"$rp" gates main-contains "$expected_commit" "$GITHUB_REPOSITORY" \\\n'
            '            "${{ needs.candidate.outputs.source-directory }}"',
            publish,
        )

    def test_supply_chain_audit_and_wheel_inspection_gates(self) -> None:
        test = job_block(self.workflow, "test")
        build = job_block(self.workflow, "build")
        candidate = job_block(self.workflow, "candidate")

        # Consumer and checker lockfiles are audited BEFORE installing/running consumer tests,
        # resolving the effective workspace uv.lock via --resolve-uv-lock.
        self.assertLess(
            test.index("Install the pinned OSV-Scanner"),
            test.index("Audit consumer and checker Python dependencies"),
        )
        self.assertLess(
            test.index("Audit consumer and checker Python dependencies"),
            test.index("Run the locked test suite"),
        )
        self.assertIn("install_osv_scanner.sh", test)
        self.assertIn("unset RELEASE_POLICY_BIN", test)
        self.assertIn('. "$GITHUB_WORKSPACE/policy/scripts/gates.sh"', test)
        self.assertIn('"$rp" audit-python-deps', test)
        self.assertNotIn("audit_python_deps.sh", self.workflow)
        self.assertIn("--resolve-uv-lock", test)
        self.assertIn("policy/requirements-python-check.txt", test)

        # Twine strict and check-wheel-contents --no-config run on the fresh
        # candidate runner (never in the untrusted build job), after raw
        # artefact validation and before SBOM generation.
        for forbidden_in_build in ("twine", "check-wheel-contents", "requirements-python-check.txt"):
            self.assertNotIn(forbidden_in_build, build)
        self.assertLess(
            candidate.index("Require only the exact built wheel and source distribution"),
            candidate.index("Check wheel and source distribution metadata and contents"),
        )
        self.assertLess(
            candidate.index("Check wheel and source distribution metadata and contents"),
            candidate.index("Generate SPDX SBOM for the wheel"),
        )
        self.assertIn("--require-hashes --only-binary :all:", candidate)
        self.assertIn("policy/requirements-python-check.txt", candidate)
        self.assertIn('twine" check --strict "$whl" "$sdist"', candidate)
        self.assertIn('check-wheel-contents" --no-config "$whl"', candidate)

        # CI python-audit job is read-only and wired into ci-gates.
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        python_audit = job_block(ci, "python-audit")
        self.assertIn("permissions:\n      contents: read", python_audit)
        self.assertNotIn("write", python_audit.split("steps:", 1)[0])
        self.assertIn("install_osv_scanner.sh", python_audit)
        self.assertIn("unset RELEASE_POLICY_BIN", python_audit)
        self.assertIn(". scripts/gates.sh", python_audit)
        self.assertIn('"$rp" audit-python-deps', python_audit)
        self.assertNotIn("audit_python_deps.sh", ci)
        self.assertIn("fixtures/demo-pkg/uv.lock", python_audit)
        self.assertIn("fixtures/demo-workspace/uv.lock", python_audit)
        ci_gates = job_block(ci, "ci-gates")
        self.assertIn("python-audit", ci_gates)


if __name__ == "__main__":
    unittest.main()
