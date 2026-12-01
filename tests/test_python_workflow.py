# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "release-python.yml"


def job_block(workflow: str, name: str) -> str:
    match = re.search(
        rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
        workflow,
    )
    if match is None:
        raise AssertionError(f"job {name!r} is missing")
    return match.group(0)


def publication_shell_code(entry: str) -> str:
    """The trusted publication code: the family entry script and the core it sources.

    `scripts/publish_common.sh` holds the draft, upload, inspection and
    publication sequence both families run; the entry script holds only that
    family's assets. Every assertion below is about the pair.
    """
    return (ROOT / "scripts" / entry).read_text(encoding="utf-8") + (
        ROOT / "scripts" / "publish_common.sh"
    ).read_text(encoding="utf-8")


class PythonWorkflowBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = WORKFLOW.read_text(encoding="utf-8")
        self.publication_script = publication_shell_code("publish_python.sh")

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
        self.assertNotIn("actions/setup-python", candidate)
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
        self.assertIn("python policy/scripts/verify_pypi.py", readback)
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
        self.assertIn('$source_path/RELEASE_NOTES.md', self.publication_script)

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
            "actions/setup-python",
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
        self.assertIn("required_checks.py", checks)
        self.assertIn("REQUIRED_CHECKS: ${{ inputs.required-checks }}", checks)
        self.assertIn('--commit "$GITHUB_SHA"', checks)
        self.assertIn("--wait-seconds 600", checks)
        self.assertIn("actions: read", checks)
        self.assertIn("contents: read", checks)
        for forbidden in ("contents: write", "attestations: write", "id-token: write"):
            self.assertNotIn(forbidden, checks)
        # It never fetches, and so never runs, the consumer's tree.
        self.assertNotIn("path: source", checks)
        for forbidden in ("uv run", "pytest", "python -m build"):
            self.assertNotIn(forbidden, checks)

        # The strict head check runs before the wait; later jobs accept an ancestor.
        head_check = 'gate_main_matches "$GITHUB_SHA" "$GITHUB_REPOSITORY"'
        self.assertIn(head_check, checks)
        self.assertLess(checks.index(head_check), checks.index("required_checks.py"))
        for job in (test, build, candidate, publish):
            self.assertNotIn("gate_main_matches", job)

        self.assertIn("needs: checks", test)
        self.assertNotIn("actions: read", test)
        self.assertNotIn("actions: read", build)
        for job in (test, build, candidate, publish):
            self.assertNotIn("required_checks.py", job)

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
        ):
            self.assertNotIn(forbidden_post_build, build_tail)

        # Candidate executes no consumer code, isolates build outputs on a fresh
        # runner, re-derives release metadata from the clean source checkout,
        # binds raw-id/raw-digest to this workflow run and commit, and checks
        # that only the 2 expected regular files exist before SBOM/manifest steps.
        self.assertIn("needs: build", candidate)
        self.assertIn("test \"$SOURCE_SHA\" = \"$GITHUB_SHA\"", candidate)
        self.assertIn(".workflow_run.id == $run_id", candidate)
        self.assertIn(".workflow_run.head_sha == $source_sha", candidate)
        self.assertIn(".digest == $digest", candidate)
        self.assertIn('test -f "$whl" && test ! -L "$whl"', candidate)
        self.assertIn('test -f "$sdist" && test ! -L "$sdist"', candidate)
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
        self.assertIn("path: candidate", candidate)
        self.assertIn("--directory candidate", candidate)
        self.assertIn("path: candidate", publish)
        self.assertIn("--directory candidate", publish)
        self.assertIn("SOURCE_PATH: ${{ steps.inputs.outputs.source-path }}", publish)
        self.assertIn('$source_path/RELEASE_NOTES.md', self.publication_script)

    def test_attestation_and_release_checks_bind_signer_source_ref_and_assets(self) -> None:
        publish = job_block(self.workflow, "publish")
        policy_code = publish + self.publication_script

        for required in (
            "--source-digest",
            "--source-ref",
            "--signer-workflow",
            "--signer-digest",
            "gate_main_contains",
            "gate_no_existing_release",
            ".immutable == true",
            "gh release verify-asset",
        ):
            self.assertIn(required, policy_code)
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
        self.assertIn('provenance="candidate/$base.intoto.jsonl"', self.publication_script)
        self.assertIn('"$checksums" "$provenance")', self.publication_script)
        self.assertIn('upload_asset "$provenance" application/jsonl', self.publication_script)
        # The candidate inventory, and so SHA256SUMS and the manifest, never list it.
        build = job_block(self.workflow, "build")
        candidate = job_block(self.workflow, "candidate")
        self.assertNotIn("intoto", build)
        self.assertNotIn("intoto", candidate)

    def test_draft_creation_and_cleanup_use_only_the_current_numeric_release_id(self) -> None:
        publication_script = self.publication_script

        self.assertNotIn("gh release create", publication_script)
        self.assertNotIn("gh release upload", publication_script)
        self.assertIn("gh api --method POST", publication_script)
        self.assertIn("release_id=", publication_script)
        self.assertIn(
            "repos/$GITHUB_REPOSITORY/releases/$release_id", publication_script
        )
        self.assertIn(
            'upload_url="https://uploads.github.com/repos/$GITHUB_REPOSITORY/'
            'releases/$release_id/assets"',
            publication_script,
        )
        self.assertNotIn(".upload_url |", publication_script)
        self.assertIn("cleanup_current_draft", publication_script)
        self.assertIn(".id == $release_id", publication_script)
        self.assertIn(".draft == true", publication_script)
        self.assertIn("gh api --method DELETE", publication_script)
        self.assertIn("published=true", publication_script)

    def test_publish_delegates_the_release_state_machine_to_policy_code(self) -> None:
        publish = job_block(self.workflow, "publish")
        script = ROOT / "scripts" / "publish_python.sh"

        self.assertTrue(script.is_file(), "the trusted Python publication script is missing")
        script_text = publication_shell_code("publish_python.sh")
        self.assertIn('bash "$GITHUB_WORKSPACE/policy/scripts/publish_python.sh"', publish)
        self.assertNotIn("cleanup_current_draft()", publish)
        self.assertIn("cleanup_current_draft()", script_text)
        self.assertNotIn("${{", script_text)
        self.assertIn('source_path="$5"', script_text)
        self.assertIn('source_directory="$6"', script_text)
        self.assertIn("SOURCE_DIRECTORY: ${{ needs.candidate.outputs.source-directory }}", publish)
        self.assertIn(
            'gate_main_contains "$expected_commit" "$GITHUB_REPOSITORY" \\\n'
            '            "${{ needs.candidate.outputs.source-directory }}"',
            publish,
        )


if __name__ == "__main__":
    unittest.main()
