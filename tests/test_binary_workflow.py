# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Contract of the Rust binary release family: release-binary.yml and its publisher.

The workflow is the trust boundary: consumer code runs only in read-only build
jobs and fetched third-party tools only in the read-only admit job. The one
privileged job admits the build archives again as untrusted input, checks the
admit job's hand-off against its own and never runs Cargo or those tools. It
publishes a fixed asset set under one signer identity.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess  # nosec B404: runs this file's own entry point and workflow shell steps
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.test_audit_python_deps import _find_bash  # noqa: E402
from tests.test_skill_workflows import YamlContractAssertions  # noqa: E402

WORKFLOWS = ROOT / ".github" / "workflows"
LINUX = "x86_64-unknown-linux-musl"
WINDOWS = "x86_64-pc-windows-msvc"
# Each target, the runner that builds it natively, its label in step names,
# archive suffix and handoff role prefix.
TARGETS = (
    (LINUX, "ubuntu-24.04", "Linux"),
    ("aarch64-unknown-linux-musl", "ubuntu-24.04-arm", "Linux arm64"),
    ("x86_64-apple-darwin", "macos-15-intel", "macOS x86_64"),
    ("aarch64-apple-darwin", "macos-15", "macOS arm64"),
    (WINDOWS, "windows-2025", "Windows"),
    ("aarch64-pc-windows-msvc", "windows-11-arm", "Windows arm64"),
)
TARGET_TRIPLES = tuple(target for target, _, _ in TARGETS)
TARGET_SPECS = (
    (LINUX, "linux", ".tar.gz"),
    ("aarch64-unknown-linux-musl", "linux-arm64", ".tar.gz"),
    ("x86_64-apple-darwin", "macos", ".tar.gz"),
    ("aarch64-apple-darwin", "macos-arm64", ".tar.gz"),
    (WINDOWS, "windows", ".zip"),
    ("aarch64-pc-windows-msvc", "windows-arm64", ".zip"),
)
HANDOFF = {
    "source-zip": ".zip",
    "source-tar": ".tar.gz",
    **{f"{role}-archive": f"-{triple}{suffix}" for triple, role, suffix in TARGET_SPECS},
    "source-sbom": ".spdx.json",
    **{f"{role}-sbom": f"-{triple}.spdx.json" for triple, role, suffix in TARGET_SPECS},
}
RUSTSEC_AUDIT = ROOT / "src" / "audit" / "rustsec.rs"
CANARY_AUDIT = ROOT / "src" / "audit" / "canaries.rs"
CARGO_AUDIT = "0.23.0"
INPUTS = ("artifact-stem", "crate-registry", "upload-crate", "binary", "data-files",
          "extra-assets-artifact", "extra-assets", "source-directory", "tag-prefix",
          "required-checks", "dry-run")
ENVIRONMENT_STEP = "Require a protected crates-io environment for a crate upload"
# The fixed assets `binary-release assets` lists for stem tool at 1.2.3.
FIXED_ASSETS = tuple(f"tool-1.2.3{suffix}" for suffix in HANDOFF.values())
EXTRA_STEPS = (
    "Download the caller's extra release assets",
    "Validate and stage the caller's extra release assets",
    "Write and verify the exact release asset inventory",
    "Attest release asset provenance",
    "Verify provenance and SBOM attestations before publication",
)


class BinaryReleaseWorkflowTests(YamlContractAssertions, unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = (WORKFLOWS / "release-binary.yml").read_text(encoding="utf-8")

    def job(self, name: str) -> str:
        return self.mapping_block(self.mapping_block(self.workflow, "jobs", indent=0), name, indent=2)

    def step(self, job: str, name: str) -> str:
        marker = f"      - name: {name}\n"
        self.assertEqual(1, job.count(marker), f"step is missing or repeated: {name}")
        start = job.index(marker)
        end = job.find("\n      - name:", start + len(marker))
        return job[start:] if end < 0 else job[start:end]

    def test_closed_interface_and_jobs(self) -> None:
        self.assertEqual(("name", "on", "permissions", "jobs"), self.mapping_keys(self.workflow, indent=0))
        trigger = self.mapping_block(self.workflow, "on", indent=0)
        self.assertEqual(("workflow_call",), self.mapping_keys(trigger, indent=2))
        call = self.mapping_block(trigger, "workflow_call", indent=2)
        self.assertEqual(("inputs",), self.mapping_keys(call, indent=4))
        inputs = self.mapping_block(call, "inputs", indent=4)
        self.assertEqual(INPUTS, self.mapping_keys(inputs, indent=6))
        self.assertEqual("true", self.mapping_value(
            self.mapping_block(inputs, "required-checks", indent=6), "required", indent=8))
        registry = self.mapping_block(inputs, "crate-registry", indent=6)
        self.assertEqual("false", self.mapping_value(registry, "required", indent=8))
        self.assertEqual("string", self.mapping_value(registry, "type", indent=8))
        self.assertEqual("none", self.mapping_value(registry, "default", indent=8))
        for name in ("dry-run", "upload-crate"):
            with self.subTest(input=name):
                switch = self.mapping_block(inputs, name, indent=6)
                self.assertEqual("false", self.mapping_value(switch, "required", indent=8))
                self.assertEqual("boolean", self.mapping_value(switch, "type", indent=8))
                self.assertEqual("false", self.mapping_value(switch, "default", indent=8))
        self.assertEqual({"contents": "read"}, self.permission_map(self.workflow, indent=0))
        jobs = self.mapping_block(self.workflow, "jobs", indent=0)
        self.assertEqual(("checks", "build", "admit", "publish", "crate-publish", "dry-run"),
                         self.mapping_keys(jobs, indent=2))
        for forbidden in ("secrets:", "secrets.", "pull_request_target", "continue-on-error"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.workflow)

    def test_each_job_holds_only_its_own_scopes(self) -> None:
        self.assertEqual({"contents": "read", "actions": "read"},
                         self.permission_map(self.job("checks"), indent=4))
        self.assertEqual({"contents": "read"}, self.permission_map(self.job("build"), indent=4))
        self.assertEqual({"contents": "read"}, self.permission_map(self.job("admit"), indent=4))
        self.assertEqual({"attestations": "write", "contents": "write", "id-token": "write"},
                         self.permission_map(self.job("publish"), indent=4))
        self.assertEqual({"attestations": "write", "contents": "read", "id-token": "write"},
                         self.permission_map(self.job("dry-run"), indent=4))
        self.assertEqual({"contents": "read", "id-token": "write"},
                         self.permission_map(self.job("crate-publish"), indent=4))
        self.assertEqual("${{ !inputs.dry-run }}", self.mapping_value(self.job("publish"), "if", indent=4))
        self.assertEqual("${{ inputs.dry-run }}", self.mapping_value(self.job("dry-run"), "if", indent=4))
        self.assertEqual("checks", self.mapping_value(self.job("build"), "needs", indent=4))
        for name, needs in (("admit", "[checks, build]"), ("publish", "[checks, build, admit]"),
                            ("dry-run", "[checks, build, admit]")):
            with self.subTest(job=name):
                job = self.job(name)
                self.assertEqual(needs, job.split("    needs: ", 1)[1].split("\n")[0])
                self.assertEqual("ubuntu-24.04", self.mapping_value(job, "runs-on", indent=4))
                self.assertEqual("20", self.mapping_value(job, "timeout-minutes", indent=4))
        self.assertNotIn("concurrency:", self.job("admit"))

    def test_binary_consumers_documents_exact_job_and_caller_permissions(self) -> None:
        guide = (ROOT / "docs" / "binary-consumers.md").read_text(encoding="utf-8")
        section = guide.split("## Permissions by mode and job\n", 1)[1].split("\n## ", 1)[0]
        caller_part, job_part = section.split("Per-job grants inside `release-binary.yml`:", 1)
        rank = {"read": 1, "write": 2}

        def union(names: tuple[str, ...]) -> dict[str, str]:
            merged: dict[str, str] = {}
            for job_name in names:
                for scope, level in self.permission_map(self.job(job_name), indent=4).items():
                    if scope not in merged or rank[level] > rank[merged[scope]]:
                        merged[scope] = level
            return merged

        # GitHub checks the caller's grant against every job, skipped or not, so a
        # dry-run caller grants the release scopes too.
        jobs = self.mapping_block(self.workflow, "jobs", indent=0)
        caller = union(self.mapping_keys(jobs, indent=2))
        dry_run_jobs = union(("checks", "build", "admit", "dry-run"))
        caller_rows = re.findall(
            r"^\| `([a-z-]+)` \| `(read|write)` \| `(read|write)` \|", caller_part, re.M
        )
        self.assertEqual(caller, {scope: grant for scope, grant, _ in caller_rows})
        self.assertEqual(dry_run_jobs, {scope: held for scope, _, held in caller_rows})
        dry_snippet = re.search(r"(?m)^    name: Release dry run\n((?:    .*\n)+)", caller_part)
        self.assertIsNotNone(dry_snippet)
        assert dry_snippet is not None
        dry_yaml = re.sub(r"(?m)^    ", "", dry_snippet.group(0))
        dry_jobs = self.mapping_block(dry_yaml, "jobs", indent=0)
        dry_job = self.mapping_block(dry_jobs, "dry-run", indent=2)
        self.assertEqual(caller, self.permission_map(dry_job, indent=4))
        job_rows = re.findall(r"^\| `([a-z-]+)` \| [^|]+ \| ([^|]+) \| [^|]+ \|$", job_part, re.M)
        self.assertEqual(self.mapping_keys(jobs, indent=2), tuple(name for name, _ in job_rows))
        for job_name, grants in job_rows:
            with self.subTest(job=job_name):
                parsed = dict(re.findall(r"`([a-z-]+): (read|write)`", grants))
                self.assertEqual(self.permission_map(self.job(job_name), indent=4), parsed)

    def test_consumer_checks_gate_matches_the_archive_family(self) -> None:
        archive = (WORKFLOWS / "release-archive.yml").read_text(encoding="utf-8")
        archive_jobs = self.mapping_block(archive, "jobs", indent=0)
        checks = self.job("checks")
        # Only the binary family uploads a crate, so only it checks that environment.
        upload_only = self.step(checks, ENVIRONMENT_STEP) + "\n"
        self.assertEqual(self.mapping_block(archive_jobs, "checks", indent=2),
                         checks.replace(upload_only, ""))

    def test_without_upload_crate_nothing_new_runs(self) -> None:
        self.assertIn("        if: ${{ inputs.upload-crate }}\n",
                      self.step(self.job("checks"), ENVIRONMENT_STEP))
        self.assertIn("        if: ${{ inputs.upload-crate && matrix.target == 'x86_64-unknown-linux-musl' }}\n",
                      self.step(self.job("build"), "Package the crate and report its digest"))
        upload = self.job("crate-publish")
        self.assertEqual("${{ inputs.upload-crate && !inputs.dry-run }}",
                         self.mapping_value(upload, "if", indent=4))
        self.assertEqual("publish", self.mapping_value(upload, "needs", indent=4))
        # Those 3 conditions are the only readers, and no job waits for the upload.
        self.assertEqual(3, self.workflow.count("inputs.upload-crate"))
        self.assertEqual(1, self.workflow.count("crate-publish"))

    def test_only_a_protected_environment_allows_a_crate_upload(self) -> None:
        if shutil.which("jq") is None:
            self.skipTest("jq required")
        root, env = self.extra_workspace()
        (root / "bin" / "gh").write_text(
            '#!/usr/bin/env bash\n[ "$*" = "api repos/owner/tool/environments/crates-io" ] || exit 9\n'
            'printf "%s" "$SETTINGS"\n[ "$SETTINGS" != missing ]\n', encoding="utf-8")
        reviewers = {"type": "required_reviewers", "reviewers": [{"type": "User"}]}
        safe = {"can_admins_bypass": False, "protection_rules": [{"type": "branch_policy"}, reviewers]}
        unprotected = "must have a required reviewer and refuse administrator bypass"
        for label, registry, settings, refusal in (
            ("protected", "crates-io", safe, None),
            ("no crates.io manifest", "none", safe, "upload-crate needs crate-registry: crates-io"),
            ("missing", "crates-io", "missing", "could not read the crates-io environment"),
            ("no rules", "crates-io", {**safe, "protection_rules": []}, unprotected),
            ("no reviewer rule", "crates-io",
             {**safe, "protection_rules": [{"type": "branch_policy"}]}, unprotected),
            ("no reviewer", "crates-io",
             {**safe, "protection_rules": [{**reviewers, "reviewers": []}]}, unprotected),
            ("administrator bypass", "crates-io", {**safe, "can_admins_bypass": True}, unprotected),
            ("bypass not reported", "crates-io", {"protection_rules": [reviewers]}, unprotected),
        ):
            with self.subTest(label):
                result = self.run_step("checks", ENVIRONMENT_STEP, {
                    **env, "CRATE_REGISTRY": registry,
                    "SETTINGS": settings if isinstance(settings, str) else json.dumps(settings)}, root)
                self.assertEqual(refusal is None, result.returncode == 0, result.stderr)
                self.assertIn(refusal or "", result.stderr)

    def test_the_crate_is_packaged_the_same_way_before_and_after_approval(self) -> None:
        root, env = self.extra_workspace()
        consumer, temp = root / "consumer", root / "temp"
        for name, body in (
            ("rp", 'case "$1 $2" in\n'
                   '"binary-release cargo-package") echo tool ;;\n'
                   '"binary-release toolchain") echo 1.100.1 ;;\n'
                   '*) exit 9 ;;\nesac\n'),
            ("rustup", 'echo "rustup $*" >> "$CALLS"\n'),
            ("cargo", 'echo "${PWD##*/}: cargo $*" >> "$CALLS"\nmkdir -p "$RUNNER_TEMP/crate/package"\n'
                      'printf crate > "$RUNNER_TEMP/crate/package/tool-1.2.3.crate"\n'),
        ):
            (root / "bin" / name).write_text(f"#!/usr/bin/env bash\n{body}", encoding="utf-8")
            (root / "bin" / name).chmod(0o755)
        env |= {"CALLS": (root / "calls").as_posix(), "GITHUB_SHA": "a" * 40, "BINARY": "tool",
                "GITHUB_STEP_SUMMARY": (root / "summary").as_posix(), "PACKAGE": "tool",
                "CRATE_REGISTRY": "crates-io", "CHANNEL": "1.100.1"}
        for job, name, cwd in (
            ("build", "Package the crate and report its digest", consumer),
            ("crate-publish", "Package the crate again and report its digest", temp),
            ("crate-publish", "Upload the crate", temp),
        ):
            result = self.run_step(job, name, env, cwd)
            self.assertEqual(0, result.returncode, result.stderr)
        target = f"--target-dir {env['RUNNER_TEMP']}/crate"
        manifest = f"--manifest-path {env['SOURCE_PATH']}/Cargo.toml --package tool {target}"
        # The upload job builds nothing and starts Cargo outside the consumer
        # tree, whose configuration could name a program to run.
        self.assertEqual([
            "rustup toolchain install",
            f"consumer: cargo package --locked --package tool {target}",
            "rustup toolchain install 1.100.1 --profile minimal",
            f"temp: cargo +1.100.1 package --locked --no-verify {manifest}",
            f"temp: cargo +1.100.1 publish --locked --no-verify --registry crates-io {manifest}",
        ], (root / "calls").read_text(encoding="utf-8").splitlines())
        digest = hashlib.sha256(b"crate").hexdigest()
        self.assertEqual(
            [f"Crate tool 1.2.3 from commit {'a' * 40} has SHA-256 {digest}."] * 2,
            (root / "summary").read_text(encoding="utf-8").splitlines())
        self.assertEqual(f"channel=1.100.1\ndigest={digest}\n",
                         (root / "output").read_text(encoding="utf-8"))

    def test_a_crate_already_live_is_not_uploaded_again(self) -> None:
        root, env = self.extra_workspace()
        (root / "bin" / "rp").write_text(
            '#!/usr/bin/env bash\n'
            f'[ "$*" = "verify-crate --name tool --version 1.2.3 --sha256 {"c" * 64}" ] || exit 9\n'
            'exit "$VERIFY"\n', encoding="utf-8")
        for code, live in (("0", "true"), ("1", "false")):
            with self.subTest(live=live):
                (root / "output").unlink(missing_ok=True)
                crate = {**env, "PACKAGE": "tool", "DIGEST": "c" * 64, "VERIFY": code}
                look = self.run_step("crate-publish", "Look for this exact crate on crates.io", crate, root)
                self.assertEqual(0, look.returncode, look.stderr)
                self.assertEqual(f"live={live}\n", (root / "output").read_text(encoding="utf-8"))
                # The last step has no condition, so it decides the result either way.
                require = self.run_step(
                    "crate-publish", "Require crates.io to list this exact crate", crate, root)
                self.assertEqual(int(code), require.returncode, require.stderr)

    def test_the_crates_io_token_reaches_only_the_upload(self) -> None:
        upload = self.job("crate-publish")
        self.assertEqual("crates-io", self.mapping_value(upload, "environment", indent=4))
        self.assertEqual("ubuntu-24.04", self.mapping_value(upload, "runs-on", indent=4))
        self.assertEqual("upload the ${{ github.ref_name }} crate to crates.io",
                         self.mapping_value(upload, "name", indent=4))
        unless_live = "        if: ${{ steps.live.outputs.live != 'true' }}\n"
        token = self.step(upload, "Get a temporary crates.io token")
        self.assertIn(unless_live, token)
        self.assertRegex(token, r"uses: rust-lang/crates-io-auth-action@[0-9a-f]{40} # v1\.\d+\.\d+\n")
        publish = self.step(upload, "Upload the crate")
        self.assertIn(unless_live, publish)
        self.assertIn("CARGO_REGISTRY_TOKEN: ${{ steps.auth.outputs.token }}\n", publish)
        self.assertEqual(1, self.workflow.count("steps.auth.outputs.token"))
        # Inside the source tree, its Cargo configuration could name a program to run.
        for step in (self.step(upload, "Package the crate again and report its digest"), publish):
            self.assertIn("working-directory: ${{ runner.temp }}\n", step)
        # The first digest must come from source that no test has run in.
        self.assert_in_order(self.job("build"), "Package the crate and report its digest",
                             "Test, build, package and check the executables")
        self.assertEqual(2, upload.count("        if: "))
        self.assertEqual({"actions/checkout", "rust-lang/crates-io-auth-action"},
                         set(re.findall(r"uses: ([^@\s]+)@", upload)))
        self.assert_in_order(
            upload,
            "Package the crate again and report its digest",
            "Look for this exact crate on crates.io",
            "Get a temporary crates.io token",
            "Upload the crate",
            "Require crates.io to list this exact crate",
        )
        # The same source, policy pin and manifest checks as the admit job's.
        for name in ("Check out the tagged consumer source",
                     "Check out release-policy at the calling pin",
                     "Require an immutable policy pin",
                     "Validate the component release inputs",
                     "Read the release version, binary and package"):
            with self.subTest(step=name):
                self.assertEqual(self.step_body(self.job("admit"), name), self.step_body(upload, name))

    def test_each_job_that_checks_the_manifest_uses_the_registry_input(self) -> None:
        for job_name, step_name in (
            ("build", "Read the release version and binary"),
            ("admit", "Read the release version, binary and package"),
            ("publish", "Require the Cargo package, binary and toolchain to match the release"),
            ("dry-run", "Require the Cargo package, binary and toolchain to match the release"),
        ):
            with self.subTest(job=job_name):
                step = self.step(self.job(job_name), step_name)
                self.assertIn("CRATE_REGISTRY: ${{ inputs.crate-registry }}\n", step)
                self.assertIn('--crate-registry "$CRATE_REGISTRY"', step)

    def test_build_matrix_is_the_fixed_targets_each_on_its_own_runner(self) -> None:
        build = self.job("build")
        self.assertEqual(TARGET_TRIPLES, tuple(target for target, _, _ in TARGETS))
        self.assertIn(
            "        include:\n" + "".join(
                f"          - target: {target}\n            runner: {runner}\n"
                for target, runner, _ in TARGETS),
            build,
        )
        # The admit and publish jobs loop over the same targets.
        targets = " ".join(TARGET_TRIPLES)
        for name in ("admit", "publish", "dry-run"):
            with self.subTest(job=name):
                self.assertEqual(targets, self.mapping_value(
                    self.mapping_block(self.job(name), "env", indent=4), "TARGETS", indent=6))
        auditable = self.step(build, "Install the pinned cargo-auditable")
        self.assertIn("tool: cargo-auditable@0.7.7\n", auditable)
        self.assertIn("fallback: none\n", auditable)
        self.assertIn("if: endsWith(matrix.target, '-linux-musl')",
                      self.step(build, "Install the musl C toolchain"))
        static = self.step(build, "Link the C runtime statically")
        self.assertIn("if: endsWith(matrix.target, '-windows-msvc')", static)
        self.assertIn("+crt-static", static)
        self.assertIn("-C control-flow-guard", static)
        self.assertIn("-C link-arg=/PDBALTPATH:%_PDB%", static)
        self.assertEqual(1, self.workflow.count("+crt-static"))
        upload = self.step(build, "Hand the archive and its digest to the publisher")
        self.assertIn(
            "name: binary-${{ github.run_id }}-${{ github.run_attempt }}-${{ matrix.target }}", upload)
        self.assertIn("overwrite: false", upload)
        script = self.step(build, "Test, build, package and check the executables")
        self.assertIn("policy/scripts/build_binary.sh", script)
        self.assertIn("DATA_FILES: ${{ inputs.data-files }}\n", script)
        self.assertIn('"$EPOCH" "$DATA_FILES"', script)
        self.assertIn("RELEASE_SOURCE_COMMIT: ${{ github.sha }}\n", script)
        # The packaged documents must be the tagged blobs the publisher compares.
        exact = self.step(build, "Check out files exactly as committed")
        self.assertIn("git config --global core.autocrlf false", exact)
        self.assertLess(build.index(exact),
                        build.index(self.step(build, "Check out the tagged consumer source")))

    @unittest.skipUnless(_find_bash(), "bash required")
    def test_the_build_exports_only_a_full_release_source_commit(self) -> None:
        bash = _find_bash()
        assert bash is not None
        step = self.step(self.job("build"), "Test, build, package and check the executables")
        script = re.search(r"(?s)\n        run: \|\n((?:          .*\n)+)", step)
        assert script is not None
        workspace = Path(self.enterContext(tempfile.TemporaryDirectory()))
        stub = workspace / "policy" / "scripts" / "build_binary.sh"
        stub.parent.mkdir(parents=True)
        stub.write_text('printf %s "$RELEASE_SOURCE_COMMIT" > "$GITHUB_WORKSPACE/seen"\n',
                        encoding="utf-8")
        for commit, built in (("a" * 40, True), ("", False), ("a" * 39, False), ("A" * 40, False)):
            with self.subTest(commit=commit):
                (workspace / "seen").unlink(missing_ok=True)
                result = subprocess.run(  # nosec B603 B607  # nosemgrep
                    [bash, "-c", re.sub(r"(?m)^ {10}", "", script.group(1))],
                    env={**os.environ, **dict.fromkeys(
                        ("TARGET", "STEM", "VERSION", "BINARY", "SOURCE_PATH", "RUNNER_TEMP",
                         "EPOCH", "DATA_FILES"), "x"),
                         "GITHUB_WORKSPACE": str(workspace), "RELEASE_SOURCE_COMMIT": commit},
                    check=False, capture_output=True, text=True)
                self.assertEqual(built, result.returncode == 0, result.stderr)
                seen = workspace / "seen"
                self.assertEqual(commit if built else None,
                                 seen.read_text(encoding="utf-8") if seen.exists() else None)

    def assert_in_order(self, job: str, *names: str) -> None:
        positions = [job.index(self.step(job, name)) for name in names]
        self.assertEqual(sorted(positions), positions)

    def test_publisher_runs_no_consumer_code_or_third_party_tool_and_uploads_nothing(self) -> None:
        publish = self.job("publish")
        dry_run = self.job("dry-run")
        shared_forbidden = (
            "cargo ", "rustup", "build_binary.sh", "actions/upload-artifact@",
            "pip install", "unittest discover", "pattern:", "merge-multiple", "./scripts/",
            "gh release upload", "secrets: inherit",
            # The admit job's fetched tools and the policy commands that run them.
            "anchore/", "syft", "install-action", "cargo-audit", "audit-binaries",
            "admitted-linkage", "audit_binaries.sh", "admitted_linkage.sh", "llvm-readobj",
        )
        for job_name, body in (("publish", publish), ("dry-run", dry_run)):
            for forbidden in shared_forbidden:
                with self.subTest(job=job_name, forbidden=forbidden):
                    self.assertNotIn(forbidden, body)
            self.assertEqual(
                {"actions/checkout", "actions/download-artifact", "actions/attest"},
                set(re.findall(r"uses: ([^@\s]+)@", body)))
            self.assertIn("group: release-${{ github.repository }}-${{ github.ref }}", body)
            self.assertIn("cancel-in-progress: false", body)
        for mutation in ('"$rp" publish-binaries', '"$rp" gates no-existing-release', "git ls-remote",
                         "contents: write"):
            with self.subTest(mutation=mutation):
                self.assertNotIn(mutation, dry_run)

    def test_admit_job_holds_no_token_and_runs_no_consumer_code(self) -> None:
        admit = self.job("admit")
        for forbidden in (
            "cargo ", "build_binary.sh", "pip install", "unittest discover", "pattern:",
            "merge-multiple", "./scripts/", "secrets: inherit", "GH_TOKEN", "github.token",
            "actions/attest@", '"$rp" publish-binaries', "publish_binaries.sh",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, admit)
        # The same checkouts as the publisher's: the tag with history, and the policy pin.
        for step in ("Check out the tagged consumer source",
                     "Check out release-policy at the calling pin", "Require an immutable policy pin"):
            with self.subTest(step=step):
                self.assertEqual(self.step(self.job("publish"), step), self.step(admit, step))

    def test_admit_and_publish_each_admit_the_named_build_artefacts(self) -> None:
        for job in (self.job("admit"), self.job("publish"), self.job("dry-run")):
            receive = self.step(job, "Validate and admit each target's archive")
            self.assertIn('"$rp" binary-release receive', receive)
            self.assertIn('--source "$SOURCE_PATH" --root "$GITHUB_WORKSPACE/consumer"', receive)
            self.assertIn("for target in $TARGETS; do", receive)
            self.assertIn('--data-files "$DATA_FILES"', receive)
            self.assertIn("DATA_FILES: ${{ inputs.data-files }}\n", receive)
            sources = self.step(job, "Build deterministic source archives")
            self.assertIn("unset RELEASE_POLICY_BIN", sources)
            self.assertIn('rp="$(release_policy_bin)"', sources)
            self.assertIn('"$rp" build-release-archives', sources)
            self.assertNotIn("build_release_archives.py", sources)
            for target, _, label in TARGETS:
                with self.subTest(target=target):
                    download = self.step(job, f"Download the {label} build artefact")
                    self.assertIn(
                        f"name: binary-${{{{ github.run_id }}}}-${{{{ github.run_attempt }}}}-{target}\n",
                        download)
                    self.assertIn(f"path: ${{{{ runner.temp }}}}/incoming/{target}\n", download)
                    self.assertLess(job.index(download), job.index(receive))

    def test_admit_checks_describes_and_audits_before_the_hand_off(self) -> None:
        admit = self.job("admit")
        linkage = self.step(admit, "Require each admitted executable's linkage")
        self.assertIn("unset RELEASE_POLICY_BIN\n", linkage)
        self.assertIn('. "$GITHUB_WORKSPACE/policy/scripts/gates.sh"\n', linkage)
        self.assertIn('rp="$(release_policy_bin)"\n', linkage)
        self.assertIn(
            '"$rp" admitted-linkage "$RUNNER_TEMP/extracted" "$BINARY" "${targets[@]}"',
            linkage,
        )
        self.assertNotIn("admitted_linkage.sh", linkage)
        stage = self.step(admit, "Stage each target's executables for its SBOM")
        self.assertIn('cp "$RUNNER_TEMP/extracted/$target/$name$suffix" "$RUNNER_TEMP/sbom/$target/"\n',
                      stage)
        self.assertIn("syft-version: v1.51.0",
                      self.step(admit, "Generate an SPDX SBOM for the source ZIP archive"))
        for target, _, label in TARGETS:
            with self.subTest(target=target):
                sbom = self.step(admit, f"Generate the {label} binary's SPDX SBOM")
                # The target's executables alone: a data file such as a lock file
                # in the admitted directory would add packages it does not ship.
                self.assertIn(f"path: ${{{{ runner.temp }}}}/sbom/{target}\n", sbom)
                self.assertIn(f"-{target}.spdx.json\n", sbom)
                self.assertIn("syft-version: v1.51.0", sbom)
        self.assert_in_order(
            admit,
            "Build deterministic source archives",
            "Generate an SPDX SBOM for the source ZIP archive",
            "Validate and admit each target's archive",
            "Require each admitted executable's linkage",
            "Stage each target's executables for its SBOM",
            *(f"Generate the {label} binary's SPDX SBOM" for _, _, label in TARGETS),
            "Require each binary SBOM to list the package",
            "Install the pinned cargo-audit",
            "Refuse a vulnerable, unsound or yanked crate in an admitted executable",
            "Record the SHA-256 of each file for the publisher",
            "Hand the admitted archives and SBOMs to the publisher",
        )
        upload = self.step(admit, "Hand the admitted archives and SBOMs to the publisher")
        name = "name: admitted-${{ github.run_id }}-${{ github.run_attempt }}\n"
        self.assertIn(name, upload)
        self.assertIn("overwrite: false", upload)
        self.assertIn(name, self.step(self.job("publish"), "Download the admit job's archives and SBOMs"))

    def test_each_handed_over_file_has_one_digest_output_that_publish_checks(self) -> None:
        admit, publish = self.job("admit"), self.job("publish")
        outputs = self.mapping_block(admit, "outputs", indent=4)
        roles = tuple(HANDOFF)
        self.assertEqual(roles, self.mapping_keys(outputs, indent=6))
        record = self.step(admit, "Record the SHA-256 of each file for the publisher")
        self.assertIn("id: digests\n", record)
        self.assertIn('"$rp" binary-release digests', record)
        self.assertIn('>> "$GITHUB_OUTPUT"', record)
        accept = self.step(publish, "Accept the admit job's SBOMs once its archives match this job's")
        self.assertIn('"$rp" binary-release accept', accept)
        self.assertIn('--incoming "$RUNNER_TEMP/admitted" --dist "$SOURCE_PATH/dist"', accept)
        self.assertEqual(len(roles), accept.count("--digest "))
        # The digests reach no other publish step: they carry no authority.
        self.assertEqual(len(roles), publish.count("needs.admit."))
        self.assertEqual(len(roles), accept.count("needs.admit."))
        for role in roles:
            variable = role.upper().replace("-", "_")
            with self.subTest(role=role):
                self.assertEqual(f"${{{{ steps.digests.outputs.{role} }}}}",
                                 self.mapping_value(outputs, role, indent=6))
                self.assertIn(f"{variable}: ${{{{ needs.admit.outputs.{role} }}}}\n", accept)
                self.assertIn(f'--digest "{role}=${variable}"', accept)

    def assert_pinned_cargo_audit(self, install: str) -> None:
        self.assertRegex(install, r"uses: taiki-e/install-action@[0-9a-f]{40} # v2\.\d+\.\d+\n")
        self.assertIn(f"tool: cargo-audit@{CARGO_AUDIT}\n", install)
        self.assertIn("fallback: none\n", install)

    def test_admit_audits_the_admitted_executables_in_the_release_lane(self) -> None:
        admit = self.job("admit")
        install = self.step(admit, "Install the pinned cargo-audit")
        self.assert_pinned_cargo_audit(install)
        audit = self.step(
            admit, "Refuse a vulnerable, unsound or yanked crate in an admitted executable")
        self.assertIn("unset RELEASE_POLICY_BIN\n", audit)
        self.assertIn('. "$GITHUB_WORKSPACE/policy/scripts/gates.sh"\n', audit)
        self.assertIn('rp="$(release_policy_bin)"\n', audit)
        self.assertIn(
            '          for target in $TARGETS; do\n'
            '            suffix=""\n'
            '            [[ "$target" != *-windows-msvc ]] || suffix=.exe\n'
            '            for name in $BINARY; do\n'
            '              executables+=("$RUNNER_TEMP/extracted/$target/$name$suffix")\n'
            '            done\n'
            '          done\n'
            '          "$rp" audit-binaries release "$RUNNER_TEMP/advisory-db"'
            ' "${executables[@]}"\n',
            audit)
        self.assertNotIn("audit_binaries.sh", audit)
        self.assertNotIn("working-directory:", audit)
        self.assertEqual(1, admit.count("install-action"))

    def test_scheduled_ci_audits_each_binary_canary_release(self) -> None:
        # A job of its own: as steps after the live canary audit in checks, the
        # audit was skipped whenever a consumer's pin lacked release evidence.
        ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        jobs = self.mapping_block(ci, "jobs", indent=0)
        job = self.mapping_block(jobs, "release-audit", indent=2)
        self.assertNotIn("cargo-audit", self.mapping_block(jobs, "checks", indent=2))
        self.assertIn(
            "    if: >-\n      github.event_name == 'schedule' ||\n"
            "      (github.event_name == 'workflow_dispatch' && inputs.live-canary-audit)\n",
            job)
        self.assertNotIn("needs:", job)
        install = self.step(job, "Install the pinned cargo-audit")
        audit = self.step(job, "Audit each binary canary's executables against RustSec")
        self.assert_pinned_cargo_audit(install)
        self.assertLess(job.index(install), job.index(audit))
        self.assertIn("unset RELEASE_POLICY_BIN\n", audit)
        self.assertIn(". scripts/gates.sh\n", audit)
        self.assertIn('rp="$(release_policy_bin)"\n', audit)
        self.assertIn(
            '"$rp" audit-binary-canaries canaries.json \\\n'
            '            "$RUNNER_TEMP/binary-canaries" "$RUNNER_TEMP/advisory-db"\n',
            audit)
        # canary-audit repeats the audit on a newer release (test_release_record.py).
        self.assertEqual(2, ci.count("audit-binary-canaries"))
        self.assertNotIn("audit_binary_canaries.sh", ci)
        self.assertNotIn("audit_binaries.sh", ci)
        self.assertNotIn("audit-binaries", ci)
        sbom_job = self.mapping_block(jobs, "binary-sbom-check", indent=2)
        self.assertIn('"$rp" admitted-linkage "$RUNNER_TEMP/extracted" release-policy "${targets[@]}"', sbom_job)
        self.assertNotIn("admitted_linkage.sh", ci)
        self.assertIn("--exempt release-audit", self.mapping_block(jobs, "ci-gates", indent=2))

    def test_audit_commands_fail_closed_without_an_ignore_list(self) -> None:
        rustsec = RUSTSEC_AUDIT.read_text(encoding="utf-8")
        canaries = CANARY_AUDIT.read_text(encoding="utf-8")
        binaries_fn = rustsec.split("pub fn audit_binaries_with(", 1)[1]
        self.assertIn("tempfile::tempdir()", binaries_fn)
        self.assertIn('OsStr::new("audit"), OsStr::new("--db")', binaries_fn)
        self.assertIn('OsStr::new("bin")', binaries_fn)
        self.assertIn("require_yanked_check(&output.combined)?;", binaries_fn)
        self.assertIn("check_embedded_markers(&output.combined, binaries)", binaries_fn)
        ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        for label, text in (
            ("rustsec.rs", rustsec),
            ("canaries.rs", canaries),
            ("release-binary.yml", self.workflow),
            ("ci.yml", ci),
        ):
            # Only lockfile auditing passes --file; binary auditing and workflows never do.
            for waiver in ("--ignore", "--no-fetch", "--stale", "--url", "--no-yanked"):
                with self.subTest(source=label, waiver=waiver):
                    self.assertNotIn(waiver, text)
            if label != "rustsec.rs":
                with self.subTest(source=label, waiver="--file"):
                    self.assertNotIn("--file", text)
        self.assertNotIn("--file", binaries_fn)

    def test_publisher_gates_attests_and_publishes_the_fixed_assets(self) -> None:
        publish = self.job("publish")
        self.assert_in_order(
            publish,
            "Require a release-ready tag, repository and archive contract",
            "Require the Cargo package, binary and toolchain to match the release",
            "Build deterministic source archives",
            "Validate and admit each target's archive",
            "Download the admit job's archives and SBOMs",
            "Accept the admit job's SBOMs once its archives match this job's",
            "Require each binary SBOM to list the package",
            "Write and verify the exact release asset inventory",
            "Attest release asset provenance",
            "Write the provenance bundle as a release asset",
            "Verify provenance and SBOM attestations before publication",
            "Re-check the remote tag, main and release absence",
            "Create, inspect and publish the immutable release",
        )
        self.assertIn('"$rp" gates archive-release', publish)
        self.assertIn('signer="ryanduguid/release-policy/.github/workflows/release-binary.yml"', publish)
        self.assertIn('--signer-digest "$MODULE_SHA"', publish)
        self.assertIn('--bundle "$base.intoto.jsonl"', publish)
        inventory = self.step(publish, "Write and verify the exact release asset inventory")
        self.assertNotIn("intoto", inventory)
        self.assertIn('"$rp" binary-release assets', inventory)
        self.assertIn('"$rp" binary-release assets', self.step(
            publish, "Verify provenance and SBOM attestations before publication"))
        provenance = self.step(publish, "Attest release asset provenance")
        # Every handed-over file and SHA256SUMS.
        subjects = re.findall(r"^            \$\{\{.*?/dist/(.*)$", provenance, re.MULTILINE)
        base = "${{ steps.release.outputs.stem }}-${{ steps.release.outputs.version }}"
        self.assertEqual(
            sorted([*(base + suffix for suffix in HANDOFF.values()), "SHA256SUMS"]),
            sorted(subjects))
        self.assertEqual(1 + len(TARGETS), publish.count("sbom-path:"))
        for target, _, label in TARGETS:
            with self.subTest(target=target):
                attest = self.step(publish, f"Attest the {label} binary's SPDX SBOM")
                self.assertIn(f"-{target}.spdx.json\n", attest)
        publish_step = self.step(publish, "Create, inspect and publish the immutable release")
        self.assertIn("unset RELEASE_POLICY_BIN", publish_step)
        self.assertIn('. "$GITHUB_WORKSPACE/policy/scripts/gates.sh"', publish_step)
        self.assertIn('rp="$(release_policy_bin)"', publish_step)
        self.assertIn('"$rp" publish-binaries', publish_step)
        self.assertNotIn("publish_binaries.sh", self.workflow)
        self.assertNotIn("publish_common.sh", self.workflow)
        self.assertIn('--source-ref "$SOURCE_REF"', publish)
        dry_run = self.job("dry-run")
        self.assert_in_order(
            dry_run,
            "Require a release-ready tag, repository and archive contract",
            "Require the Cargo package, binary and toolchain to match the release",
            "Build deterministic source archives",
            "Validate and admit each target's archive",
            "Download the admit job's archives and SBOMs",
            "Accept the admit job's SBOMs once its archives match this job's",
            "Require each binary SBOM to list the package",
            "Write and verify the exact release asset inventory",
            "Attest release asset provenance",
            "Write the provenance bundle as a release asset",
            "Verify provenance and SBOM attestations before publication",
            "Report dry-run verification without creating a tag or release",
        )
        self.assertIn('--source-ref "$SOURCE_REF"', dry_run)
        self.assertEqual(1 + len(TARGETS), dry_run.count("sbom-path:"))
        canary = (ROOT / ".github/workflows/release-disposable-binary-canary.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", canary)
        self.assertIn("dry-run: ${{ github.event_name == 'workflow_dispatch' }}", canary)
        self.assertRegex(
            canary,
            r"uses:\s+ryanduguid/release-policy/\.github/workflows/release-binary\.yml@[0-9a-f]{40}\b",
        )

    def test_dry_run_gate_rehearses_without_creating_or_requiring_a_tag(self) -> None:
        bash = shutil.which("bash")
        if os.name == "nt" or bash is None:
            self.skipTest("POSIX bash required")
        dry_run = self.job("dry-run")
        gate_step = self.step(dry_run, "Require a release-ready tag, repository and archive contract")
        script = gate_step.split("run: |\n", 1)[1]
        lines = [line[10:] if line.startswith("          ") else "" for line in script.splitlines()]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            consumer = root / "consumer"
            consumer.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=consumer, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=consumer, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=consumer, check=True)
            (consumer / "VERSION").write_text("0.0.4\n", encoding="utf-8")
            (consumer / "RELEASE_NOTES.md").write_text("# v0.0.4\n\nNotes.\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=consumer, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=consumer, check=True)
            sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=consumer, text=True).strip()
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_gh = fake_bin / "gh"
            fake_gh.write_text(
                f"#!/usr/bin/env bash\n"
                f"if [[ \"$*\" == *'repos/owner/repo/git/ref/heads/main'* ]]; then echo '{sha}'; exit 0; fi\n"
                f"echo 'unexpected gh call' >&2; exit 1\n",
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)
            out_file = root / "github_output.txt"
            gate_script = root / "gate.sh"
            gate_script.write_text("\n".join(lines) + "\n", encoding="utf-8")
            env = {
                **os.environ,
                "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}",
                "GITHUB_WORKSPACE": str(root / "ws"),
                "GITHUB_WORKFLOW_REF": "owner/repo/.github/workflows/release.yml@refs/heads/main",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_REF_NAME": "main",
                "GITHUB_SHA": sha,
                "GITHUB_REPOSITORY": "owner/repo",
                "GITHUB_OUTPUT": str(out_file),
                "ARTIFACT_STEM": "example-tool",
                "SOURCE_DIRECTORY": ".",
                "TAG_PREFIX": "",
            }
            policy_scripts = root / "ws" / "policy" / "scripts"
            policy_scripts.parent.mkdir(parents=True)
            shutil.copytree(ROOT / "scripts", policy_scripts)
            res = subprocess.run([bash, str(gate_script)], cwd=consumer, env=env,
                                 capture_output=True, text=True)
            self.assertEqual(0, res.returncode, res.stderr)
            tags = subprocess.check_output(["git", "tag"], cwd=consumer, text=True).strip()
            self.assertEqual("", tags)
            outputs = dict(line.split("=", 1) for line in out_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual("refs/heads/main", outputs["source-ref"])
            self.assertEqual("0.0.4", outputs["version"])
            self.assertEqual("example-tool", outputs["stem"])
            publish_step = self.step(
                self.job("publish"),
                "Require a release-ready tag, repository and archive contract",
            )
            publish_script = publish_step.split("run: |\n", 1)[1]
            publish_lines = [
                line[10:] if line.startswith("          ") else ""
                for line in publish_script.splitlines()
            ]
            publish_gate_script = root / "publish_gate.sh"
            publish_gate_script.write_text("\n".join(publish_lines) + "\n", encoding="utf-8")
            fail_res = subprocess.run([bash, str(publish_gate_script)], cwd=consumer,
                                      env=env, capture_output=True, text=True)
            self.assertNotEqual(0, fail_res.returncode)

    def test_extra_assets_reach_scripts_only_through_the_environment(self) -> None:
        # No run block interpolates an expression: inputs and outputs arrive as
        # environment variables.
        for script in re.findall(r"(?m)^ +run: (.*(?:\n(?: {10}.*|))*)", self.workflow):
            self.assertNotIn("${{", script)
        self.assertEqual(2, self.workflow.count("EXTRA_ASSETS: ${{ inputs.extra-assets }}\n"))
        self.assertEqual(2, self.workflow.count("inputs.extra-assets }}"))
        self.assertEqual(4, self.workflow.count("inputs.extra-assets-artifact"))
        for job_name in ("checks", "build", "admit"):
            with self.subTest(job=job_name):
                self.assertNotIn("extra-asset", self.job(job_name))
                self.assertNotIn("steps.extra.", self.job(job_name))
        publish, dry_run = self.job("publish"), self.job("dry-run")
        for name in EXTRA_STEPS:
            with self.subTest(step=name):
                self.assertEqual(self.step_body(publish, name), self.step_body(dry_run, name))
        download = self.step(publish, "Download the caller's extra release assets")
        self.assertIn("if: ${{ inputs.extra-assets-artifact != '' }}\n", download)
        self.assertIn(
            "uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n",
            download)
        self.assertIn("name: ${{ inputs.extra-assets-artifact }}\n", download)
        self.assertIn("path: ${{ runner.temp }}/extra\n", download)
        # The inventory and verification in both jobs, and the publication.
        self.assertEqual(5, self.workflow.count("EXTRA_NAMES: ${{ steps.extra.outputs.names }}\n"))
        self.assertEqual(2, self.workflow.count("${{ steps.extra.outputs.subjects }}\n"))
        for job in (publish, dry_run):
            self.assert_in_order(job, "Require each binary SBOM to list the package", *EXTRA_STEPS)

    def step_body(self, job: str, name: str) -> str:
        """The step without the comment lines that introduce the next one."""
        return re.sub(r"(?:\n+      #.*)+\n*$", "\n", self.step(job, name))

    def extra_workspace(self) -> tuple[Path, dict[str, str]]:
        bash = _find_bash()
        if bash is None:
            self.skipTest("bash required")
        self.bash = bash
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "policy" / "scripts").mkdir(parents=True)
        (root / "policy" / "scripts" / "gates.sh").write_text(
            f'. "{(ROOT / "scripts" / "gates.sh").as_posix()}"\n'
            'release_policy_bin() { printf "%s\\n" "$FAKE_RP"; }\n', encoding="utf-8")
        bin_dir = root / "bin"
        bin_dir.mkdir()
        listing = "".join(f"  echo {name}\n" for name in FIXED_ASSETS)
        for name, body in (
            ("rp", f'if [ "$1 $2" = "binary-release assets" ]; then\n{listing}'
                   'elif [ "$1 $2" = "help publish-binaries" ]; then\n'
                   '  echo "${RP_HELP-      --extra-asset <NAME>}"\n'
                   'elif [ "$1" = publish-binaries ]; then printf "%s\\n" "$@" > "$RP_ARGS"\n'
                   'else exit 9; fi\n'),
            ("gh", 'printf "%s\\n" "$*" >> "$GH_CALLS"\n'),
        ):
            (bin_dir / name).write_text(f"#!/usr/bin/env bash\n{body}", encoding="utf-8")
            (bin_dir / name).chmod(0o755)
        dist = root / "consumer" / "dist"
        dist.mkdir(parents=True)
        for name in FIXED_ASSETS:
            (dist / name).write_bytes(name.encode() + b"\n")
        (root / "temp").mkdir()
        env = {
            **os.environ,
            "PATH": os.pathsep.join((str(bin_dir), str(Path(bash).parent), os.environ["PATH"])),
            "GITHUB_WORKSPACE": root.as_posix(),
            "RUNNER_TEMP": (root / "temp").as_posix(),
            "GITHUB_OUTPUT": (root / "output").as_posix(),
            "FAKE_RP": (bin_dir / "rp").as_posix(),
            "RP_ARGS": (root / "rp-args").as_posix(),
            "GH_CALLS": (root / "gh-calls").as_posix(),
            "SOURCE_PATH": (root / "consumer").as_posix(),
            "SOURCE_DIRECTORY": ".",
            "STEM": "tool",
            "VERSION": "1.2.3",
            "ARTIFACT_STEM": "tool",
            "RELEASE_VERSION": "1.2.3",
            "RELEASE_TAG": "v1.2.3",
            "EXPECTED_COMMIT": "a" * 40,
            "MODULE_SHA": "b" * 40,
            "COMMIT": "a" * 40,
            "SOURCE_REF": "refs/tags/v1.2.3",
            "GITHUB_REPOSITORY": "owner/tool",
        }
        return root, env

    def run_publish_step(self, name: str, env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
        return self.run_step("publish", name, env, cwd)

    def run_step(self, job: str, name: str, env: dict[str, str],
                 cwd: Path) -> subprocess.CompletedProcess[str]:
        script = self.step(self.job(job), name).split("        run: |\n", 1)[1]
        return subprocess.run(  # nosec B603 B607  # nosemgrep
            [self.bash, "-c", re.sub(r"(?m)^ {10}", "", script)],
            cwd=cwd, env=env, check=False, capture_output=True, text=True)

    def stage_and_publish(self, root: Path, env: dict[str, str], extra: str) -> dict[str, str]:
        staged = self.run_publish_step(
            "Validate and stage the caller's extra release assets", {**env, "EXTRA_ASSETS": extra}, root)
        self.assertEqual(0, staged.returncode, staged.stderr)
        outputs = dict(re.findall(r"(?m)^(\w+)<<extra-assets:end\n((?:.*\n)*?)extra-assets:end$",
                                  (root / "output").read_text(encoding="utf-8")))
        self.assertEqual({"names", "subjects"}, set(outputs))
        env = {**env, "EXTRA_NAMES": outputs["names"].rstrip("\n")}
        for name in ("Write and verify the exact release asset inventory",
                     "Verify provenance and SBOM attestations before publication"):
            result = self.run_publish_step(name, env, root / "consumer")
            self.assertEqual(0, result.returncode, result.stderr)
        result = self.run_publish_step("Create, inspect and publish the immutable release", env, root)
        self.assertEqual(0, result.returncode, result.stderr)
        return outputs

    @staticmethod
    def sums(root: Path, names: tuple[str, ...]) -> tuple[str, str]:
        """The expected and the written SHA256SUMS, in text mode."""
        dist = root / "consumer" / "dist"
        expected = "".join(f"{hashlib.sha256((dist / n).read_bytes()).hexdigest()}  {n}\n" for n in names)
        # sha256sum on Windows marks binary mode with '*'.
        return expected, (dist / "SHA256SUMS").read_text(encoding="utf-8").replace(" *", "  ")

    def test_without_extra_assets_the_release_is_unchanged(self) -> None:
        root, env = self.extra_workspace()
        self.assertEqual({"names": "", "subjects": ""}, self.stage_and_publish(root, env, ""))
        dist = root / "consumer" / "dist"
        self.assertEqual(sorted([*FIXED_ASSETS, "SHA256SUMS"]), sorted(p.name for p in dist.iterdir()))
        self.assertEqual(*self.sums(root, FIXED_ASSETS))
        # The 6 positional arguments only, as before.
        self.assertEqual(
            ["publish-binaries", "v1.2.3", "a" * 40, "tool", "1.2.3", env["SOURCE_PATH"], "."],
            (root / "rp-args").read_text(encoding="utf-8").splitlines())
        checked = {line.split()[2] for line in (root / "gh-calls").read_text(encoding="utf-8").splitlines()}
        self.assertEqual({f"dist/{n}" for n in (*FIXED_ASSETS, "SHA256SUMS")}, checked)
        # The fixed subjects, then the empty subjects output, a blank line the
        # attest action skips.
        provenance = self.step_body(self.job("publish"), "Attest release asset provenance")
        lines = provenance.split("subject-path: |\n", 1)[1].rstrip("\n").splitlines()
        self.assertEqual("            ${{ steps.extra.outputs.subjects }}", lines[-1])
        self.assertEqual(len(HANDOFF) + 1, len(lines) - 1)

    def test_each_extra_asset_is_hashed_attested_verified_and_attached(self) -> None:
        root, env = self.extra_workspace()
        incoming = root / "temp" / "extra"
        incoming.mkdir()
        (incoming / "tool.mcpb").write_bytes(b"bundle\n")
        (incoming / "tool.json").write_bytes(b"{}\n")
        outputs = self.stage_and_publish(root, env, "tool.mcpb\ntool.json\n")
        extras = ("tool.mcpb", "tool.json")
        dist = root / "consumer" / "dist"
        self.assertEqual("".join(f"{n}\n" for n in extras), outputs["names"])
        self.assertEqual("".join(f"{env['SOURCE_PATH']}/dist/{n}\n" for n in extras), outputs["subjects"])
        for name in extras:
            with self.subTest(name=name):
                self.assertEqual((incoming / name).read_bytes(), (dist / name).read_bytes())
        self.assertEqual(*self.sums(root, (*FIXED_ASSETS, *extras)))
        args = (root / "rp-args").read_text(encoding="utf-8").splitlines()
        self.assertEqual(["--extra-asset", "tool.mcpb", "--extra-asset", "tool.json"], args[7:])
        calls = (root / "gh-calls").read_text(encoding="utf-8").splitlines()
        for name in extras:
            with self.subTest(name=name):
                mine = [line for line in calls if line.split()[2] == f"dist/{name}"]
                self.assertEqual(2, len(mine))
                self.assertEqual(1, sum("--bundle dist/tool-1.2.3.intoto.jsonl" in line for line in mine))
                self.assertFalse(any("--predicate-type" in line for line in mine))
                self.assertTrue(all(f"--signer-digest {'b' * 40}" in line for line in mine))

    def test_a_refused_or_unreported_file_is_never_hashed_or_attached(self) -> None:
        root, env = self.extra_workspace()
        incoming = root / "temp" / "extra"
        incoming.mkdir()
        (incoming / "tool.mcpb").write_bytes(b"bundle\n")
        (incoming / "notes.txt").write_bytes(b"unlisted\n")
        dist = root / "consumer" / "dist"
        staged = self.run_publish_step("Validate and stage the caller's extra release assets",
                                       {**env, "EXTRA_ASSETS": "tool.mcpb"}, root)
        self.assertNotEqual(0, staged.returncode)
        self.assertFalse((root / "output").exists())
        self.assertEqual(sorted(FIXED_ASSETS), sorted(p.name for p in dist.iterdir()))
        # A file in dist that the stage step did not report fails the inventory.
        (dist / "tool.mcpb").write_bytes(b"bundle\n")
        inventory = self.run_publish_step("Write and verify the exact release asset inventory",
                                          {**env, "EXTRA_NAMES": ""}, root / "consumer")
        self.assertNotEqual(0, inventory.returncode)
        self.assertFalse((dist / "SHA256SUMS").exists())

    def test_a_pinned_binary_without_extra_asset_refuses_before_attestation(self) -> None:
        root, env = self.extra_workspace()
        old = {**env, "RP_HELP": "Usage: release-policy publish-binaries [OPTIONS] <TAG>"}
        # Without extra assets the pinned binary is not asked.
        none = self.run_publish_step("Validate and stage the caller's extra release assets",
                                     {**old, "EXTRA_ASSETS": ""}, root)
        self.assertEqual(0, none.returncode, none.stderr)
        (root / "output").unlink()
        incoming = root / "temp" / "extra"
        incoming.mkdir()
        (incoming / "tool.mcpb").write_bytes(b"bundle\n")
        staged = self.run_publish_step("Validate and stage the caller's extra release assets",
                                       {**old, "EXTRA_ASSETS": "tool.mcpb"}, root)
        self.assertNotEqual(0, staged.returncode)
        self.assertIn("the pinned release-policy binary has no publish-binaries --extra-asset",
                      staged.stderr)
        self.assertFalse((root / "output").exists())

    def test_build_binary_remaps_more_specific_prefixes_after_home(self) -> None:
        script_text = (ROOT / "scripts" / "build_binary.sh").read_text(encoding="utf-8")
        match = re.search(
            r'encoded_rustflags="\$\("\$PYTHON" - "\$native_root" "\$rustc_sysroot" <<\'PY\'\n(.*?)\nPY\n\)"',
            script_text,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        assert match is not None
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        home = root / "home"
        repo = home / "work" / "repo"
        cargo = home / ".cargo"
        sysroot = home / ".rustup" / "toolchains" / "1.94.1"
        for d in (repo, cargo, sysroot):
            d.mkdir(parents=True)
        env = {
            **os.environ,
            "HOME": str(home),
            "USERPROFILE": str(home),
            "CARGO_HOME": str(cargo),
            "RUSTFLAGS": "-C target-feature=+crt-static -C control-flow-guard -C link-arg=/PDBALTPATH:%_PDB%",
        }
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        result = subprocess.run(  # nosec B603  # nosemgrep
            [sys.executable, "-c", match.group(1), str(repo), str(sysroot)],
            env=env, check=False, capture_output=True, text=True,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        flags = result.stdout.split("\x1f")
        self.assertEqual(
            flags[:6],
            ["-C", "target-feature=+crt-static", "-C", "control-flow-guard", "-C", "link-arg=/PDBALTPATH:%_PDB%"],
        )
        remaps = flags[6:]
        self.assertEqual(len(remaps), 4)
        self.assertEqual(remaps[0], f"--remap-path-prefix={home}=/home")
        self.assertIn(f"--remap-path-prefix={repo}=/src", remaps[1:])
        self.assertIn(f"--remap-path-prefix={cargo}=/cargo", remaps[1:])
        self.assertIn(f"--remap-path-prefix={sysroot}=/rustc", remaps[1:])

    def test_build_binary_check_paths_rejects_leaked_workspace_root(self) -> None:
        script_text = (ROOT / "scripts" / "build_binary.sh").read_text(encoding="utf-8")
        match = re.search(
            r'"\$PYTHON" - "\$executable" "\$native_root" <<\'PY\'\n(.*?)\nPY',
            script_text,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        assert match is not None
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        clean = root / "clean.exe"
        leaked = root / "leaked.exe"
        clean.write_bytes(b"ok /src/main.rs")
        leaked.write_bytes(b"oops d:/a/repo/src/main.rs")
        ok = subprocess.run(  # nosec B603  # nosemgrep
            [sys.executable, "-c", match.group(1), str(clean), r"D:\a\repo"],
            check=False, capture_output=True, text=True,
        )
        self.assertEqual(0, ok.returncode, ok.stderr)
        bad = subprocess.run(  # nosec B603  # nosemgrep
            [sys.executable, "-c", match.group(1), str(leaked), r"D:\a\repo"],
            check=False, capture_output=True, text=True,
        )
        self.assertEqual(1, bad.returncode)
        self.assertIn("unremapped build path", bad.stderr)

    def test_direct_test_entry_point_loads(self) -> None:
        result = subprocess.run(  # nosec B603  # nosemgrep
            [sys.executable, "-B", str(Path(__file__).resolve()), "--help"],
            cwd=ROOT, check=False, capture_output=True, text=True,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("usage:", result.stdout)


@unittest.skipUnless(_find_bash(), "bash required")
class SbomTargetCheckTests(YamlContractAssertions, unittest.TestCase):
    COMMON = ("release-policy", "regex", "regex-automata")
    LISTS = {
        "linux": ("linux-raw-sys", "rustix"),
        "linux-arm64": ("linux-raw-sys", "rustix", "errno"),
        "macos": ("rustix", "errno"),
        "macos-arm64": ("rustix", "errno"),
        "windows": ("windows-sys",),
        "windows-arm64": ("windows-sys",),
    }

    @classmethod
    def setUpClass(cls) -> None:
        bash = _find_bash()
        assert bash is not None
        cls.bash = bash
        cls.release_policy = os.environ.get("RELEASE_POLICY_BIN") or subprocess.check_output(  # nosec B603 B607
            [cls.bash, "-c", ". scripts/gates.sh && release_policy_bin"],
            cwd=ROOT, text=True,
        ).strip()

    def check(self, lists: dict[str, tuple[str, ...]]) -> subprocess.CompletedProcess[str]:
        jobs = self.mapping_block((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"), "jobs", indent=0)
        job = self.mapping_block(jobs, "binary-sbom-check", indent=2)
        step = job[job.index("      - name: Require each SBOM to describe its own target's dependencies\n"):]
        script = re.match(r"(?s).*?\n        run: \|\n((?:          .*\n|\n)+)", step)
        assert script is not None
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        for name, crates in lists.items():
            packages = [{"name": crate} for crate in (*self.COMMON, *crates)]
            Path(temporary, f"{name}.spdx.json").write_text(json.dumps({"packages": packages}))
        env = {**os.environ, "RUNNER_TEMP": temporary, "RELEASE_POLICY_BIN": self.release_policy}
        return subprocess.run(  # nosec B603 B607  # nosemgrep
            [self.bash, "-c", re.sub(r"(?m)^ {10}", "", script.group(1))],
            cwd=ROOT, env=env, check=False, capture_output=True, text=True)

    def test_each_target_listing_its_own_crates_passes(self) -> None:
        self.assertEqual(0, self.check(self.LISTS).returncode)

    def test_swapped_macos_and_linux_arm64_lists_fail(self) -> None:
        for sbom, other in (("macos-arm64", "linux-arm64"), ("linux-arm64", "macos-arm64"),
                            ("macos", "linux"), ("windows-arm64", "linux-arm64"),
                            ("macos", "windows"), ("macos-arm64", "windows-arm64")):
            with self.subTest(sbom=sbom, other=other):
                self.assertNotEqual(0, self.check({**self.LISTS, sbom: self.LISTS[other]}).returncode)


if __name__ == "__main__":
    unittest.main()
