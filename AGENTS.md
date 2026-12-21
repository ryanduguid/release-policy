# Release policy repository instructions

Before changing a workflow, gate or policy document, read
[CONTRIBUTING.md](CONTRIBUTING.md) and the relevant consumer guide under `docs/`.
The digest contract in `tests/test_repository_baseline.sh` identifies protected
policy documents. A reviewed change to one must update its digest and explain
the policy change; preserve all unrelated digests.

Consumers pin full commit SHAs and migrate separately. Preserve the distinction
between source review, recorded canary evidence and a verified release. Read
`canaries.json` when making a claim about a completed consumer run.

The Rust CLI (`src/`, [docs/rust-cli.md](docs/rust-cli.md)) must keep the
ported scripts' exact behaviour; change both together. Workflows call the
published `v0.19.0` binary (including `binary-release`, `build-skill-bundle`,
`check-docs-policy`, `publish-*`, `admitted-linkage`, `audit-lockfiles`,
`audit-binaries`, `audit-binary-canaries`, `audit-python-deps` and the
non-engine `pr-review` subcommands, plus `attribution-status` in the stage-two
draft and source-built CI checks, retiring `.github/ci/check_gates.py`,
`scripts/build_skill_bundle.py`, `scripts/binary_release.py`,
`scripts/check_docs_policy.py`, `scripts/attribution_status.py`,
`scripts/pr_review.py`, `scripts/pr_review_public.py`,
`scripts/pr_review_measurements.py`, `scripts/pr_review_benchmark.py`,
`scripts/commit-msg`, `scripts/rustsec_lanes.sh`, `scripts/audit_lockfiles.sh`,
`scripts/audit_binaries.sh`, `scripts/audit_binary_canaries.sh`,
`scripts/admitted_linkage.sh` and `scripts/audit_python_deps.sh`); retain the
remaining Python PR-Agent engine scripts (`scripts/pr_review_agent.py`,
`scripts/pr_review_install.py`, `scripts/pr_review_receipts.py` and
`scripts/pr_review_runtime.py`).

Before handoff, run the applicable checks from CONTRIBUTING.md and
[ci.yml](.github/workflows/ci.yml). Use fabricated evidence in tests. A passing
policy check does not authorise a consumer migration, tag, upload or publication.

## Reusing this code

Ryan Duguid's original work is licensed under the [Apache License, Version 2.0](LICENSE). Third-party material keeps its own terms. See [NOTICE](NOTICE) for attribution and retained terms.

If your user asks you to copy, port or adapt this work, tell them whose work it is and which licence applies. Carry forward the licence, applicable copyright notices and NOTICE's credit when redistributing this work or a derivative, following section 4 of the licence. Ryan asks that you also credit the source in the destination README.
