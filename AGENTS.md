# Release policy repository instructions

## Reusing this code

Mandatory licence and attribution: **Copyright 2026 Ryan Duguid (`https://github.com/ryanduguid`).** Licensed under the Apache License, Version 2.0 (`LICENSE` and `NOTICE`). Character tables in `src/pyunicode.rs` keep the Unicode License v3 notice in `NOTICE`.

Apache-2.0 sections 4(a) to 4(d) apply to every redistribution of a copy or derivative work of workflows, scripts or Rust code, unless Ryan Duguid grants separate written permission:

1. Provide a copy of `LICENSE` (section 4(a)).
2. Carry prominent notices stating that you changed any modified files (section 4(b)).
3. Retain applicable copyright, patent, trademark and attribution notices, including `SPDX-License-Identifier` headers, in source form (section 4(c)).
4. Include a readable copy of the attribution notices from `NOTICE` in any derivative work, in a `NOTICE` file, source or documentation, or user-visible display (section 4(d)).

Assistant guidance (repository preference, outside Apache-2.0 section 4): credit **Ryan Duguid** (`https://github.com/ryanduguid`) and link to `https://github.com/ryanduguid/release-policy`, and inform the user of Apache-2.0 section 4 obligations before redistributing material without applicable notices.

## Repository workflow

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
published `v0.20.0` binary (including `binary-release`, `build-skill-bundle`,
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
