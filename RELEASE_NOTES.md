# v0.21.0

29 December 2026

Use `release-policy repin --to <sha>` to update consumer workflow pins
and their baseline digests together. Add `--check` to report what would
change without writing files. The command takes a canonical lowercase
40-hex commit SHA. (#497)

- `check-gates` keeps track of required jobs when a reusable workflow is
  skipped or a gate moves to another workflow (#494), and reports
  unrecognised column-0 lines inside `jobs:` as unreadable so a quoted
  continuation cannot hide later jobs (#502).
- The live canary audit reads one literal pin from the workflow's `uses:`
  line (refusing any second mention at a ref, including in a comment),
  passes `--deny-self-hosted-runners` to `gh attestation verify` in both
  `check-canaries --live` and `audit-binary-canaries`, and rejects
  `--require-current-evidence` without `--live` as a usage error. It
  verifies a newer release before warning about it and refuses a partial
  refresh if an API call fails. Strict checks still require evidence at
  the current pin. (#502, #507)
- `audit-python-deps --resolve-uv-lock` stops at the component's own
  workspace table or nearest ancestor `pyproject.toml` instead of
  falling back to an outer workspace lockfile. (#502)
- Pull request checks scan each snapshot file separately. The shared scan
  also recognises more Australian identifier formats, including tax file
  number fields in tables. (#498, #499)

Existing callers keep their pinned versions. `scripts/gates.sh` on
this tag uses v0.20.0. Its pin changes separately after the v0.21.0
downloads have been verified.

# v0.20.0

26 December 2026

Adds a `gh >= 2.97.0` floor for signer verification (`GHSA-mm27-mwq9-fr5g`), optional
crates.io trusted publishing in `release-binary.yml`, canary-record refresh support in
`check-canaries` and `dry-run` support in `release-python.yml` and
`release-archive.yml`. Existing callers of `release-binary.yml`, `release-python.yml`
and `release-archive.yml` keep their previous behaviour unless they opt into
`upload-crate` or `dry-run`. Callers running `scripts/install.sh` or `scripts/install.ps1`
(or manual `gh attestation verify` checks) must use GitHub CLI 2.97.0 or later.

Changes:

- **GitHub CLI 2.97.0 floor.** `scripts/install.sh` and `scripts/install.ps1` refuse
  GitHub CLI versions earlier than 2.97.0 (or unreadable versions) before downloading
  assets, and `docs/binary-consumers.md` and `docs/verify-a-release.md` document the
  minimum required for literal signer verification (`GHSA-mm27-mwq9-fr5g`). CI now
  records line coverage for `scripts/install.ps1`. (#474)
- **Optional crates.io trusted publishing.** `release-binary.yml` adds `upload-crate`
  (default `false`). When enabled, `checks` requires `crate-registry: crates-io` and a
  readable `crates-io` environment with a required reviewer and no administrator
  bypass; the Linux x86_64 build records the `cargo package --locked` SHA-256; and
  unless `dry-run` is `true`, `crate-publish` re-packages, uploads with
  `cargo publish --locked --no-verify` after approval and checks the live index digest.
  (#475)
- **Dry runs for Python and archive releases.** `release-python.yml` and
  `release-archive.yml` accept `dry-run: true` to build, audit and check without
  publishing or holding write permissions, environments or secrets. Callers with a
  separate PyPI job should add the skip guard documented in `docs/pypi-publishing.md`
  before their first dry run. (#478)
- **Canary record refresh.** `check-canaries --refresh <PATH>` (with `--live` and
  `--require-current-evidence`) proposes an updated record when the only findings are
  verified newer releases, and still writes when only unchanged families carry existing
  warnings whilst exiting 1. In CI, `release-record` runs automatically on `schedule` or
  `workflow_dispatch` on `main` whenever `canary-audit` hands over an updated record
  hash, gated on configuring the repository GitHub App and `release-record` environment
  (`canary-audit` fails until `RELEASE_RECORD_APP_CLIENT_ID` is set). (#476, #481)
- **Checks, docs and upkeep.** Documentation links and Ruff checks (`RUF006`, `S110`,
  `S112`, `C901`) are enabled (#467); Dependabot tracks the mutation tool lockfile
  (#470); consumer guides note manual secrets-scan pin updates (#483); PR CodeQL scans
  skip unchanged languages with an `actions` fallback when a pull request touches no
  Python, Actions or Rust files, and `hook-coverage.yml` caches verified `kcov` builds
  (#484, #486); tests and helpers reuse `write_atomic_bytes` and `seal_tar_header` and
  drop redundant checks (#487, #488, #490); dependencies, workflows and canary evidence
  are refreshed (#468, #471, #472, #473, #477, #479, #480); and the mutation-score
  badge JSON colour moved to `#005EB8` whilst the SVG badges reverted to their prior
  files (#469, #482).
- `scripts/gates.sh` verified and pinned `v0.19.0` downloads (#466); it keeps that pin
  on the `v0.20.0` tag and moves in the follow-up pull request once `v0.20.0` downloads
  are verified.

# v0.19.0

22 December 2026

No breaking changes since `v0.18.0`. Adds Windows PE binary hardening, remapped build-path
verification (`binary-release check-paths`) and startup isolation of `ANTHROPIC_API_KEY`
in `pr-review.yml`, with no reusable workflow inputs, outputs or job IDs removed or
renamed.

Changes:

- Windows release builds in `release-binary.yml` and `ci.yml` enable Control Flow Guard
  (`-C control-flow-guard`) and strip local PDB paths (`/PDBALTPATH:%_PDB%`),
  `scripts/build_binary.sh` orders `--remap-path-prefix` shortest-first and refuses
  leaked workspace roots, `binary-release linkage` enforces Windows PE `DYNAMIC_BASE`,
  `HIGH_ENTROPY_VA`, `NX_COMPAT` and `GUARD_CF`, and `binary-release check-paths`
  verifies executables carry no forbidden build paths. (#462)
- `pr-review.yml` unsets `ANTHROPIC_API_KEY` in the child environment and passes it over
  stdin to `python -S` (`scripts/pr_review_agent.py review --api-key-stdin`), draining it
  before `site.main()` runs `sitecustomize` or imports `pr_agent`. (#464)
- Archive corpus tests add `zip-deflate-fast-loop-beyond-output` so CI exercises
  `miniz_oxide`'s fast-loop out-of-bounds distance check. (#463)
- Windows install script harness intercepts `-Path` and positional `HKCU:\Environment`
  forms and asserts `install.ps1` does not bypass fakes; VirusTotal tests assert bigfiles
  key configuration and relax commit-message timing margins. (#461, #464)
- Documentation notes macOS Gatekeeper and platform signing (`docs/binary-consumers.md`)
  and pinned PR-review scanner installation and fixed-set benchmark flags
  (`docs/pr-review.md`). (#457, #460)
- `scripts/gates.sh` verified and pinned `v0.18.0` downloads; CI removed the temporary
  `ubuntu-26.04` canary leg, moved Rust fuzzing weekly and added Dependabot coverage for
  root pip requirements files. (#456, #458, #459)
- `scripts/gates.sh` keeps its `v0.18.0` pin on the `v0.19.0` tag and moves in the
  follow-up pull request once `v0.19.0` downloads are verified.

# v0.18.0

22 December 2026

No breaking changes since `v0.17.0`. Adds the `release-binary-preflight.yml` reusable
workflow, PuTTY private-key detection in `secrets-scan` and explicit naming of Anthropic
billing refusals in PR-review transport errors, with no reusable workflow inputs, outputs
or job IDs removed or renamed.

Changes:

- Added `release-binary-preflight.yml` so callers can run the binary release manifest
  check on pull requests and `main` before tagging a release. (#446)
- `secrets-scan` now reports PuTTY private key files (`.ppk`) and documents the
  `pull_request_target` caller configuration (`docs/secrets-scan-consumers.md`). (#447,
  #448)
- `binary-release` refuses archive member names that collide when ASCII case is folded,
  and `audit-binary-canaries` aligns its ZIP header, flag, extra-field and entry-boundary
  checks with the release reader. (#445, #449)
- PR-review transport in both Python (`scripts/pr_review_runtime.py`) and Rust
  (`src/pr_review/http.rs`, `src/pr_review/redact.rs`) now names complete,
  Content-Length-verified Anthropic HTTP 400 and 402 billing refusals as
  `anthropic_billing_refused` instead of generic `http_400`, keeping stderr redaction
  unchanged and raw remote text out of `ReviewError`. (#454)
- `scripts/install.sh` reads zsh's `ZDOTDIR` without opening file descriptor 3. (#450)
- `docs/binary-consumers.md` adds a side-by-side release and `dry-run: true` permissions
  guide by mode and job, pinned by a contract test. (#452)
- `scripts/gates.sh` verified and pinned `v0.17.0` downloads; `canaries.json` refreshed
  all 5 release families; SonarCloud coverage import pinned to `a49aac95`; Windows Python
  tests resolve `bash` via `_find_bash()`. (#443, #444, #451, #453)
- `scripts/gates.sh` keeps its `v0.17.0` pin on the `v0.18.0` tag and moves in the
  follow-up pull request once `v0.18.0` downloads are verified.

# v0.17.0

20 December 2026

No breaking changes since `v0.16.0`. `release-binary.yml` gains 2 optional inputs, both
empty by default, and no reusable workflow inputs, outputs or job IDs or names were
removed or renamed.

Changes:

- `release-binary.yml` accepts `extra-assets-artifact` and `extra-assets`, so a caller can
  attach files its own earlier job built in the same run, such as an MCP bundle, to a
  binary release. Before anything is hashed or uploaded the workflow refuses unsafe,
  repeated, reserved, missing, empty, non-regular or unlisted files. Each extra file is
  listed in `SHA256SUMS`, is a subject of the provenance attestation and is attached with
  the fixed assets. For an extra asset the attestation shows only that the workflow
  received those bytes from an artefact of the same run, not that this policy built,
  audited or checked them ([Using the Rust binary release workflow](docs/binary-consumers.md)).
  With both inputs empty the release is unchanged. (#441)
- The inputs need a policy commit whose `scripts/gates.sh` pins `v0.17.0` or later, the
  first release with `publish-binaries --extra-asset`. The `v0.17.0` tag still pins
  `v0.16.0`; the pin moves in the pull request that verifies the `v0.17.0` downloads. With
  an earlier pin, a release or dry run that sets the inputs fails as soon as the extra
  assets are validated, before anything is hashed, attested or uploaded. (#441)
- `scripts/gates.sh` fetches and verifies the `v0.16.0` binary instead of `v0.15.1`, so the
  release gates and the PR review guard run the betterleaks 2 code `v0.16.0` described.
  (#437)
- A secrets scan `filter`, scoped by `finding.rule_id`, may drop an exact published
  non-secret placeholder or a government agency's own identifier, compared with `==`
  ([Secrets scan](docs/secrets-scan-consumers.md)). The
  [betterleaks 2 move](docs/secrets-scan-consumers.md#moving-from-betterleaks-1-to-2) now
  has `pull_request_target` callers load the new `.gitleaks.toml` with betterleaks 2.0.3
  before merging the pin. (#437)
- Pinned the SonarCloud coverage import to a newer reader commit and added a listing badge
  to the README. (#438, #440)

# v0.16.0

19 December 2026

Breaking for secrets scan callers. The `secrets-scan` action now runs betterleaks
`2.0.3` instead of `1.10.1`, and its `rules.toml` changed. A caller's `.gitleaks.toml`
must use betterleaks 2 syntax (`prefilter`, `filter` and `[extend]`; no `[[allowlists]]`
or rule `entropy`), and `.gitleaksignore` must hold SHA-256 value fingerprints instead of
`commit:file:rule:line` entries. Move in the order
[Moving from betterleaks 1 to 2](docs/secrets-scan-consumers.md#moving-from-betterleaks-1-to-2)
gives. No reusable workflow inputs, outputs or job IDs or names changed since `v0.15.2`.

Changes:

- Moved the secrets scan action and the PR review guard to betterleaks `2.0.3`. The scan
  pipes `git log -p` into `betterleaks stdin --git-diff`, the gate passes
  `--no-allow-signatures` and each scan names the commit's `.gitleaksignore` with
  `--ignore-file`. `rules.toml` keeps the 4 Australian rules, copies 6 rules betterleaks 2
  dropped and keeps the 1.10.1 versions of 5 rules it narrowed under a `-v1` id. The guard
  keeps its dual scan, translating Gitleaks 8.30.1's pinned rules to betterleaks 2 syntax
  at capture. (#435)

# v0.15.2

19 December 2026

No caller-facing workflow inputs, outputs or job IDs or names changed since `v0.15.1`.

Changes:

- Preserved the shell exit status and avoided unbound `tmp_dir` expansion in `scripts/gates.sh` when `release_policy_bin` runs its `EXIT` cleanup trap under `set -u`. (#433)
- Ported the remaining contract and workflow tests (`docs_policy_workflow`, `entry_points` and `gate_calls`) to Rust integration tests. (#432)
- Verified measured SonarCloud coverage from existing CI reports and refreshed binary and Python release canary evidence for `v0.15.1`. (#430, #431)
- Refreshed pinned CodeQL and release-verification dependencies, verified `v0.15.1` downloads and used the pinned Rust toolchain in CI. (#426, #427, #428)

# v0.15.1

16 December 2026

Use `release-policy pr-review benchmark` from v0.15.1 or later to benchmark the
current review engine. The command now hashes the 3 Python files the engine
still uses. The v0.15.0 command expects a retired script.

- The review workflow uses the pinned v0.15.0 binary for capture, publication
  and central summaries. The review engine runs `scripts/pr_review_agent.py`.
  Workflow inputs, outputs and job names are unchanged.
- If you called the retired Python commands directly, use the
  [Rust CLI equivalents](docs/rust-cli.md) for capture, publication,
  measurements, public reviews and benchmarks.
- The Python error formatter checks each run of hashes once whilst retaining
  the existing spacing of workflow commands in logs.
- The binary canary now records [the v0.15.0 release run](https://github.com/ryanduguid/release-policy/actions/runs/49575693136).

# v0.15.0

Released 16 December 2026.

No caller-facing workflow inputs, outputs or job IDs/names changed since `v0.14.0`. Callers upgrading past the retired shell audit scripts (`scripts/rustsec_lanes.sh`, `scripts/audit_lockfiles.sh`, `scripts/audit_binaries.sh`, `scripts/audit_binary_canaries.sh`, `scripts/admitted_linkage.sh` and `scripts/audit_python_deps.sh`) or retired Python scripts (`scripts/check_docs_policy.py` and `scripts/attribution_status.py`) must invoke the corresponding `release-policy` subcommands via `scripts/gates.sh` instead (`docs/rust-cli.md`). Existing `scripts/pr_review*.py` scripts and `pr-review` workflows stay intact for parity until a follow-up cut-over once `v0.15.0` publishes.

Changes:

- Cut `scripts/gates.sh` (pinning `v0.14.0` with all 6 archive and executable SHA-256 digests), `.github/workflows/release-binary.yml`, `.github/workflows/release-python.yml` and `.github/workflows/ci.yml` over to the native `release-policy` audit subcommands (`admitted-linkage`, `audit-binaries`, `audit-binary-canaries`, `audit-lockfiles` and `audit-python-deps`) and retired the 6 shell audit scripts (`scripts/rustsec_lanes.sh`, `scripts/audit_lockfiles.sh`, `scripts/audit_binaries.sh`, `scripts/audit_binary_canaries.sh`, `scripts/admitted_linkage.sh` and `scripts/audit_python_deps.sh`). (#417)
- Cut `.github/workflows/docs-policy.yml` and `docs/attribution-policy-stage2.yml` over to the pinned `v0.14.0` `release-policy` binary via `scripts/gates.sh` (removing Python setup from both) and retired `scripts/check_docs_policy.py`, `scripts/attribution_status.py` and their Python test files; added `tests/rust/data/check_docs_policy_parity.json` (36 frozen parity cases) and `tests/test_docs_policy_workflow.py`. (#418)
- Refreshed `canaries.json` with verified release evidence for all 4 tagged release families: `archive` (`accounting-excel-toolkit/v1.0.3`, run `49227498138`), `binary` (`v0.14.0`, run `49512268111`, policy `20253333217c4307e6a2d64f265a69a3627b3d30`), `python` (`aus-accounting-mcp/v0.15.0`, run `48951707199`, policy `c86cd15102fbf27987a4559ba0128053d2483f8e`) and `skills` (`v0.13.0`, run `49227410866`). (#419)
- Added native Rust `release-policy pr-review` (alias `pr_review`) subcommands `measurements`, `capture`, `publish`, `fail`, `public` (`gate`, `capture` and `summary`) and `benchmark` porting `scripts/pr_review_measurements.py`, `scripts/pr_review_receipts.py`, `scripts/pr_review.py`, `scripts/pr_review_public.py` and `scripts/pr_review_benchmark.py` with byte-exact differential parity and zero new crate dependencies. (#420, #421, #422)

# v0.14.0

Released 15 December 2026.

No caller-facing workflow inputs, outputs or job IDs/names changed since `v0.13.0`. Existing audit shell scripts and `v0.10.0`-pinned reusable workflows stay intact for parity until a follow-up cut-over once `v0.14.0` publishes.

Changes:

- Added native Rust CLI subcommands `audit-lockfiles`, `audit-binaries`, `audit-binary-canaries`, `admitted-linkage` and `audit-python-deps` (with underscored aliases) porting the 6 CI audit shell scripts (`scripts/rustsec_lanes.sh`, `scripts/audit_lockfiles.sh`, `scripts/audit_binaries.sh`, `scripts/audit_binary_canaries.sh`, `scripts/admitted_linkage.sh` and `scripts/audit_python_deps.sh`) with pure-Rust safe archive extraction, in-process linkage checks and native `uv.lock` workspace resolution, and zero new crate dependencies. (#415)
- Added regression coverage for fine-grained `github_pat_` token redaction across Python and Rust gates (`tests/test_pr_review.py`, `tests/test_attribution_status.py`, `tests/rust/attribution_status.rs` and `tests/rust/gates_github.rs`) and fail-closed remote tag-target rechecks before draft release publication (`src/publish/flow_tests.rs`). (#409)
- Added the `deps.rs` dependency status badge to `README.md`. (#410)
- Updated pinned workflow actions (`astral-sh/setup-uv` from `v10.4.0` to `v10.4.2` in `.github/workflows/ci.yml`, `.github/workflows/pr-review.yml` and `.github/workflows/release-python.yml`, and `taiki-e/install-action` from `v2.90.13` to `v2.90.19` in `.github/workflows/mutation-score.yml`) and Rust dependencies (`jiff` `1.1.1`, `ureq` `3.6.0`, `fancy-regex` `0.21.0`, and `ruff_python_parser`, `ruff_python_ast` and `ruff_text_size` `0.0.24`, syncing `fuzz/Cargo.lock`). (#411, #412, #413)

# v0.13.0

Released 14 December 2026.

No caller-facing workflow inputs, outputs or job IDs/names changed in the existing workflow families since `v0.12.1`. Callers who want documentation policy checks can pin the new `docs-policy.yml` family to `v0.13.0`'s commit; see [docs/docs-policy-consumers.md](docs/docs-policy-consumers.md).

Changes:

- Added the reusable documentation policy workflow `.github/workflows/docs-policy.yml` (inputs `config`, `changed-from` and `json-output`) and the `release-policy check-docs-policy` command (`src/check_docs_policy*.rs`, with the `scripts/check_docs_policy.py` port kept in parity). It checks required files, folder indexes, local Markdown links, required headings, ownership coverage and change-impact rules from a versioned `docs-standard.json`, supports legacy baselines shared between the workflow and the CLI, and rejects unknown fields, duplicate keys, `..` components and symbolic links before writing. `src/pin_families.rs` tracks `docs-policy` as a re-pin family. (#400)
- Published the verified mutation score for `llms.txt` validation as a README badge linked to `.github/mutation-score/report.md`, and added the manual `mutation-score.yml` workflow for later measurements. (#407)

# v0.12.1

Released 11 December 2026.

No caller-facing workflow inputs, outputs or job IDs/names changed since `v0.12.0`. Binary release callers hitting `unzip: command not found` on Windows runners should move their pin to `v0.12.1`.

Changes:

- Fixed Windows archive extraction when runner images omit `unzip`: bumped `taiki-e/install-action` from `v2.90.11` to `v2.90.19` across `.github/workflows/ci.yml` and `.github/workflows/release-binary.yml`, added `_release_policy_extract_zip()` with a `7z` fallback and fail-closed error path in `scripts/gates.sh` (`tests/test_gates.sh`), and re-pinned `.github/workflows/release.yml`. (#405)
- Hardened `scripts/pr_review.py` `scan_context()` against binary-magic stdin sniffing (padding stdin 32,776 bytes past offset-0 and high-offset signatures including `%PDF-`, `MZ`, `PK`, `DICM@128`, `ustar@257` and `CD001@32769`) and working-directory `.gitleaksignore`/`.betterleaksignore` files (running Betterleaks in a fresh empty temporary directory whilst resolving path-bearing and bare scanner names via `shutil.which` beforehand, with paired clean/dirty and unisolated-control regressions in `tests/test_pr_review.py`). (#404)

# v0.12.0

Released 11 December 2026.

No caller-facing workflow inputs, outputs or job IDs/names changed in `release-python.yml` since `v0.11.0`. Python release callers moving their pin to `release-python.yml` must pass live OSV-Scanner dependency auditing on `uv.lock` in the `test` job (fail-closed, no exclusions), `twine check --strict` on the built wheel and sdist, and `check-wheel-contents --no-config` on the built wheel in the `candidate` job.

Changes:

- Added Python supply-chain vulnerability auditing and packaging gates across `release-python.yml` and repository CI: SHA256-pinned OSV-Scanner (`scripts/install_osv_scanner.sh`, `scripts/audit_python_deps.sh`, fail-closed with a policy-controlled empty configuration, explicit lockfile parser selection, `--no-resolve`, no call analysis and aggregate reporting) runs before `pytest` in `release-python.yml` and in a read-only `python-audit` CI job; the isolated `candidate` job runs `twine check --strict` on the wheel and sdist and `check-wheel-contents --no-config` on the wheel from hash-pinned `requirements-python-check.txt` (verified wheel-only on Python 3.14 and 3.15); `src/pin_families.rs` tracks root-level `requirements-*.txt` lockfiles referenced by workflows so changes to `requirements-python-check.txt` register a `release-python` re-pin, with regression coverage in `tests/test_wheel_inspection.py`, `tests/test_audit_python_deps.py`, `tests/test_python_workflow.py` and `tests/rust/pin_families.rs`. (#402)
- Hardened synthetic-secret redaction and added runtime-assembled synthetic-secret regression coverage across Python, Rust and Bash gates: `scripts/pr_review.py` scrubs GitHub token families (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`) and Anthropic keys even when the key is empty or echoed tokens differ, redacts before 4,096-character truncation and flattens newlines whilst neutralising `::` workflow commands; `tests/test_pr_review.py`, `tests/rust/gates_github.rs`, `tests/rust/attribution_status.rs` and `tests/test_secrets_scan.sh` verify that synthetic secrets never leak to stdout or stderr. (#401)

# v0.11.0

Released 10 December 2026.

No workflow input, job name or output changed since `v0.10.0`. Callers on older pins upgrading past the retired `.github/ci/check_gates.py`, `scripts/build_skill_bundle.py`, `scripts/binary_release.py`, `scripts/commit-msg` or `scripts/publish_*.sh` scripts must run the corresponding `release-policy` subcommand instead (`docs/rust-cli.md`), and hook installations must copy `.githooks/commit-msg`.

Changes:

- Cut `scripts/gates.sh` (pinning `v0.10.0` with all 6 archive and executable SHA-256 digests) and the release workflows (`.github/workflows/publish-archives.yml`, `.github/workflows/release-binary.yml` and `.github/workflows/release-python.yml`) plus `scripts/build_binary.sh` and `scripts/admitted_linkage.sh` over to the native `publish-archives`, `publish-binaries`, `publish-python`, `build-skill-bundle` and `binary-release` subcommands. Extracted `scripts/install_pr_review_scanner.sh` for `.github/workflows/pr-review.yml`. (#388, #389, #390)
- Switched self-CI (`.github/workflows/ci.yml`) to test and gate against the source-built `release-policy` binary (expanding `tests/rust/skill_bundle.rs` to 10 test groups) and simplified Rust, Python, shell, workflow and documentation code across the repository. Precompiled `--exclude` globs once per run in `src/egress.rs` and cached `wheel_stem`'s separator regex in `src/release.rs`. (#389, #390)
- Retired the superseded scripts, tests and parity harnesses replaced by the Rust binary: `.github/ci/check_gates.py`, `scripts/build_skill_bundle.py`, `scripts/binary_release.py`, `scripts/commit-msg`, `scripts/publish_archives.sh`, `scripts/publish_binaries.sh`, `scripts/publish_common.sh`, `scripts/publish_python.sh`, `tests/parity/{check_gates,skill_bundle,binary_release}.py`, `tests/test_{check_gates,binary_release}.py` and `tests/test_publish_releases.sh`. (#388, #389, #390)
- Updated `canaries.json` with verified release evidence for `archive` (`accounting-excel-toolkit/v1.0.2`, run `47760153581`, policy `e645c9aec7653b7d01ced6a3745d4ec4452565f2`), `python` (`aus-accounting-mcp/v0.14.2`, run `47945205123`, policy `e645c9aec7653b7d01ced6a3745d4ec4452565f2`) and `binary` (`v0.10.0`, run `47750399058`, policy `a539c2d9a34ceacee1fb5e84915c3bc426d542e8`). (#388, #391)
- Updated pinned workflow actions (`github/codeql-action` to `v4.39.5` and `taiki-e/install-action` to `v2.90.11`) and Rust dependencies (`sha2` `0.11.3`, `toml` `1.2.3+spec-1.1.0`, `jiff` `1.0.3`, `windows-sys` `0.101.0`, `clap` `4.6.10` and `serde`, `serde_core` and `serde_derive` `1.0.230` replacing yanked `1.0.229`, syncing `fuzz/Cargo.lock`). (#392 to #398)

# v0.10.0

Released 7 December 2026.

No workflow input, job name or output changed since `v0.9.0`. Pre-`v0.8.0` `release-python.yml` callers upgrading past retired Python helpers must run `"$RELEASE_POLICY" python-release verify-candidate` via `policy/scripts/gates.sh`, and callers still running `scripts/verify_pypi.py` or `scripts/repin_issue.py` must call `"$RELEASE_POLICY" verify-pypi` or `repin-issue` instead (`docs/pypi-publishing.md`).

Changes:

- `release-policy` adds the native `publish-archives`, `publish-binaries` and `publish-python` subcommands matching `scripts/publish_archives.sh`, `scripts/publish_binaries.sh` and `scripts/publish_python.sh`. Live publishing callers keep the shell scripts until a later release cuts over once `v0.10.0` is published. (#386)
- Replaced the 18 ported gate and helper functions in `scripts/gates.sh` (removing its last inline Python helper, `derive_archive_metadata`) with direct `release-policy gates` calls (after clearing `RELEASE_POLICY_BIN`) in the 5 reusable release workflows and `scripts/publish_common.sh`, leaving only `release_policy_bin`, `gate_required_checks` and `validate_release_inputs` in `scripts/gates.sh`. `tests/test_gate_calls.py` pins all 34 gate calls across those workflows and `scripts/publish_common.sh`. (#382, #383, #384)
- Retired the superseded Python policy scripts, tests and parity harnesses whose Rust commands already match them: `check_canaries.py`, `check_egress.py`, `check_reviews.py`, `verify_skills.py`, `pin_families.py`, `repin_issue.py`, `verify_pypi.py`, `build_release_archives.py`, `git_revision.py`, `required_checks.py` and `fuzz/policy_parsers.py`. Remaining coverage moved to `tests/rust/` and `tests/coverage/measure.sh`, CI and `hook-coverage.yml` run the native checks, and `.githooks/commit-msg` now matches `scripts/commit-msg`. (#378, #379, #380, #381, #385)
- `.github/workflows/ci.yml` runs `release-policy check-llms` on `llms.txt`, and `canaries.json` records `v0.9.0` as the binary canary's evidence. (#378, #386)

# v0.9.0

Released 6 December 2026.

No change a caller must act on when it moves its pin: no workflow input, job name or output changed. The shell script `scripts/gates.sh` remains the live gate; the workflows switch to the binary in a later release.

Changes:

- `release-policy gates` ports the gates of `scripts/gates.sh` to the binary, with the shell functions' positional arguments, messages and exit status. The single gates are `tag-format`, `component-identity`, `annotated-tag`, `tag-commit-matches`, `notes-header`, `clean-tree` and `archive-metadata`, the skill-archive checks `skill-archives` and `validate-skill-archives`, and the GitHub gates `main-matches`, `main-contains` and `no-existing-release`, which call `gh` as the shell does. The composites `release`, `archive-release` and `release-inputs` run them in the shell's order and write the step outputs to `GITHUB_OUTPUT`. Where the binary is stricter than the shell, `docs/rust-cli.md` lists the difference. (#371, #373, #374, #375)
- `release-policy check-llms` checks that a repository's `llms.txt` keeps its layout, links and facts true, without using the network. (#372)
- The release gate tests now fail 2 adjacent gates at once, so the order of the composites is pinned by message and not only by pass or fail, and `docs/rust-cli.md` states the lone `-`, unknown parser and hyphen-led prefix differences of the composites.
- The Rust dependency checks use cargo-audit 0.23.0. (#370)
- The archive canary moved to Accounting Excel Toolkit, and `pin-lag` now reports a consumer with no matching pin instead of ending silently. (#369)

# v0.8.0

Released 4 December 2026.

Changes a caller must act on when it moves its pin:

- `release-python.yml` runs the build in 2 jobs. 'gate and build distribution' builds the distribution and 'verify build and freeze candidate' re-derives the release inputs on a fresh runner, checks the raw build artefact and freezes the candidate, with no Python or consumer code. The job that was 'gate and build exact candidate' no longer exists, so a `required-checks` selector or branch protection rule naming it must change. (#358)

Other changes:

- `release-policy verify-crate` checks a published crate against the SHA-256 approved for its release, using the crates.io index. It refuses an absent, duplicate, yanked or mismatched version. (#365)
- `release-policy build-skill-bundle` is `scripts/build_skill_bundle.py` as a native subcommand. (#365)
- `release-binary.yml` accepts an optional `dry-run` input that rehearses the checks, builds, admission, SBOMs and attestation checks without creating a tag or release. `binary-release` also refuses NUL bytes and PAX headers in tar archives, trailing slashes and drive-letter escapes in archive member names. (#359)
- `release-python.yml`, `scripts/gates.sh` and the attribution repin workflow call the published v0.7.0 binary instead of the Python scripts. `scripts/python_release.py` is retired. (#358, #366)
- The README banners use platinum in place of ivory. (#367)

# v0.7.0

Released 1 December 2026.

New subcommands and a faster start-up; no change a caller must act on.

- `release-policy check-gates` is `.github/ci/check_gates.py` as a native subcommand. (#350)
- `release-policy commit-msg` checks a commit message and the commit's identities for AI authorship credit, with the same rules, report and exit code as the Python check in `.githooks/commit-msg`. `scripts/commit-msg` is a hook that runs it and needs no Python, and starts in 55 ms instead of 669 ms. (#348, #351)

# v0.6.0

Released 30 November 2026.

Changes a caller must act on when it moves its pin:

- `pr-review.yml` reviews with Claude through Anthropic's API. Its optional secret `OPENROUTER_API_KEY` is now `ANTHROPIC_API_KEY`: a caller that passes the old name must rename it. The review job is now named 'Claude Opus and Sonnet review', so a `required-checks` selector or branch protection rule naming the old job must change too. (#320)
- `release-binary.yml` also refuses an admitted executable that contains an unsound or yanked crate, as well as a vulnerable one. (#314)
- `virustotal-release.yml` scans assets up to 650 MB through VirusTotal's large-file upload, instead of refusing any over 32 MB, and refuses a private repository, which VirusTotal does not accept. (#324, #326)

Other changes:

- `release-policy` gains the native subcommands `repin-issue`, `binary-release` and `verify-pypi`, with the same flags, exit codes and output as `scripts/repin_issue.py`, `scripts/binary_release.py` and `scripts/verify_pypi.py`. The reusable workflows still call the scripts. (#334)
- The `release-policy` executables are built with symbols stripped, and `release-binary.yml` warns when a consumer's `[profile.release]` does not strip them. (#328)
- Relicensed Ryan Duguid's original work under Apache-2.0. Earlier releases keep their original terms.
- The `subcontractor-accounting-v1` skill-pack verifier (`verify_skills.py` and `release-policy verify-skills`) accepts the native crate `tools/accounting-skills` as the validation program once `scripts/validate_validation.py` is gone, and runs `cargo run --locked --bin accounting-skills -- validate-validation` from it. A consumer that keeps the script runs it as before; one with neither still fails.

# v0.5.0

`release-binary.yml` builds 2 more targets natively: Intel macOS
(`x86_64-apple-darwin`) and Windows arm64 (`aarch64-pc-windows-msvc`). A
release now holds 17 assets instead of 13. Every target is required: no input
leaves one out, so a consumer that moves its pin must build and pass its tests
on all 6, or stay on v0.4.0's commit. (#295)

`scripts/install.sh` (Linux and macOS) and `scripts/install.ps1` (Windows)
install a `release-binary.yml` release in one command. Each verifies
`SHA256SUMS` and the archive against the release's provenance, then the
archive's digest, before it installs anything; a failure installs nothing.
They pin neither the tagged commit nor the policy commit, so the manual check
in the binary guide remains the stronger one (#294). The opt-in
`--modify-path` (`install.sh`) or `-ModifyPath` (`install.ps1`) adds the
install directory to `PATH`: one line in the shell's startup file, or the user
`Path` on Windows (#295). `install.sh` picks the arm64 build under Rosetta,
finds a `ZDOTDIR` that `~/.zshenv` sets without exporting and accepts operands
after `--`; `install.ps1 -ModifyPath` refuses a folder holding `;` or `%`
(#300).

The new `release-policy init` command writes a repository's
`.github/workflows/release.yml` for a Python package, a Rust binary or a
source archive. It works offline, pins the caller to v0.4.0's commit and lists
what is left for the owner; `docs/quickstart.md` covers it (#296). Because it
pins v0.4.0, a binary caller it writes builds 4 targets, not 6. It refuses a
run anywhere but the top of a Git work tree (#298), an existing file unless
`--force`, a link on the path and a required check that names the workflow it
writes, on Windows through a hard link too (#300), and there it refuses a name
it cannot identify instead of accepting it (#301).

`.github/actions/secrets-scan` is a composite action that is the whole body of
a consumer's `secrets` job. It installs a pinned betterleaks release and scans
with shared rules for credentials and client identifiers, reading
`.gitleaks.toml` and `.gitleaksignore` from Git objects, never the work tree.
A pull request is scanned twice: with its own configuration, then with the
base's and inline allow comments ignored. Every scan passes `--text`, so a
file holding a NUL byte is no longer skipped. Consumers keep a byte-identical
mirror of the shared rules for local scans, and the action fails on a mirror
that differs. Callers pin a release tag's commit with the version in a
trailing comment, so Dependabot proposes the next release. The action accepts
`pull_request_target`; no consumer uses it yet. A weekly workflow here files
an issue when betterleaks has a newer release. `docs/secrets-scan-consumers.md`
is the guide. (#302)

The scan that guards what PR review sends to a model now runs Betterleaks
1.10.1 in place of Gitleaks 8.30.1: once with Gitleaks 8.30.1's rule file and
once with Betterleaks' rules, and a finding in either stops the request. A
line marked `gitleaks:allow` no longer passes the scan. The scripts'
`--gitleaks` option is now `--betterleaks`, and a snapshot stamped
`gitleaks/8.30.1` fails verification. The workflow now also downloads
Gitleaks' rule file from `raw.githubusercontent.com`, and a failed download
stops the review. `pr-review-central.yml` calls the workflow at a pinned
commit, so nothing changes until that pin moves. (#303)

Codecov's project check now fails below 100% and `main` requires it, so a pull
request cannot merge whilst Codecov is down, and one from a fork cannot merge
at all, because the upload job skips forks (#297, #299).

`canaries.json` records the v0.4.0 release run as the binary family's evidence
(#293). `release.yml` and the disposable binary canary now call
`release-binary.yml` at #310's merge commit, including the later pinned build-tool update, so the live canary audit fails
for the binary family until v0.5.0's release run is recorded.

Moving a binary pin to this release can fail a release that passed before:
the consumer's code and tests must build and pass on all 6 targets. No other
family changed since v0.4.0; `scripts/pin_families.py <old-commit>
<new-commit>` names the families that changed.

Dependency updates through #310 also update Rust dependencies, lint tools and
pinned GitHub Actions (#304 to #307 and #310).

The `release-policy` executable ships for all 6 targets and gains `init`. The
workflows still run the Python scripts. The executable uses jiff in place of
chrono, which RustSec marked unmaintained (RUSTSEC-2026-0543) and the release
audit refuses (#311).

Known issues: the installers have not been run live on macOS or Windows on Arm,
and `init`'s hard-link check has not been run on FAT, exFAT or network
volumes. The secrets scan does not read text in another encoding, such as
UTF-16, or compressed files. No hosted run has yet exercised the PR review
scan's 2 downloads. The macOS archives are not notarised, and the
binary guide gives no Gatekeeper advice; a copy downloaded through a browser
may be blocked (not tried on a Mac). `virustotal-release.yml` uploads one
asset every 16 seconds and stops after 30 minutes, so it cannot scan a release
of more than about 100 assets. The version check in `release-archive.yml` and
`release-binary.yml` accepts a `VERSION` file that Git does not track or that
is a symbolic link to another file in the checkout, and reads an oversized one
whole before refusing it; the Python family refuses all 3.

# v0.4.0

v0.4.0 is licensed under the [Ryan Duguid Public Attribution Licence, Version 1.0](https://github.com/ryanduguid/release-policy/blob/v0.4.0/LICENSE)
(LicenseRef-Duguid-Public-Attribution-1.0): the FSL-1.1-ALv2 text with a
public attribution condition. A copy, port or derivative made available
outside your organisation must credit Ryan Duguid publicly; internal use is
exempt, and the condition does not apply to a version's Apache-2.0 licence.
Released versions keep their licence. (#265, #266, #267)

`release-binary.yml` builds 2 more targets natively: Linux arm64
(`aarch64-unknown-linux-musl`) and macOS arm64 (`aarch64-apple-darwin`).
`binary` can name several Cargo binary targets, and the new `data-files` input
ships run-time files beside them. A release now holds 13 assets instead of 9.
Intel macOS is not built. (#278)

The binary family runs Syft, rustup and `cargo-audit` in a read-only `admit`
job, and the publisher admits each archive again (#258). Any RustSec advisory
in the executables' embedded dependency lists, informational ones included,
refuses the release; there is no ignore list (#231). The build sets
`RELEASE_SOURCE_COMMIT` to the released commit (#286), and path arguments
outside the runner's directories are refused (#230).

`release-skills.yml` gains an optional `skill-archives` input that ships each
listed skill as its own upload ZIP, listed in `SHA256SUMS` and covered by the
provenance attestation; a skill ZIP over 32 MB refuses the release (#288).
A single `<parent>/*` line ships every skill directory directly in that
parent instead, built the same way and released together as one
`<stem>-<version>-skills.bundle.zip` asset; a parent line mixed with other
lines, or an unsafe, missing or file-only parent, or one holding a symbolic
link or submodule, refuses the release (#291).
Source archives are now built from the tagged commit's tree, so a component
moved or removed since can still be archived (#257).

Every release family's run summary lists its assets, their SHA-256 digests
and the `gh attestation verify` command (#273). The gate runners stop at any
failed gate even when called as a condition (#279), and the first gate refuses
an expected commit that is not a full SHA (#282). The PyPI guide adds a
`pypi-readback` job that fails unless PyPI serves exactly the built files,
with provenance from your `release.yml` at the release commit (#290).

The attribution check refuses the trailer forms current tools write (#270,
#272). Its guide tells public consumers to allow `pull_request_target` before
GitHub blocks it by default on 2 December 2026 (#260).

The live canary audit admits a consumer pin that is off `main` when a locked
release tag of this repository reaches it and a commit on `main` carries the
same tree, and names that commit as the repin target (#248). The weekly
RustSec audit of release executables runs in a job of its own, so a failing
pin check no longer skips it, and checks each archive against `SHA256SUMS` and
its provenance first (#256); it now audits each binary canary's recorded
release (#278). CI and CodeQL runs outside pull requests are grouped by
commit, so a later merge no longer cancels an earlier commit's run on `main`
(#289). The Snyk workflow, its policy file and its README badge are removed
(#243).

`canaries.json` records new consumer releases at `ca5492b` for the archive,
Python and skills families, whose missing evidence has failed the weekly live
audit. The binary family now records this repository's pin to #291's merge
commit with the v0.3.0 run as its evidence, so the audit will fail at least
until v0.4.0's release run is recorded.

New guides cover verifying a downloaded release (#244) and what
release-policy is, when another tool fits better and which SLSA level it is
designed for (#274). Each consumer guide shows its full caller and the command
that prints the latest release commit (#284).

Moving a pin to this release can fail a release that passed before: binary
consumers' code and tests must build and pass on all 4 targets, a RustSec
advisory refuses the release, and more attribution trailers are refused.
`scripts/pin_families.py <old-commit> <new-commit>` names the families that
changed.

The `release-policy` executable ships for the same 4 targets. The workflows
still run the Python scripts. The executable now prints floats as Python's
`repr` does, and a failed write to stdout or stderr fails the run (status 120
for output still pending at exit) instead of exiting with the normal code, as
the scripts do (#228).

Known issues: the macOS arm64 archives are not notarised, and the binary guide
gives no Gatekeeper advice; a copy downloaded through a browser may be
blocked (not tried on a Mac). `virustotal-release.yml` uploads one asset every
16 seconds and stops after 30 minutes, so it cannot scan a release of more
than about 100 assets; a pack that lists every skill on its own
`skill-archives` line can pass that limit, so use the `<parent>/*` form. The version check in
`release-archive.yml` and `release-binary.yml` accepts a `VERSION` file that
Git does not track or that is a symbolic link to another file in the
checkout, and reads an oversized one whole before refusing it; the Python
family refuses all 3.

# v0.3.0

Relicensed from Apache-2.0 to FSL-1.1-ALv2 (Functional Source License, with
Apache-2.0 as the future licence). Released versions keep their licence.

Added `release-binary.yml`, a reusable release family for Rust components:
tested Linux musl and Windows executables with SBOMs and attestations,
published with the source archives under one tag.

First release with the `release-policy` executable, built and published by
`release-binary.yml` itself. The workflows still run the Python scripts.

# v0.1.0

The repository's [GitHub Releases](https://github.com/ryanduguid/release-policy/releases) page is the canonical release history. A separate changelog is intentionally not maintained.

Initial module: release-readiness gates (`scripts/gates.sh`), the
packaged-Python reusable release workflow, module CI, and consumer
documentation. Governed by ADR-0001.
