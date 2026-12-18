# Wave 2 Rust port notes

This document records the Wave 2 Rust port of `scripts/repin_issue.py`,
`scripts/binary_release.py` and `scripts/verify_pypi.py` into the
`release-policy` binary.

## Parity contract

Each ported command preserves the Python script's CLI flags (plus underscored
aliases on the command name), exit codes, standard output bytes, standard error
behaviour, created/extracted files, Unix mode bits, HTTP request paths and
`Accept` headers and external tool arguments (`git`, `gh` and `python -m
pypi_attestations`). Runtime refusals exit `1`; CLI usage errors exit `2`.

## Item correspondence

| Python source | Rust target | Notes |
| --- | --- | --- |
| `scripts/repin_issue.py` | `src/repin_issue.rs`, `src/main.rs` (`RepinIssue`) | Ports `WORKFLOW`, `ACTION`, `ACTION_DIRECTORY`, `BASELINE`, `TITLE`, `BOT`, `MAX_ISSUE_PAGES`, `canonical_digest`, `system_git`, `system_gh`, `pin_is_current`, `unchanged_since`, `prepare`, `issue_body`, `open_issues`, `publish` and `prepare`/`publish` CLI subcommands. |
| `scripts/binary_release.py` (retired) | `src/binary_release/`, `src/main.rs` (`BinaryRelease`) | Ports constants (`MAX_MEMBERS`, `MAX_MEMBER_BYTES`, `MAX_ARCHIVE_BYTES`, `MAX_DECOMPRESSED_BYTES`, `DOCUMENTS`, `REQUIRED_DOCUMENTS`, `WINDOWS_SYSTEM_DLLS`, `TARGETS`), `handoff_spec`, `asset_name`, `binaries`, `data_names`, `member_names`, `cargo_package`, `find_documents`, `resolve_path`, `find_data_files`, `package`, `verify`, `smoke`, `needed_libraries`, `macho_linkage`, `linkage`, `toolchain`, `receive`, `sbom_lists`, `handoff_names`, `digests`, `accept`, `trusted_bases`, `confined_path` and all 12 subcommands (`cargo-package`, `toolchain`, `package`, `verify`, `receive`, `smoke`, `linkage`, `macho-linkage`, `sbom-lists`, `digests`, `assets`, `accept`). |
| `scripts/verify_pypi.py` | `src/verify_pypi/`, `src/main.rs` (`VerifyPypi`) | Ports `PYPI`, `INTEGRITY_ACCEPT`, `MAX_RESPONSE_BYTES`, `ATTEMPTS`, `DELAY`, `fetch`/`fetch_with_config`, `certificate_commit`, `verify_attestations`, `verify_publication`/`verify_publication_with` and the `verify-pypi` CLI command. |
| `.githooks/commit-msg` (retired Python check) | `src/commit_msg/`, `src/pyunicodedata.rs`, `src/main.rs` (`CommitMsg`) | Ports `VENDOR`, `DOMAIN`, `AI_NAME`, `CREDIT_VERB`, `BLOCKED_EMAILS`, the 6 line patterns, the prose credit grammar, `comparable`, the comment-marker readings, fences, trailer folding and both identity checks, with the hook's report and exit code. |
| `.github/ci/check_gates.py` (retired) | `src/check_gates/`, `src/main.rs` (`CheckGates`) | Ports `job_key`, `without_comment`, `literal_name`, `block`, `matrix_values`, `reported_names`, `start_job`, `parse_jobs`, `job_ids`, `possible_context`, `workflow_modes`, `gate_kept`, `context_sources`, `base_jobs`, `workflow_file`, `base_workflow_paths`, `git` and `main`, with the script's one-line configuration errors. |
| `scripts/publish_common.sh`, `scripts/publish_archives.sh`, `scripts/publish_binaries.sh` and `scripts/publish_python.sh` | `src/publish/mod.rs`, `src/publish/assets.rs`, `src/publish/flow.rs`, `src/cli_publish.rs`, `src/main.rs` (`PublishCommand`) | Ports asset collection and labelling across all 3 release families, remote tag verification, draft creation, upload, digest/immutability polling, `main-contains` re-check, publication, `gh release verify` / `verify-asset`, draft cleanup on failure and `GITHUB_STEP_SUMMARY` rendering. |
| `scripts/rustsec_lanes.sh`, `scripts/audit_lockfiles.sh`, `scripts/audit_binaries.sh`, `scripts/audit_binary_canaries.sh`, `scripts/admitted_linkage.sh` and `scripts/audit_python_deps.sh` (retired) | `src/audit/{mod,rustsec,extract,extract_zip,canaries,linkage,python_deps,uv_lock}.rs`, `src/cli_audit.rs`, `src/main.rs` (`AuditCommand`) | Ports all 5 CI audit commands (`audit-lockfiles`, `audit-binaries`, `audit-binary-canaries`, `admitted-linkage`, `audit-python-deps`) plus internal RustSec lane logic, pure-Rust safe USTAR/PAX/GNU `.tar.gz` and `.zip` extraction, in-process `binary_release::{linkage,macho_linkage}` calls and native uv workspace `uv.lock` resolution without embedded Python or new crates. |
| `scripts/attribution_status.py` (retired) | `src/attribution.rs`, `src/cli_policy.rs`, `src/cli_checks.rs` | Ports PR snapshot validation, canonical JSON fingerprinting, `0o600` no-symlink snapshot creation, `gh api` status delivery, synthetic token redaction and `prepare`/`finish` subcommands (`docs/attribution-policy-stage2.yml` invokes `v0.14.0` via `scripts/gates.sh`). |
| `scripts/check_docs_policy.py` (retired) | `src/check_docs_policy*.rs`, `src/cli_policy.rs`, `src/cli_checks.rs` | Ports required-path, index, local-link, heading, ownership-coverage and change-impact checks, strict duplicate-key JSON loading, symlink refusal, baseline reading/writing and JSON/text reporting (`.github/workflows/docs-policy.yml` invokes `v0.15.0` via `scripts/gates.sh`). |
| `scripts/pr_review.py`, `scripts/pr_review_public.py`, `scripts/pr_review_measurements.py` and `scripts/pr_review_benchmark.py` (retired) | `src/pr_review/`, `src/cli_pr_review.rs` | Ports PR-review `measurements`, `capture`, `publish`, `fail`, `public` (`gate`/`capture`/`summary`) and `benchmark` subcommands, strict canonical JSON, 700-digit decimal money pricing, Betterleaks dual-rule scanning and API error redaction (`.github/workflows/pr-review.yml` invokes `v0.15.0` via `scripts/gates.sh` for all 4 non-engine jobs whilst retaining `scripts/pr_review_{agent,install,receipts,runtime}.py` for the pinned PR-Agent model job). |

## Test correspondence

| Python tests | Rust tests | Differential parity |
| --- | --- | --- |
| `tests/test_repin_issue.py` (retired; its cases ported under their names) | `tests/rust/repin_issue.rs` | `tests/parity/repin_issue.py` (retired; its `24` answers frozen in `tests/rust/data/repin_issue_parity.json`) |
| `tests/test_binary_release.py` (retired) | `tests/rust/binary_release.rs` | `tests/parity/binary_release.py` (retired; `47` inputs compared, `0` unexplained differences) |
| (none) | `tests/rust/archive_corpus.rs` | `tests/parity/archive_corpus.py` (`440` crafted archives; every one the port accepts extracted alike by `7` readers, `0` mismatches) |
| `tests/test_verify_pypi.py` (retired; its cases ported under their names) | `tests/rust/verify_pypi.rs` | `tests/parity/verify_pypi.py` (retired; its `24` answers frozen in `tests/rust/data/verify_pypi_parity.json`) |
| `tests/test_check_gates.py` (retired) and the consumers' gate tests | `tests/rust/check_gates.rs` | `tests/rust/data/check_gates.json` freezes the `202` parity answers (`tests/parity/check_gates.py` retired) |
| `tests/test_commit_msg_hook.sh` and `tests/test_commit_msg_hook_cases.sh` | `tests/rust/commit_msg.rs` | `tests/rust/data/commit_msg_goldens.json` freezes the `114` Python check answers (`tests/parity/commit_msg_goldens.py` and `tests/test_commit_msg_parity.sh` retired) |
| `tests/test_publish_releases.sh` (retired with `scripts/publish_*.sh`) | `src/publish/tests.rs`, `src/publish/flow_tests.rs` and `tests/rust/publish.rs` | Differential parity against `scripts/publish_*.sh` passed with `0` differences across exit codes, `git`/`gh` call sequences, `create-release.json` payloads, `GITHUB_STEP_SUMMARY` and stdout before retiring the shell scripts. |
| `tests/test_rustsec_lanes.py` (live `cargo-audit` verdicts and CI contract), `tests/test_binary_workflow.py` (workflow and waiver-flag contracts) and `tests/test_audit_python_deps.py` (installer and live `osv-scanner` tests) | `tests/rust/audit_rustsec.rs`, `tests/rust/audit_canaries.rs`, `tests/rust/admitted_linkage.rs`, `tests/rust/audit_python_deps.rs` | Differential parity against the 6 shell scripts passed in Stage 1 (`v0.14.0`); Stage 2 cut `scripts/gates.sh` (`v0.14.0`), `release-binary.yml`, `release-python.yml` and `ci.yml` over to the Rust subcommands and retired the 6 shell scripts. |
| `tests/test_attribution_status.py` (retired; all cases covered in Rust) | `tests/rust/attribution_status.rs` | Standalone `FakeGh` and CLI contract suite; `tests/rust/docs_policy_workflow.rs` guards `docs/attribution-policy-stage2.yml`. |
| `tests/test_check_docs_policy.py` (retired; workflow contract in `tests/rust/docs_policy_workflow.rs`, OS and wrapper cases in Rust) | `tests/rust/check_docs_policy.rs` | `tests/rust/data/check_docs_policy_parity.json` freezes `36` live Python parity answers across clean, finding, baseline, Git change-impact and validation error cases. |
| `tests/test_pr_review_{measurements,public,benchmark,controls}.py` (retired; engine, installer, receipt, terminal-metadata and workflow contract tests remain in `tests/test_pr_review*.py`) | `tests/rust/pr_review_{measurements,core,public,benchmark}.rs` | `tests/rust/data/pr_review_{measurements,core,public,benchmark}_parity.json` freeze live Python parity answers across all `14` measurement cases, `capture`/`publish`/`fail`, `public` (`gate`/`capture`/`summary`), and `benchmark` (`prepare`, loopback REST and `--run`) cases; `scripts/gates.sh` pinned to `v0.15.0`. |
| `tests/test_{attribution_guide,diff_coverage_policy,workflow_security,gate_calls,docs_policy_workflow,init_goldens,virustotal_workflow}.py` (retired) | `tests/rust/{attribution_guide,diff_coverage_policy,workflow_security,gate_calls,docs_policy_workflow,init_goldens,virustotal_workflow}.rs` | Static workflow, gate-call, init-golden and VirusTotal Bash contract suites ported natively with zero new `Cargo.lock` dependencies. |

The commit-msg port keeps `tests/parity/pyunicodedata_tables.py` as CPython
regeneration tooling outside the hook path: its `unicodedata` is the reference
that `src/pyunicodedata.rs` copies. Neither `.githooks/commit-msg`
nor the release archive carries it.

## Intended divergences

- **Argument parsing and error formatting**: `clap` replaces `argparse` (usage
  errors still exit `2`, abbreviated long flags are refused) and runtime errors
  emit one line instead of a traceback: `binary_release: <message>`,
  `verify_pypi: <message>` or `release-policy: <message>` for `repin-issue`
  (whilst `repin-issue publish` preserves the unprefixed stale-main message) and
  `publish-*` (where the `publish_*.sh` scripts exited `64` on wrong argument
  counts and used `jq`/`diff` diagnostics).
- **`verify-pypi` inputs the Python twin handled differently**: a certificate
  holding an empty extension SEQUENCE is skipped (Python refused it as not
  readable; the verifier still chains it to Fulcio); `version` must be the
  integer 1 (Python also took `1.0` and `true`); and a redirect authority is
  lowercased before comparison, so `https://PYPI.ORG/` is followed (Python
  refused it).
- **Deflate stream bytes**: `flate2` defaults to the pure-Rust `miniz_oxide`
  backend (no `zlib-rs` or C `zlib` dependency) rather than Python's C `zlib`,
  so raw `.tar.gz` and `.zip` compressed bitstreams differ from Python even
  though extracted entries, payload bytes, timestamps and Unix permissions are
  identical.
- **Hidden test overrides on `verify-pypi`**: `--base-url`, `--attempts`,
  `--delay-ms` and `--ca-cert` are hidden test flags so integration and parity
  suites can hit a local loopback server quickly without calling live PyPI.
  `--base-url` is restricted to `https?://127\.0\.0\.1:[0-9]{1,5}`, and
  `--ca-cert` requires an `https://127.0.0.1:` base URL.
- **Sigstore bundle verification**: `verify-pypi` shells out to the first
  `python` on `PATH` (`verify_skills::python_on_path`) running
  `-m pypi_attestations verify pypi ...` with a `600` s timeout instead of
  reimplementing Sigstore verification in Rust.
- **Stricter archive reading**: `verify` and `receive` refuse every archive the
  script refuses. They also refuse the following, which the script reads;
  `package` writes none of them, and each lets a common extractor write
  something other than the listed members or lets readers disagree. Release
  workflows verify only what `package` wrote (`release-binary.yml` hands
  `build_binary.sh` output to `receive`, and every consumer calls that
  workflow), so no release depends on the others:
  - ZIP layout: bytes after the end of central directory record (a comment or
    appended data), so the record is the file's last 22 bytes; a central
    directory that does not end at that record (the script reads prepended
    data); bytes before the first entry or between entries, so the entries,
    the central directory and the end record account for every byte of the
    file; an entry count that disagrees with the directory; a disk number in
    the end record or in an entry.
  - ZIP entries: a local header whose name differs in bytes from the central
    directory's, or whose flags, method, CRC or sizes differ from it; with a
    data descriptor (flag bit 3), local CRC and sizes other than zero, a
    descriptor without its `PK\x07\x08` signature or with values other than
    the central directory's, or a stored entry, whose end a streaming
    extractor cannot find; flag bits other than 1, 2, 3 and 11; in either
    header, an extra field other than timestamps (`0x5455`, `0x000a`) and Unix
    owner (`0x7875`), a Unicode path field (`0x7075`) or a ZIP64 field
    (`0x0001`), or bytes left over after the last field; MS-DOS attributes
    other than read-only, archive and normal, that is any low-word attribute
    bit other than `0x01`, `0x20` and `0x80` (7-Zip on Linux sets `0x8000`,
    so its ZIPs are refused); a made-by host other than 0 (MS-DOS) and 3
    (Unix), whose attributes 7-Zip reads by that host's rules (an Amiga mode
    can make `app.exe` a directory), and every tool tried writes 0 or 3; a
    version needed above 2.0 or with a non-zero high byte, which UnZip skips
    from 4.6 and which deflate and stored entries never need; an extended
    timestamp field (`0x5455`) with no flags byte, which bsdtar refuses; a
    deflate stream that does not end exactly at the compressed size; a name
    holding a NUL, which zipfile cuts there. `git archive` of a commit writes
    the commit ID as a ZIP comment, so its ZIPs are refused (a tree's are
    accepted).
  - tar: a numeric field (mode, uid, gid, size, mtime, checksum or a device
    number) other than ASCII spaces, octal digits and then spaces or NULs to
    the field's end (an all-NUL field reads as 0), so a sign, a tab or other
    white space, a leading NUL, bytes after a NUL and the base-256 form are
    refused where the script's `int` accepts some of them; a header whose
    magic is not USTAR's `ustar\0` `00`, which refuses GNU tar's default and
    `--format=v7` output, Python's `GNU_FORMAT` and 7-Zip's tar (GNU tar
    `--format=ustar` and bsdtar's default are accepted); types `7` and `S`; a
    GNU long name; a truncated header; a header past the first that does not
    parse (the script stops reading there); a gzip header with a reserved flag
    bit or a wrong header CRC; bytes after the gzip stream, zero padding
    included.
  - Both: an epoch a tar or ZIP timestamp cannot hold, refused before the
    archive file is created.

  The port accepts no archive the script refuses: in the archive corpus below
  the script accepts every archive the port accepts. That includes a deflate
  match that points before the start of the output, which the script's zlib
  refuses as 'invalid distance too far back': `miniz_oxide` 0.9 checks this
  only when the first inflate call passes `Finish`, so the port inflates each
  member in one such call, and the corpus test
  `deflate_matches_before_the_output_are_refused` fails if a later version
  stops checking.

## Quirks preserved

- **`repin-issue`**: `THIRD_PARTY_PIN` excludes case-insensitive `ryanduguid/`
  references (`eq_ignore_ascii_case`), matching the retired `scripts/repin_issue.py` and
  `tests/test_repository_baseline.sh`; `\r\n` normalisation runs in
  `canonical_digest` and `prepare` only, whilst `publish --patch` decodes raw
  UTF-8 bytes verbatim; pagination stops at `MAX_ISSUE_PAGES = 10`; non-bot
  issues produce `left #<n>: a person opened it`; `publish` checks
  `unchanged_since` against `main` before calling `gh`.
- **`binary-release`**: enforces `MAX_MEMBERS = 12`, `MAX_MEMBER_BYTES = 512 MiB`,
  `MAX_DECOMPRESSED_BYTES = 512 MiB + 64 KiB`, `64 KiB` ZIP directory cap and
  `1024`-byte digest lines; refuses PAX extended headers, ZIP64 locators/extras,
  symlinks (checked before path confinement) and path traversal; keeps
  `handoff_spec` archive-before-SBOM order; clamps ZIP dates before 1980 to
  1980-01-01 and maps mode `0` entries to `0o644` on extraction; refuses fat
  Mach-O binaries, `LC_RPATH`, `LC_DYLD_ENVIRONMENT`, non-`/usr/lib/dyld`
  loaders and non-system Mach-O dylibs; checks the `22` pinned
  `WINDOWS_SYSTEM_DLLS`; prints a blank line when list subcommands have zero
  items; `receive` removes only the `dist/<asset>` file it created if later
  checks fail.
- **`verify-pypi`**: enforces all `5` input regexes and PEP 503 project
  normalisation (`[-_.]+` to `-`, lowercased); turns HTTP `404` into missing
  metadata; inspects `3xx` `Location` headers manually and refuses redirects
  outside `("https", "pypi.org")`; enforces a `16 MiB + 1` byte read cap;
  follows the `21`-attempt, `15` s retry schedule and stops early on extra
  served files; requires exactly one UTF8String DER extension for Fulcio OID
  `1.3.6.1.4.1.57264.1.13` and strict base64 decoding.

## Verification

Run on Linux with the toolchain `rust-toolchain.toml` pins:

- `cargo fmt --check`
- `cargo clippy --locked --all-targets -- -D warnings`
- `cargo deny --locked --config deny.toml check licenses sources advisories`
- `cargo audit --deny unsound --deny yanked --file Cargo.lock`
- `cargo test --locked`
- `cargo build --locked --release --bin release-policy`
- `cargo auditable build --locked --release --target x86_64-unknown-linux-musl --bin release-policy`
- `cargo llvm-cov --locked --lcov --output-path rust.lcov`; Codecov holds the
  patch and the project at 100% of lines
- `ARCHIVE_CORPUS_DIR=<dir> cargo test --locked --test archive_corpus`, then
  `python3.14 tests/parity/archive_corpus.py <dir>`. The corpus holds the
  archives earlier reviews crafted and one case per header field of a small
  valid ZIP and tar (0, maximum, and 1 either side of its value; for tar
  numbers also a sign, white space, NULs and base-256), each made-by host from
  1 to 20, 30 and 255, hand-made deflate streams with a match before or at the
  start of the output (first block, later block, after a stored block), and an
  `app` member of 0 bytes, 1 byte, 65,535,
  65,536, 65,537 and 1 MiB (text and random bytes) and 5 MiB (random bytes),
  each as a deflated and a stored ZIP and a tar: `509` archives, `171`
  accepted and `338` refused. For each accepted archive, Python 3.14.8's
  zipfile or tarfile, bsdtar 3.8.11 (also streaming each ZIP), UnZip 6.00,
  7-Zip 26.06 and GNU tar 1.35 exited 0 and wrote exactly the port's files
  (`735` extractions, `0` mismatches); before retirement, `scripts/binary_release.py`
  accepted the same archives and read `172` of the refused ones. CI runs the same corpus without
  those tools and compares each outcome with
  `tests/rust/data/archive_corpus.txt`, which `ARCHIVE_CORPUS_BLESS=1`
  rewrites.
- `bash tests/test_repository_baseline.sh`, `bash tests/test_gates.sh`,
  `bash tests/test_determinism.sh`, `python3.14 -m unittest discover -s tests -p "test_*.py" -v`
  and `ruff check .`
