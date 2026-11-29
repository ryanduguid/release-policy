# Wave 2 Rust port notes

This document records the Wave 2 Rust port of `scripts/repin_issue.py`,
`scripts/binary_release.py` and `scripts/verify_pypi.py` into the
`release-policy` binary on branch `ryan/rust-wave2-release-policy-2026-11-25`
off `430a873`. Existing Python scripts and reusable workflow callers stay intact
until a separate reviewed release cuts workflows over to the published binary.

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
| `scripts/binary_release.py` | `src/binary_release/`, `src/main.rs` (`BinaryRelease`) | Ports constants (`MAX_MEMBERS`, `MAX_MEMBER_BYTES`, `MAX_ARCHIVE_BYTES`, `MAX_DECOMPRESSED_BYTES`, `DOCUMENTS`, `REQUIRED_DOCUMENTS`, `WINDOWS_SYSTEM_DLLS`, `TARGETS`), `handoff_spec`, `asset_name`, `binaries`, `data_names`, `member_names`, `cargo_package`, `find_documents`, `resolve_path`, `find_data_files`, `package`, `verify`, `smoke`, `needed_libraries`, `macho_linkage`, `linkage`, `toolchain`, `receive`, `sbom_lists`, `handoff_names`, `digests`, `accept`, `trusted_bases`, `confined_path` and all 12 subcommands (`cargo-package`, `toolchain`, `package`, `verify`, `receive`, `smoke`, `linkage`, `macho-linkage`, `sbom-lists`, `digests`, `assets`, `accept`). |
| `scripts/verify_pypi.py` | `src/verify_pypi/`, `src/main.rs` (`VerifyPypi`) | Ports `PYPI`, `INTEGRITY_ACCEPT`, `MAX_RESPONSE_BYTES`, `ATTEMPTS`, `DELAY`, `fetch`/`fetch_with_config`, `certificate_commit`, `verify_attestations`, `verify_publication`/`verify_publication_with` and the `verify-pypi` CLI command. |

## Test correspondence

| Python tests | Rust tests | Differential parity |
| --- | --- | --- |
| `tests/test_repin_issue.py` | `tests/rust/repin_issue.rs` | `tests/parity/repin_issue.py` (`24` inputs compared, `0` unexplained differences) |
| `tests/test_binary_release.py` | `tests/rust/binary_release.rs` | `tests/parity/binary_release.py` (`47` inputs compared, `0` unexplained differences) |
| `tests/test_verify_pypi.py` | `tests/rust/verify_pypi.rs` | `tests/parity/verify_pypi.py` (`24` inputs compared, `0` unexplained differences) |

## Dependency and `deny.toml` changes

- `Cargo.toml`: added `flate2 = "1"` and `crc32fast = "1"` for deterministic
  USTAR `.tar.gz` and ZIP packaging/verification, plus `ureq = "3"` (with its
  default `rustls` and `webpki-roots` TLS stack) for `verify-pypi`.
- `deny.toml`: added `'BSD-3-Clause'`, `'CDLA-Permissive-2.0'`
  (`# Permissive licence for the webpki root certificate data.`) and `'ISC'`
  to `licenses.allow` after confirming `cargo deny --locked --config deny.toml
  check licenses sources advisories` passes with zero advisories or copyleft
  licences and static `x86_64-unknown-linux-musl` compilation passes on Linux.

## Intended divergences

- **Argument parsing and error formatting**: `clap` replaces `argparse` (usage
  errors still exit `2`, abbreviated long flags are refused) and runtime errors
  emit one line instead of a traceback: `binary_release: <message>`,
  `verify_pypi: <message>` or `release-policy: <message>` for `repin-issue`
  (whilst `repin-issue publish` preserves the unprefixed stale-main message).
- **`repin-issue` repository root**: `release-policy repin-issue` acts on the
  current working directory, matching `check-canaries` and `pin-families`,
  whereas `scripts/repin_issue.py` defaults to its script checkout parent.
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
  script refuses, and a few it reads: a ZIP whose central directory does not
  end at its end record (the script reads prepended data), a ZIP entry with a
  Unicode path extra field, a local header name that differs in bytes from the
  central directory's, a GNU long name or a tar header past the first that
  does not parse (the script stops reading there), and an epoch a tar or ZIP
  timestamp cannot hold, which is refused before the archive file is created.

## Quirks preserved

- **`repin-issue`**: `THIRD_PARTY_PIN` excludes case-insensitive `ryanduguid/`
  references (`eq_ignore_ascii_case`), matching `scripts/repin_issue.py` and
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
- `python3.14 tests/parity/repin_issue.py --binary <release-policy>` (`24` inputs compared, `0` unexplained differences)
- `python3.14 tests/parity/binary_release.py --binary <release-policy>` (`47` inputs compared, `0` unexplained differences)
- `python3.14 tests/parity/verify_pypi.py --binary <release-policy>` (`24` inputs compared, `0` unexplained differences)
- `bash tests/test_repository_baseline.sh`, `bash tests/test_gates.sh`,
  `bash tests/test_determinism.sh`, `python3.14 -m unittest discover -s tests -p "test_*.py" -v`
  and `ruff check .`
