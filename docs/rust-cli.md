# The Rust CLI

`release-policy` is a single Rust binary that reimplements the policy scripts
under `scripts/`. It is built and tested in CI next to them, but no reusable
workflow calls it yet: the workflows keep running the Python scripts until a
release of the binary is published and a reviewed change switches them over.

A `v*` tag releases it through this repository's own binary family:
`.github/workflows/release.yml` calls `release-binary.yml` at a merged commit,
with `VERSION` and the `Cargo.toml` version equal to the tag.
`canaries/disposable-binary-canary` is a throwaway crate for testing that
family end to end under its own `disposable-binary-canary/v*` tags; delete its
releases once checked.

## Build and check

The toolchain is pinned in `rust-toolchain.toml`. Run what the `rust` job in
`.github/workflows/ci.yml` runs:

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release --bin release-policy
```

On Linux and Windows CI measures line coverage with `cargo llvm-cov` and fails
below the floor written in the workflow. Codecov combines both reports using
repository-relative paths. The `rust-fuzzing` job runs the cargo-fuzz
target in `fuzz/` over the same corpus as the Python fuzzer.

`tests/rust/data/python_goldens.json` records the Python scripts' answers for
the pure parsers; `tests/rust/goldens.rs` requires the binary's library to
give the same answers. The `fake-gh` binary built from
`tests/rust/fake_gh.rs` stands in for `gh` in the tests.

## Commands

Each script becomes a subcommand with the same arguments, exit codes, output
bytes and file formats. Underscored names are accepted as aliases.

| Script | Command |
| --- | --- |
| `scripts/attribution_status.py` | `release-policy attribution-status` |
| `scripts/binary_release.py` | `release-policy binary-release` |
| `scripts/build_release_archives.py` | `release-policy build-release-archives` |
| `scripts/check_canaries.py` | `release-policy check-canaries` |
| `scripts/check_egress.py` | `release-policy check-egress` |
| `scripts/check_reviews.py` | `release-policy check-reviews` |
| `scripts/pin_families.py` | `release-policy pin-families` |
| `scripts/python_release.py` | `release-policy python-release` |
| `scripts/repin_issue.py` | `release-policy repin-issue` |
| `scripts/required_checks.py` | `release-policy required-checks` |
| `scripts/verify_pypi.py` | `release-policy verify-pypi` |
| `.githooks/commit-msg` (its Python check) | `release-policy commit-msg` |
| `scripts/verify_skills.py` | `release-policy verify-skills` |

For example, `python scripts/python_release.py tag --tag v1.2.3 --tag-prefix v`
becomes `release-policy python-release tag --tag v1.2.3 --tag-prefix v`.

`release-policy init` has no script behind it: it writes a consumer's
release caller ([Quickstart](quickstart.md)). It pins that caller to the
release `POLICY_RELEASE` and `POLICY_COMMIT` name in `src/init.rs`. After a
release, move both, with the goldens in `tests/data/init`, in one pull request;
`tests/test_init_goldens.py` checks that the pin is the commit of the tag it
names and that the release's workflows accept each golden's inputs.

`release-policy commit-msg <message file>` is the commit-msg hook's check. It
reads the author and committer identities from `AUTHOR_IDENT` and
`COMMITTER_IDENT` and the comment settings from `COMMENT_STRING` and
`COMMENT_CHAR`, as the Python check did, and writes the same report and exit
code. `scripts/commit-msg` is the hook that sets them and runs it; it
replaces `.githooks/commit-msg` once a release has the command.
`tests/rust/data/commit_msg_goldens.json` holds the Python check's answers
(`tests/parity/commit_msg_goldens.py` records them), and
`tests/test_commit_msg_parity.sh` runs both hooks on every hook test case and
fails on any difference in exit code or standard error. A generated corpus of
7,504 credits and look-alikes is compared in one process: CI records the
Python check's answers with `commit_msg_goldens.py --corpus` and the corpus
test in `tests/rust/commit_msg.rs` compares the Rust check with each. The
corpus spells a refused and an accepted line for every alternative of the
check's vendor, domain, credit verb, session key, AI name and blocked email
tables, read from the Python check itself, and fails when a line is answered
against its label. CI also re-records the goldens and regenerates
`src/pyunicodedata.rs` (`tests/parity/pyunicodedata_tables.py`) with CPython
3.15 and fails if either differs from the committed file.

`scripts/build_skill_bundle.py`, which `publish-archives.yml` runs, has no Rust
command yet. `release-policy verify-pypi` verifies the PyPI JSON and Integrity
API responses in Rust and hands signature verification to the Python
`pypi-attestations` package.

The PR-review scripts (`scripts/pr_review*.py`) keep the PR-Agent engine
adapter and virtual environment in Python; see [PORTING.md](../PORTING.md) for
the Wave 2 portability notes. `.github/ci/check_gates.py` stays Python because
consumers copy it byte for byte. Each consumer's gate tests pin its digest
(SHA-256 after CRLF to LF), so change it here first and copy it unchanged. The
shell scripts stay shell.

## Differences from the scripts

These are the only known behaviour differences. Each keeps the exit code.

- Usage errors and `--help` text come from clap, not argparse; usage errors
  still exit 2. Abbreviated long options, such as `--ver` for `--version`, are
  refused.
- An unexpected Python exception printed a traceback. The binary prints one
  line, `release-policy: <message>` or `<command>: <message>`, with the same
  exit code. Where the script raised `ValueError` or `FileExistsError` the
  message text is the same.
- `check-canaries` reads `canaries.json` in the working directory by default,
  and `pin-families` and `repin-issue` read the Git repository in the working
  directory. The scripts used their own checkout.
- `verify-skills` runs the first `python` on `PATH`, where the script ran its
  own interpreter.
- JSON nested deeper than the Rust parser's fixed limit is refused. Python's
  limit depended on the C stack.
- A JSON `\u` escape for a lone UTF-16 surrogate is refused when read.
- A TOML integer outside the 64-bit range or a float that overflows to
  infinity makes `pyproject.toml` invalid; `tomllib` accepted both.
- A pattern passed to the library's `egress::scan_text` in place of the
  default set, which `check-egress` always uses, ignores case by Unicode
  simple case folding rather than `re.IGNORECASE`'s rules: an `i` there does
  not also match U+0130 or U+0131.
