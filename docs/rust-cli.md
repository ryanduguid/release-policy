# The Rust CLI

`release-policy` is a single Rust binary that reimplements the policy scripts
under `scripts/`. The published `v0.20.0` binary handles `python-release` and
`audit-python-deps` in `release-python.yml`, `build-release-archives` in
`publish-archives.yml` and `release-binary.yml`, `binary-release`,
`admitted-linkage` and `audit-binaries` in `release-binary.yml`,
`check-docs-policy` in `docs-policy.yml`, `pr-review` (`capture`, `publish`,
`fail` and `public`) in `pr-review.yml`, `publish-archives`,
`publish-binaries` and `publish-python` across the release workflows, and
`audit-lockfiles`, `audit-binary-canaries` and `audit-python-deps` in `ci.yml`
(`docs/attribution-policy-stage2.yml` also targets `attribution-status`). The
release workflows run each release gate as `gates` from the same pinned binary,
which `scripts/gates.sh` downloads and checks.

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
target in `fuzz/` over `fuzz/corpus/`.

`tests/rust/data/python_goldens.json` records the Python scripts' answers for
the pure parsers; `tests/rust/goldens.rs` requires the binary's library to
give the same answers. The `fake-gh` binary built from
`tests/rust/fake_gh.rs` stands in for `gh` in the tests.

## Commands

Each script becomes a subcommand with the same arguments, exit codes, output
bytes and file formats. Underscored names are accepted as aliases.

| Script | Command |
| --- | --- |
| `scripts/admitted_linkage.sh` (retired) | `release-policy admitted-linkage` |
| `scripts/attribution_status.py` (retired) | `release-policy attribution-status` |
| `scripts/audit_binaries.sh` (retired) | `release-policy audit-binaries` |
| `scripts/audit_binary_canaries.sh` (retired) | `release-policy audit-binary-canaries` |
| `scripts/audit_lockfiles.sh` and `scripts/rustsec_lanes.sh` (retired) | `release-policy audit-lockfiles` |
| `scripts/audit_python_deps.sh` (retired) | `release-policy audit-python-deps` |
| `scripts/binary_release.py` (retired) | `release-policy binary-release` |
| `scripts/build_release_archives.py` (retired) | `release-policy build-release-archives` |
| `scripts/build_skill_bundle.py` (retired) | `release-policy build-skill-bundle` |
| `.github/ci/check_gates.py` (retired) | `release-policy check-gates` |
| `scripts/check_canaries.py` (retired) | `release-policy check-canaries` |
| `scripts/check_docs_policy.py` (retired) | `release-policy check-docs-policy` |
| `scripts/check_egress.py` (retired) | `release-policy check-egress` |
| `scripts/check_reviews.py` (retired) | `release-policy check-reviews` |
| `scripts/gates.sh` gate functions (removed, see below) | `release-policy gates` |
| `scripts/pin_families.py` (retired) | `release-policy pin-families` |
| `scripts/pr_review.py` (retired; `review` moved to `scripts/pr_review_agent.py`) | `release-policy pr-review {capture,publish,fail}` |
| `scripts/pr_review_benchmark.py` (retired) | `release-policy pr-review benchmark` |
| `scripts/pr_review_measurements.py` (retired) | `release-policy pr-review measurements` |
| `scripts/pr_review_public.py` (retired) | `release-policy pr-review public {gate,capture,summary}` |
| `scripts/publish_archives.sh` (retired) | `release-policy publish-archives` |
| `scripts/publish_binaries.sh` (retired) | `release-policy publish-binaries` |
| `scripts/publish_python.sh` (retired) | `release-policy publish-python` |
| `scripts/python_release.py` (retired) | `release-policy python-release` |
| `scripts/repin_issue.py` (retired) | `release-policy repin-issue` |
| `scripts/required_checks.py` (retired) | `release-policy required-checks` |
| `scripts/verify_pypi.py` (retired) | `release-policy verify-pypi` |
| `.githooks/commit-msg` (retired Python check) | `release-policy commit-msg` |
| `scripts/verify_skills.py` (retired) | `release-policy verify-skills` |

For example, the retired `python scripts/python_release.py tag --tag v1.2.3 --tag-prefix v`
is now `release-policy python-release tag --tag v1.2.3 --tag-prefix v`.

`publish-archives.yml` uses `release-policy build-skill-bundle` directly; `scripts/build_skill_bundle.py` and `tests/parity/skill_bundle.py` are retired, and `tests/rust/skill_bundle.rs` verifies the bundle format, warnings, limits and ordering directly. For a historical comparison, the original builder is at `3e0e13d6aaedba60956c2326085f1a0ce21a4b79`.

`release-policy init` has no script behind it: it writes a consumer's
release caller ([Quickstart](quickstart.md)). It pins that caller to the
release `POLICY_RELEASE` and `POLICY_COMMIT` name in `src/init.rs`. After a
release, move both, with the goldens in `tests/data/init`, in one pull request;
`tests/rust/init_goldens.rs` checks that the pin is the commit of the tag it
names and that the release's workflows accept each golden's inputs.

`release-policy commit-msg <message file>` is the commit-msg hook's check. It
reads the author and committer identities from `AUTHOR_IDENT` and
`COMMITTER_IDENT` and the comment settings from `COMMENT_STRING` and
`COMMENT_CHAR`, as the retired Python check did, and writes the same report and
exit code. `.githooks/commit-msg` is the wrapper hook that sets them and runs it. `tests/rust/data/commit_msg_goldens.json`
holds the retired Python check's `114` recorded answers, `tests/rust/commit_msg.rs`
checks both those goldens and the generated vendor/template/rule-table corpus,
and CI regenerates `src/pyunicodedata.rs` (`tests/parity/pyunicodedata_tables.py`)
with CPython 3.15 and fails if it differs from the committed file.

`release-policy verify-pypi` verifies the PyPI JSON and Integrity API responses in Rust and hands signature verification to the Python `pypi-attestations` package.

The PR-review engine adapter (`scripts/pr_review_agent.py`,
`scripts/pr_review_install.py`, `scripts/pr_review_receipts.py` and
`scripts/pr_review_runtime.py`) stays in Python for the pinned PR-Agent virtual
environment; `scripts/pr_review.py`, `scripts/pr_review_public.py`,
`scripts/pr_review_measurements.py` and `scripts/pr_review_benchmark.py` are
retired (cut over in `pr-review.yml` to `release-policy pr-review`, with
`tests/rust/data/pr_review_*_parity.json` freezing the retired scripts' parity
answers); see [PORTING.md](../PORTING.md) for the portability notes.
`scripts/publish_archives.sh`, `scripts/publish_binaries.sh`,
`scripts/publish_python.sh`, `scripts/publish_common.sh`,
`scripts/rustsec_lanes.sh`, `scripts/audit_lockfiles.sh`,
`scripts/audit_binaries.sh`, `scripts/audit_binary_canaries.sh`,
`scripts/admitted_linkage.sh`, `scripts/audit_python_deps.sh`,
`scripts/check_docs_policy.py` and `scripts/attribution_status.py` are retired
(cut over to the `publish-*`, `audit-*`, `admitted-linkage`,
`check-docs-policy` and `attribution-status` Rust subcommands;
`tests/rust/data/check_docs_policy_parity.json` freezes the retired docs
checker's `36` Python parity answers); the bootstrap, build and installer shell
scripts stay shell.

## The gate check

Release Policy's `rust` and `ci-gates` CI steps run the source-built Rust binary; `codeql.yml`'s `codeql-gates`, the shared skill verifier, skill release guard and pin-lag job use the published binary verified through `scripts/gates.sh`. The shared skill verifier sets up Python 3.14 for the consumer's Python checks.

`release-policy check-gates` replaces `.github/ci/check_gates.py`. It takes the retired script's arguments and environment (`WORKFLOW GATE [--exempt JOB ...] [--no-results]`, `RESULTS` set to `toJSON(needs)`, `GITHUB_EVENT_NAME`) and prints the same lines with the same exit codes: 0 when the gate holds, 1 with one line on standard error for every failure, including a missing file, unreadable `RESULTS`, an unknown gate or a missing merge parent. The arguments a consumer passes are its only per-repository settings, so the command reads no configuration file.

A reusable workflow can report the caller's name when skipped and `caller / child` when a child job runs. For a reusable caller, a matrix lookup can also appear as `matrix.<key>` (for example `matrix.package`) before expansion. When a skipped caller shares a moved gate's name, the checker keeps the job-removal obligations of both workflows.

`tests/rust/data/check_gates.json` holds `214` test cases (the retired script's parity corpus, updated and extended for skipped reusable callers), and `tests/rust/check_gates.rs` holds the binary to them across every reader and command-line case.

A consumer calls a released binary with no build step. Pin the release and the
SHA-256 of its `x86_64-unknown-linux-musl` archive from that release's
`SHA256SUMS`, then run the binary where the gate job ran the script:

```yaml
      - name: Check the gate
        env:
          RESULTS: ${{ toJSON(needs) }}
          POLICY_VERSION: <the release, without its v>
          POLICY_SHA256: <the archive's line in SHA256SUMS>
        run: |
          set -euo pipefail
          archive="release-policy-${POLICY_VERSION}-x86_64-unknown-linux-musl.tar.gz"
          curl --proto '=https' --proto-redir '=https' -sSLO \
            "https://github.com/ryanduguid/release-policy/releases/download/v${POLICY_VERSION}/${archive}"
          echo "${POLICY_SHA256}  ${archive}" | sha256sum --check
          tar -xzf "$archive" release-policy
          ./release-policy check-gates .github/workflows/ci.yml ci-gates --exempt codecov
```

The archive holds the binary at its top level beside the licence documents.
Consumers switch after a release carries the command.

## The llms.txt check

`release-policy check-llms [--repository OWNER/NAME] [--facts FILE]` checks
`llms.txt` at the root of the current checkout so the facts it gives
assistants stay true. It never uses the network. It exits 0 when every rule
holds, or 1 with one line on standard error for each failure
(`llms.txt:LINE: ...`, `FILE:LINE: ...` or `FILE: ...` for the facts file) or
for a file it cannot read (`release-policy: llms.txt: ...`). Rule failures
print in rule order: layout first, then links.

- The first non-blank line is the only H1, `# <title>`, and a blockquote
  summary (`> ...`) follows it.
- Every inline Markdown link has text and a target that is a well-formed
  `https` URL or a relative path that exists in the checkout. A bare
  `http://` URL is refused too. Reference-style links, autolinks to `https`
  and links in HTML comments are not followed.
- With `--repository`, a GitHub `blob` or `tree` link into that repository
  names a path that exists in the checkout. The path is tested against the
  current tree whatever the ref names, and a ref containing `/` is not
  supported.
- No link target repeats within one `##` section.
- With `--facts`, each `key: value` line of the file (a checkout path) names a
  value found as whole words in the visible text of `llms.txt`: fenced code
  and HTML comments do not count, a word is a run of letters and digits
  joined across `.`, `,`, `-`, `_`, `/` or `:` (so `183` does not match
  `1830`, nor `1.2.3` match `v1.2.30`), and punctuation between words is not
  compared. Keys must be unique and at most 100 facts are allowed.

Only the checkout is read. Every path, including `llms.txt` and the facts
file, is percent-decoded once and refused by its text if it is malformed,
still encoded, absolute, holds a `..` component, a backslash or a colon. It is
then walked from the checkout root one component at a time, and any symbolic
link is refused, even one that stays inside the checkout, since GitHub serves
a link as its target text rather than the file it names. Nothing outside the
checkout is opened or tested, and only `llms.txt` and the facts file are
echoed.

Fenced code blocks and code spans are skipped. A file larger than 1 MiB or
not UTF-8 is refused; a leading byte-order mark is dropped. Time and memory
grow linearly with the file: brackets are paired in one pass per line, and
file text in a failure line has control characters escaped and is cut to 80
characters.

## crates.io read-back

`release-policy verify-crate --name <name> --version <X.Y.Z> --sha256 <digest>`
compares the approved `.crate` digest with the exact Cargo sparse index entry.
It refuses absent, ambiguous, yanked or mismatched versions. Run the command
before installing that version from the registry. See
[verifying a crates.io release](binary-consumers.md#verifying-a-cratesio-release).

## Differences from the scripts

These are the only known behaviour differences. None makes a failing run pass
except the `check-egress --exclude` bracket class below; the exit code is
unchanged except where a difference below says otherwise.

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
- `check-canaries --live` reads a consumer's current pin only from a `uses:`
  line, and refuses a file that gives the family's workflow a ref anywhere
  else, even in a comment. The script counted a full SHA wherever it appeared
  and overlooked other refs.
- `check-canaries --require-current-evidence` without `--live` is a usage error.
  The script exited `0` without reading any evidence.
- `check-canaries --live` warns about a newer release only after the candidate
  manifest passes the full audit. `--require-current-evidence` still fails when
  a current pin lacks evidence. Adding `--refresh PATH` to both options writes
  the verified manifest to `PATH` instead of warning about the newer release.
  A pre-existing pin warning on an unchanged family permits the write but
  still fails the check. A new pin warning or one on a refreshed family
  blocks the write. The audit never changes a current pin.
- In a `check-egress --exclude` pattern, a backslash inside a bracket class is
  read as a regular expression escape, where `fnmatch` took it literally. So
  `docs/[\w]*.md` excludes every `docs/*.md` whose name starts with a word
  character, where the script excluded only names starting `w` or `\`. The
  extra files are not scanned, so a finding in one no longer fails the run;
  each excluded path is still printed. A class without a backslash, such as
  `[ab]` or `[!a]`, matches as before.
- `verify-skills` runs the first `python` on `PATH`, where the script ran its
  own interpreter.
- `build-skill-bundle` reports out-of-range timestamps, non-UTF-8 basenames
  and duplicate basenames in its own diagnostics. It writes duplicate entries
  in input order within each basename and warns once per repeated basename,
  matching Python's default warning behaviour. Custom `PYTHONWARNINGS` filters
  apply only to the Python builder. The workflows use the default behaviour.
  UTC conversion follows the Python 3.14 platform limits. Windows Python 3.15
  also accepts earlier pre-epoch times, which can leave an empty ZIP where the
  Rust command fails before creating the output.
- JSON nested deeper than the Rust parser's fixed limit is refused. Python's
  limit depended on the C stack.
- A JSON `\u` escape for a lone UTF-16 surrogate is refused when read. In a
  double-quoted job name `check-gates` reads it as an unknown name, which can
  only make the check stricter.
- `check-gates` refuses a workflow whose jobs block is cut short by a line at
  column 0 that is not a workflow key, such as a quoted value continued there.
  The script stopped reading at that line and passed without the later jobs.
- `check-gates` words a failed Git call as Python 3.14 did, quotes and all, and
  takes `--help` as an argument, as the script did. A leading `--` is also an
  argument, as in the script, so `check-gates -- WORKFLOW GATE` exits 1 with the
  script's usage error.
- `check-gates` exits 1 with `release-policy: RESULTS is not valid Unicode` when
  `RESULTS` holds bytes that are not UTF-8 (Linux). The script kept such bytes
  as lone surrogates and read the keys; the binary refuses them.
  `toJSON(needs)` never produces such bytes. A command-line argument that is
  not valid UTF-8 exits 2 with clap's usage text, where the script accepted it:
  stricter, and still non-zero.
- `gates` ports these former functions of `scripts/gates.sh`: `tag-format`,
  `component-identity`, `annotated-tag`, `tag-commit-matches`,
  `notes-header`, `clean-tree`, `archive-metadata`
  (`derive_archive_metadata`), `skill-archives` (`expand_skill_archives`),
  `validate-skill-archives`, the gates that ask GitHub, `main-matches`,
  `main-contains` and `no-existing-release`, and the composites that run them
  in turn, `release` (`run_release_gates`), `archive-release`
  (`run_archive_release_gates`) and `release-inputs`
  (`write_release_input_outputs`). It reads `gates GATE ARG...` as
  the function reads its arguments: every value literally, so `--help`, `-h`,
  `--` and hyphen-led values are data; a missing optional value as empty;
  values beyond those the function reads ignored. A missing gate or required
  argument exits 2, where bash stopped on an unbound variable. The workflows
  call each gate directly, as `"$rp" gates GATE ARG...` after
  `unset RELEASE_POLICY_BIN` and `rp="$(release_policy_bin)"`, and strip
  carriage returns from `archive-metadata`'s output, which Windows runners
  read. `scripts/gates.sh` no longer defines those gate functions nor
  `is_safe_skill_path`, `derive_release_tag` or `derive_name_version`. A caller that sources it
  calls `"$(release_policy_bin)" gates GATE ARG...` with the gate names above
  in place of the functions, and
  `python-release tag --tag TAG --tag-prefix PREFIX --format lines` or
  `python-release metadata --root DIRECTORY --version-parser PARSER
  --version-file FILE --format lines`, the calls those 2 made, in place of the
  last 2; a caller pinned to an earlier full commit keeps the functions until
  it moves its pin. The binary ends each line it prints with `\r\n` on
  Windows. `derive_release_tag` and `derive_name_version` always removed the
  carriage returns, and `expand_skill_archives` and `validate_skill_archives`
  removed them under Git Bash, so a caller on Windows pipes the output of
  those calls and of `gates skill-archives` and
  `gates validate-skill-archives` through `tr -d '\r'`.
  `scripts/gates.sh` keeps `release_policy_bin`, `gate_required_checks` and
  `validate_release_inputs`. The binary reads `GH`, `GITHUB_OUTPUT`,
  `GITHUB_WORKSPACE` and `GITHUB_WORKFLOW_REF` only when exported, as a
  workflow step's environment is. It runs `$GH` as a program, so a shell
  function named `gh` or `$GH`, which the earlier shell called, does not
  answer the GitHub gates. On Windows `$GH` must name a program
  Windows can start, such as an `.exe` or `.cmd` file, not a shell script,
  and Git Bash hands a POSIX-form `GITHUB_WORKSPACE` to the binary in
  Windows form, which `source-path` then carries; a runner's own workspace
  is already in Windows form. The binary also keeps a carriage return that
  `$GH` writes, which Git Bash's command substitution dropped, so `$GH`
  must end its lines with a bare line feed, as `gh` does. On Unix,
  `tests/rust/gates.rs`, `tests/rust/gates_github.rs` and
  `tests/rust/gates_release.rs` run each case through that call from bash
  too, which checks the wiring and not the answer; each case states its exit
  status, most also its output, and `tests/test_gates.sh` holds the binary
  to the earlier shell's cases. The GitHub gates call `gh api` (or
  `$GH`) with the shell's arguments, `--jq` filters included, so gh reads the
  token and handles authentication, pagination, redirects and rate limits as
  it does for the shell; a failed gh call fails the gate. The tests answer
  both from the same fake `gh`. The binary is locale-free; the
  shell's comparisons follow the locale, and the list below describes it in
  a UTF-8 locale such as the runners' `C.UTF-8`. Differences, each of which
  only fails a value the shell passed or changes a failure's wording, except
  the Turkish and Azerbaijani locales below:
  - `tag-commit-matches` behaves as the release gates call it, after
    `|| return 1`: a failed git fails the gate with its message, where a bare
    call under `set -e` exited 128, and also where the shell passed: a failed
    `git rev-parse` prints the revision it was given, so an expected commit
    of `refs/tags/<tag>^{commit}` matched it.
  - A value the gate reads that is not valid Unicode exits 1 with
    `release-policy: gate arguments must be valid Unicode`; the shell
    compared the bytes.
  - `notes-header` compares bytes, but shows bytes that are not UTF-8 in its
    message with replacement characters; a NUL byte in the first line fails,
    where bash dropped it.
  - No value that begins with `-` passes `gates` where the shell, which
    hands it to a parser reading it as an option, fails. The shell hands the
    tag and prefix of `tag-format` to `python-release`, the source directory
    of `archive-metadata` to `python-release` and that of `notes-header` to
    sed; every other value reaches git after `refs/tags/`, Python after `-`,
    or bash alone. `tag-format` refuses a hyphen-led tag or prefix as not
    canonical, and `notes-header` and `archive-metadata` refuse a
    hyphen-led source directory with `source-directory must not begin with
    '-'`, even where it exists. Each exits 1 with the gate's message where
    the shell printed the parser's error, with 2 exceptions where the shell
    could pass: BSD sed reads options only before its script, so on macOS
    the shell's `notes-header` read such a directory; and `python-release`
    reads a lone `-` as a value, so the shell's `archive-metadata` read a
    tracked directory named `-`.
  - The skill-archive gates hand the commit to `git ls-tree` before `--`,
    and a directory's `SKILL.md` path to grep. A hyphen-led commit fails as
    having no tracked files or no skill directories, and a hyphen-led skill
    directory fails as lacking exactly one `SKILL.md`, without the tool's
    usage text. Through grep's `-f` form, which reads patterns from a file
    named in the directory, the shell could pass such a directory; the
    binary never does.
  - The skill-archive gates count a `SKILL.md` in ASCII letters of either
    case, with `ſ` (U+017F) for `s` and `ı` (U+0131) for `i`, as GNU grep
    does in a UTF-8 locale, in every locale; in the C locale the shell's
    grep counted neither.
  - A skill directory listed by a parent line whose name is not UTF-8 is
    refused as unsafe, shown with replacement characters. In a UTF-8 locale
    the shell's grep dropped that line as binary and skipped the directory,
    so the shell passed the rest of the parent, or failed as having no skill
    directories; in the C locale it refused it as unsafe.
  - The shell's `[[ =~ ]]` ranges follow the locale; the binary's are ASCII.
    Where `[a-z]` matches more letters (`é` in `en_AU.UTF-8`, `et_EE.UTF-8`
    and `lt_LT.UTF-8`) the shell passed a name the binary refuses. In
    `tr_TR.UTF-8` and `az_AZ.UTF-8`, `[a-z]` and `[A-Z]` leave out `i` and
    `I` and grep does not match `SKILL.md` with `skill\.md`, so the shell
    fails every non-empty list where the binary may pass. The binary keeps its answer there: those refusals are false,
    and would block every correct skill release on such a runner.
  - A gate that prints (`archive-metadata` and the skill-archive gates)
    exits 1 with `release-policy: stdout is closed` when the caller closed
    stdout, where the shell's printf failed with a write error. The shell's
    `archive-metadata` writes through a pipe to `tr`, which failed there on
    some hosts and passed on others. A stdout sent to `/dev/null`, read-write
    or not, passes in both. The check is Unix only. A write that fails (a
    full device, a read-only descriptor, a pipe with no reader) exits 1 with
    `release-policy: stdout: <error>`; the shell exited 1 with a write error
    (for `archive-metadata`, where the host's `tr` failed), except on a pipe
    with no reader, where SIGPIPE ended it silently with status 141.
  - The GitHub gates refuse a repository that is not `owner/name`, or has a
    `.` or `..` part, with `<function>: '<repo>' is not owner/name` before
    calling gh; the shell asked GitHub for that path.
  - `no-existing-release` refuses a tag holding `"`, `\` or a control
    character with `'<tag>' cannot be matched in the release list`. The
    shell wrote the tag into its jq program, which only `gate_tag_format`
    made safe.
  - `main-contains` reads the comparison as the shell's jq did. Where jq
    failed on it (a value it cannot index, or text that is not JSON) the
    shell also printed jq's error. A body of several JSON values, for which
    jq printed one verdict each, JSON the binary's parser refuses (a lone
    surrogate escape, nesting past its limit) and text jq read that is not
    JSON (`NaN`, `nan` or `Infinity` literals, a leading byte order mark)
    fail as `could not be compared with`.
  - gh output holding a NUL byte never matches a commit or counts as no
    release; bash dropped NUL bytes from `$(...)`.
  - A gh that cannot start prints `release-policy: <gh>: <error>` where bash
    printed `command not found`; both fail. Neither sets a timeout on gh.
  - gh's stdin is closed, where the shell's gh inherited it; `gh api` reads
    stdin only for `--input -`, which no gate passes. gh output that is not
    UTF-8 is compared after replacing those bytes, so it never equals a
    commit and still counts as a release, as in the shell. A
    `GITHUB_WORKFLOW_REF` that is not UTF-8 reads as empty and is refused;
    bash compared its bytes. The binary reads `GH` only when exported.
  - `notes-header` on a notes file it cannot read exits 1 with
    `first line ''`, where the shell printed sed's error.
  - `archive-metadata` with a source directory it refuses exits 1 even where
    the caller ignores errors, where the shell then read the version file at
    the checkout root and passed.
  - A version file that cannot be read exits 1 with an OS error where Python
    printed a traceback.
  - The composites read a failed input check, tag or version as a failure
    wherever they run. The shell stopped there only under `set -e`, by
    reading no line from the failed command; called from `if` or after
    `||`, it carried on with empty values.
  - `release` refuses a hyphen-led version file with `run_release_gates:
    version-file must not begin with '-'`, and the composites refuse a
    hyphen-led source directory with `<function>: source-directory must not
    begin with '-'`, where the shell printed `python-release`'s usage error.
    A lone `-` is the exception: `python-release` reads it as a value, so the
    shell's `run_release_gates` read a tracked version file named `-` and
    `write_release_input_outputs` accepted a tracked directory named `-`,
    where the binary refuses both.
  - An unknown version parser gives `release-policy: version-parser must be
    'pyproject' or 'python-literal'` where the shell printed `python-release`'s
    invalid-value usage text, and a hyphen-led tag prefix gives
    `release-policy: tag-prefix must be empty or lower-case and hyphenated`
    where the shell printed its usage error.
  - The composites append their outputs to `GITHUB_OUTPUT` as the shell's
    `echo "<name>=<value>"` lines did, the same names in the same order, in
    one write, and only after every gate passed. `release` and
    `archive-release` skip the write when `GITHUB_OUTPUT` is unset or empty,
    as the shell did. `release-inputs` refuses an unset or empty
    `GITHUB_OUTPUT` and an unset `GITHUB_WORKSPACE` with its own message,
    where bash stopped on an unbound variable or an empty file name. A value
    holding a line feed or carriage return, which would add an output line
    (only the checkout directory and `GITHUB_WORKSPACE` can hold one), is
    refused, where the shell wrote it; so is a `GITHUB_OUTPUT` that is a
    symbolic link, which the shell followed, and a `GITHUB_WORKSPACE` that is
    not UTF-8. An output file that cannot be opened or written fails with
    `<function>: cannot write GITHUB_OUTPUT <path>: <error>` where bash
    printed its redirection error.
- A TOML integer outside the 64-bit range or a float that overflows to
  infinity makes `pyproject.toml` invalid; `tomllib` accepted both.
- `publish-archives`, `publish-binaries` and `publish-python` take the same 6
  positional arguments as the shell scripts (`TAG EXPECTED_COMMIT STEM VERSION
  SOURCE_PATH SOURCE_DIRECTORY`), read `GITHUB_REPOSITORY`, `GITHUB_SHA`,
  `GITHUB_WORKFLOW_REF`, `GITHUB_WORKSPACE` and `GITHUB_STEP_SUMMARY`, and run
  the same `git` and `gh` sequence with matching draft cleanup (`refusing
  cleanup because the exact current draft identity was not proven`), CRLF-only
  release-note equivalence and job-summary warnings (`could not write the job
  summary`). Differences: CLI usage errors exit `2` through `clap` (the scripts
  exited `64`), runtime refusals exit `1` with one `release-policy: ...` line
  on stderr and empty stdout (whereas `diff -u` in the shell scripts wrote
  unified diffs to stdout on asset-digest or release-note mismatches),
  `create-release.json` is written inside a private per-run temporary directory
  rather than fixed `/tmp/*` paths, the main-branch check calls
  `gates_github::main_contains` in-process instead of re-sourcing
  `scripts/gates.sh`, and a hidden `--delay-ms` override lets tests avoid 5 s
  retry waits. `publish-binaries` also takes `--extra-asset NAME`, once per
  extra asset in `SOURCE_PATH/dist`, which the scripts never had: it uploads
  each after the fixed assets only if it is a plain, new, non-empty regular
  file whose digest `SHA256SUMS` lists, and refuses the release otherwise.
- `audit-lockfiles`, `audit-binaries`, `audit-binary-canaries`,
  `admitted-linkage` and `audit-python-deps` replace the retired audit shell
  scripts, preserving their arguments, `64` usage/semantic-refusal exit codes,
  `127` missing-scanner exit code and `1` failure exit codes.
  `audit-binary-canaries` extracts USTAR/PAX/GNU `.tar.gz` and `.zip` archives
  and verifies `SHA256SUMS` and executable magic bytes in-process without `jq`,
  `tar`, `unzip`, `sha256sum` or `od`; `admitted-linkage` validates Mach-O and
  `llvm-readobj` output in-process; and `audit-python-deps --resolve-uv-lock`
  resolves workspace `pyproject.toml` files natively without embedded Python.
  As uv does, it reads the component's own workspace table, then only the
  nearest `pyproject.toml` above it; the script searched every parent.
- A pattern passed to the library's `egress::scan_text` in place of the
  default set, which `check-egress` always uses, ignores case by Unicode
  simple case folding rather than `re.IGNORECASE`'s rules: an `i` there does
  not also match U+0130 or U+0131.
