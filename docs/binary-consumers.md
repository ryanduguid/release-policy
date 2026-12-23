## Using the Rust binary release workflow

A Rust component that ships executables calls `release-binary.yml`. One tag
gets one immutable release holding the deterministic source archives and an
executable for each fixed target (`.github/workflows/release.yml` in the
consumer):

    name: Release
    on:
      push:
        tags: ["v*"]
    permissions:
      contents: read
    jobs:
      release:
        permissions:
          actions: read
          attestations: write
          contents: write
          id-token: write
        uses: ryanduguid/release-policy/.github/workflows/release-binary.yml@<full-40-char-commit-sha>
        with:
          artifact-stem: example-tool
          required-checks: |
            .github/workflows/ci.yml: test

Replace `<full-40-char-commit-sha>` with a commit you have reviewed. This
prints the commit of this repository's latest release:

    gh api repos/ryanduguid/release-policy/commits/$(gh api repos/ryanduguid/release-policy/releases/latest --jq .tag_name) --jq .sha

Release v0.3.0 predates the Linux arm64 and macOS arm64 targets, `data-files`
and several names in `binary`; use those only with v0.4.0's commit or a later
one. v0.4.0 predates the macOS x86_64 and Windows arm64 targets, which need
v0.5.0's commit or a later one. Every target
is required: no input leaves one out, and a release fails unless your code
builds and its tests pass on all 6. A component that cannot yet build one
stays on v0.4.0's commit until it can.

`binary` names the Cargo binary target when it differs from `artifact-stem`,
or several targets separated by spaces; each archive ships all of them.
`data-files` lists files the executables need at run time, such as a CA
bundle, one path per line relative to the crate directory:

        with:
          artifact-stem: example-tool
          binary: example-tool example-tool-helper
          data-files: |
            certs/ca-bundle.pem

Each ships beside the executables under the last part of its path, so
`certs/ca-bundle.pem` becomes `ca-bundle.pem`. It must be a tracked regular
file inside the crate directory, reached through no symbolic link, and its
name must not repeat another member's or a document's.
`source-directory` and `tag-prefix` select a nested crate and its namespaced
tag, as for [source archives](archive-consumers.md). Optional `dry-run`
(`false` by default) skips release publication (`contents: write`, creating no
tag or GitHub release) whilst still rehearsing checks, 6-target builds,
admission, SBOMs and GitHub attestations (`attestations: write`,
`id-token: write`) for the rehearsed commit.
`required-checks` has the
same meaning as there: the named checks must have succeeded on `main` for the
exact release commit before anything is built. A tool that uses the network
names its TLS and DNS tests here; the release workflow cannot know them.

`extra-assets` adds files that the release workflow receives from an artefact
uploaded earlier in the same run, such as an MCP bundle that a job of your own
produced. Upload them as one artefact and name it in `extra-assets-artifact`;
list each file name, one per line, in `extra-assets`. The files must sit at
the artefact's root. A per-attempt artefact name, such as one ending in
`${{ github.run_attempt }}`, stops a re-run picking up an earlier attempt's
artefact:

    jobs:
      bundle:
        permissions:
          contents: read
        runs-on: ubuntu-24.04
        steps:
          # Check out, then build dist/example-tool.mcpb.
          - uses: actions/upload-artifact@<full-40-char-commit-sha> # v7
            with:
              name: example-tool-mcpb-${{ github.run_attempt }}
              path: dist/example-tool.mcpb
              if-no-files-found: error
      release:
        needs: bundle
        permissions:
          actions: read
          attestations: write
          contents: write
          id-token: write
        uses: ryanduguid/release-policy/.github/workflows/release-binary.yml@<full-40-char-commit-sha>
        with:
          artifact-stem: example-tool
          extra-assets-artifact: example-tool-mcpb-${{ github.run_attempt }}
          extra-assets: |
            example-tool.mcpb
          required-checks: |
            .github/workflows/ci.yml: test

The publisher treats them as untrusted input and runs none of them. Before
anything is hashed or uploaded it refuses the release unless each name is a
plain file name (letters, digits, `.`, `_` and `-`, starting with a letter or
digit, without `..`, not ending in `.` and at most 128 characters long) that
repeats no other and no fixed asset, ignoring case. A name must not end like
a target archive (`-<version>-<target>.tar.gz` or `.zip`), the ending by which
the installers find an archive, and the artefact must hold exactly the listed
files, each non-empty and regular. Each one is then listed in
`SHA256SUMS`, is a subject of the provenance attestation and is attached
before publication, and `publish-binaries` uploads it only while its bytes
match its `SHA256SUMS` line.

That attestation means less for an extra asset than for a fixed one. For a
fixed asset it shows that this policy's own jobs built, checked and audited
the file. For an extra asset it shows only that this workflow received those
bytes from an artefact of the same run: your job produced the file under its
own control, and it had no SBOM, audit, linkage or reproducibility check.

Both inputs are empty by default, which leaves the release unchanged. They
need a policy commit whose `scripts/gates.sh` pins a `release-policy` release
with `publish-binaries --extra-asset`, the first after v0.16.0. With an
earlier pin, a release or dry run that sets them fails as soon as the extra
assets are validated, before anything is hashed, attested or uploaded.

## Permissions by mode and job

`release-binary.yml` declares `contents: read` at the workflow level and grants
each job only the scopes it needs. A caller grants the same scopes for a
release and a dry run, including `contents: write`: GitHub compares them with
every job in this workflow, including skipped ones, and refuses the call if a
scope is missing. A dry run skips `publish`, the only job that holds
`contents: write`.

| Scope | Caller grants (either mode) | Dry-run jobs hold at most | Why |
| --- | --- | --- | --- |
| `actions` | `read` | `read` | Check required `main` workflow runs in `checks` |
| `attestations` | `write` | `write` | Create provenance and SBOM attestations |
| `contents` | `write` | `read` | Publish the release in `publish` only; `dry-run` creates no tag or release |
| `id-token` | `write` | `write` | Mint the OIDC token used to sign attestations and, with `upload-crate`, to upload the crate |

Minimal caller for `dry-run: true`:

    name: Release dry run
    on:
      workflow_dispatch:
    permissions:
      contents: read
    jobs:
      dry-run:
        permissions:
          actions: read
          attestations: write
          contents: write
          id-token: write
        uses: ryanduguid/release-policy/.github/workflows/release-binary.yml@<full-40-char-commit-sha>
        with:
          artifact-stem: example-tool
          dry-run: true
          required-checks: |
            .github/workflows/ci.yml: test

Per-job grants inside `release-binary.yml`:

| Job | Runs when | Permissions | Role |
| --- | --- | --- | --- |
| `checks` | Release and dry run | `actions: read`, `contents: read` | Verify `main` head and required checks without fetching consumer code |
| `build` | Release and dry run | `contents: read` | Build and test all 6 targets natively |
| `admit` | Release and dry run | `contents: read` | Check linkage, generate SBOMs and run `cargo-audit` without write or OIDC scopes |
| `publish` | Release (`!inputs.dry-run`) | `attestations: write`, `contents: write`, `id-token: write` | Re-admit archives, sign and verify attestations and publish the immutable release |
| `crate-publish` | Release with `upload-crate: true`, after approval | `contents: read`, `id-token: write` | Upload the crate to crates.io with a temporary token |
| `dry-run` | Dry run (`inputs.dry-run`) | `attestations: write`, `contents: read`, `id-token: write` | Re-admit archives and sign and verify attestations without creating a tag or release |

## What the component must provide

- A tracked `VERSION` file with one `MAJOR.MINOR.PATCH` line, equal to the tag
  version and to the literal `[package] version` in `Cargo.toml`. Workspace
  inheritance of the name or version is refused.
- `publish = false` in `[package]` for the default `crate-registry: none`.
  For a crate released separately on crates.io, set `crate-registry: crates-io`
  in the workflow and `publish = ["crates-io"]` in the manifest. In both modes,
  the workflow publishes the binaries to GitHub Releases. It uploads the crate
  only when `upload-crate` is also set
  ([Uploading the crate to crates.io](#uploading-the-crate-to-cratesio)).
- Code and tests that build and pass on each target below, and an
  executable that answers `--version` with a first line ending in the
  version, for each binary shipped.
- A committed `Cargo.lock`; every Cargo command runs with `--locked`.
- A `rust-toolchain.toml` pinning an exact `MAJOR.MINOR.PATCH` channel, in the
  crate directory or a parent inside the repository. The nearest one is used.
- `LICENSE` and `README.md`, and `NOTICE` where the licence needs one, in the
  crate directory or else at the repository root.
- `RELEASE_NOTES.md` with the version header the [release gates](rust-cli.md)
  require.

## Checking the manifest before tagging

The release refuses a `Cargo.toml` whose `publish` setting disagrees with
`crate-registry`, whose version differs from `VERSION` or which lacks a named
binary, but only once the tag is pushed. `release-binary-preflight.yml` runs
that same check with no tag, build or release. Call it from pull request and
`main` CI with the release caller's `artifact-stem`, `crate-registry`,
`binary`, `source-directory` and `tag-prefix`, pinned to the same commit as
`release-binary.yml`:

    jobs:
      release-preflight:
        permissions:
          contents: read
        uses: ryanduguid/release-policy/.github/workflows/release-binary-preflight.yml@<full-40-char-commit-sha>
        with:
          artifact-stem: example-tool
          crate-registry: none

## Uploading the crate to crates.io

Set `upload-crate: true` with `crate-registry: crates-io` and the release also
uploads the crate through
[crates.io Trusted Publishing](https://crates.io/docs/trusted-publishing), with
no stored token. It is `false` by default, which leaves the release unchanged.
Before setting it:

1. Upload the crate's first version by hand with a crates.io API token. Trusted
   Publishing cannot create a crate.
2. Create an environment named `crates-io` in your repository with at least 1
   required reviewer and administrator bypass turned off. Limit it to your
   release tags. If the person who pushes the tag is the only reviewer, leave
   'Prevent self-review' off.
3. In the crate's crates.io settings, add a GitHub publisher with your
   repository, the environment `crates-io` and the file name of your own
   workflow that calls `release-binary.yml`, such as `release.yml`. Do not
   enter `release-binary.yml`: crates.io checks the calling workflow's name.
   Renaming your file stops uploads until you change this setting.

Give each crate its own calling workflow. The temporary token covers every
crate registered with the same repository, file name and environment.

In a release and a dry run, `checks` reads the environment before anything is
built. It stops if it cannot read the environment, no reviewer is required or
administrators can bypass the rules, because GitHub creates a missing
environment without protection. The Linux x86_64 `build` job then runs
`cargo package --locked` and writes the crate's name, version, commit and
SHA-256 to the run summary.

In a release, `crate-publish` waits for approval after the GitHub release is
published. GitHub allows 30 days. Compare the summary with the release you
expect before approving. The job then packages the tagged source again without
building it, reports that SHA-256 too, uploads the crate and requires the
crates.io index to list the same digest. `checks` reads the environment only
once, so do not change or delete it whilst a release is running or waiting. If
the job fails, re-run only the failed job: it needs approval again, and uploads
nothing when that exact crate is already live. If you decline the upload, the
GitHub release stays published.

A job in your workflow that `needs` the release job waits for the approval too,
and is skipped if the upload is declined or fails.

## Verifying a crates.io release

To upload by hand instead, start from the approved release commit, inspect
`cargo package --locked --list` and run
`cargo publish --dry-run --locked --registry crates-io`. Record the SHA-256
of the resulting `.crate` for the exact release toolchain and checkout.

After publishing, use a release of the policy CLI with `verify-crate` to compare
the approved package digest with the Cargo index. Use a clean Cargo
configuration and set `$installRoot` to an empty scratch directory so Cargo
checks crates.io and performs a fresh install. Public read-back needs no
publishing token.

```powershell
release-policy verify-crate --name $package --version $version --sha256 $approvedDigest &&
    cargo install --locked --registry crates-io --root $installRoot --version "=$version" $package
```

If Cargo times out whilst waiting for a new version to reach the index, repeat
the read-back and install checks. Cargo may have accepted the upload before the
timeout.

## Recording the released commit

The build step sets `RELEASE_SOURCE_COMMIT` to the released commit, which the
`checks` job required to be `main`'s head, and refuses to build unless it is
40 lowercase hexadecimal characters. `cargo test` and the build both see it, so
a crate can record it at compile time:

    const SOURCE_COMMIT: &str = match option_env!("RELEASE_SOURCE_COMMIT") {
        Some(commit) => commit,
        None => "unknown",
    };

Builds outside this workflow, and callers pinned to a policy commit from
before this change, leave it unset.

## What the workflow does

1. `checks` holds only `actions: read` and `contents: read`, never fetches the
   consumer tree, and requires the release commit to be `main`'s head with the
   named checks green.
2. `build` runs once per target with `contents: read` only, each natively
   on its own runner: `x86_64-unknown-linux-musl` on `ubuntu-24.04` and
   `aarch64-unknown-linux-musl` on `ubuntu-24.04-arm`, both with
   `musl-tools`; `x86_64-apple-darwin` on `macos-15-intel` and
   `aarch64-apple-darwin` on `macos-15`; and `x86_64-pc-windows-msvc` on
   `windows-2025` and `aarch64-pc-windows-msvc` on `windows-11-arm`, both with
   a static C runtime, Control Flow Guard (`-C control-flow-guard`) and a
   filename-only PDB path (`/PDBALTPATH:%_PDB%`). Each checks out the tag
   without line-ending conversion, runs `cargo test --locked --target <target>`,
   builds with `--remap-path-prefix` (remapping the workspace, Cargo home,
   sysroot and home directories) and the pinned `cargo-auditable` so each
   executable carries its dependency list, packages
   the executables with the data files and with `LICENSE`, `README.md` and
   `NOTICE` where present, extracts the archive again, smoke-tests each
   executable's `--version`, verifies no unremapped workspace build path remains
   in the binary, and inspects its linkage. On Linux it may load no
   dynamic library and name no interpreter. On macOS, which has no static
   executables, it must be a thin executable file for the target's
   architecture, never a universal one, that loads only libraries macOS
   ships, by absolute path: one directly in `/usr/lib` or a framework in `/System/Library/Frameworks`, never one
   through `@rpath`, `@executable_path` or `@loader_path`, or from Homebrew or
   `/usr/local`. Its load commands are read directly, so every kind of library
   load counts, and one that adds a run-path search path, sets dyld
   environment variables or names a dynamic linker other than `/usr/lib/dyld`
   is refused. On
   Windows it may import only DLLs in a pinned set of Windows system
   components, never a C runtime DLL, and must carry the PE hardening flags
   `IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE`, `IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA`,
   `IMAGE_DLL_CHARACTERISTICS_NX_COMPAT` and `IMAGE_DLL_CHARACTERISTICS_GUARD_CF`. The archive and its `.sha256` line go
   to `admit` and the publisher as a uniquely named artefact of the run.
3. `admit` holds `contents: read` only. It runs the steps that rely on tools
   or data fetched at run time (Syft, a rustup toolchain and `cargo-audit`
   with its advisory database), so none of them runs with a write, OIDC or
   attestation scope. It builds the source archives and their SBOM, and
   admits each target's artefact only when it holds exactly the archive and
   its digest line, the digest matches, the members are exactly the expected
   regular files within the size limits, and each document and data file is
   byte for byte the tagged one. It checks the copy it keeps, then repeats
   the linkage check on each admitted executable with `llvm-readobj` from a
   toolchain the policy pins, because the build jobs ran consumer code that
   could have replaced their archive. Syft then writes an SPDX SBOM for each
   target from the dependency lists embedded in its extracted executables,
   and the job requires each SBOM to list the package. `cargo-audit`, at a version the policy pins,
   then checks the same embedded lists against a freshly fetched RustSec
   advisory database, from an empty directory outside the consumer tree. A
   vulnerability, an unsound crate or a yanked one refuses the release, as
   does a failed fetch, a yanked check it could not run or an executable
   whose list it cannot read. An unmaintained crate does not: release-policy's
   scheduled CI fails on one in its own lockfiles and binary canaries. There
   is no ignore list or waiver: update or replace the dependency, then
   release. The job hands the 8 archives and 7 SBOMs to the
   publisher as one artefact, with each file's SHA-256 as a job output.
4. `publish` is the only job with `contents: write`; when `dry-run: true`,
   `dry-run` replaces it with `contents: read` whilst keeping
   `attestations: write` and `id-token: write` to rehearse signing without
   creating a tag or release. Neither job ever runs Cargo, consumer code or the
   admit job's third-party tools. It runs the release gates, reads `Cargo.toml`
   and the toolchain file as data,
   builds the source archives again and admits each target's artefact again
   by the same rules. The admit job's artefact must then hold exactly the 15
   expected files, each matching its digest output and each archive byte for
   byte the publisher's own, so an archive changed together with its digest
   is refused. The publisher keeps only the SBOMs from it and requires each
   binary SBOM to list the package. Without those tools it cannot make the
   SBOMs or repeat the linkage check and the audit, so for these it relies on
   the admit job.
5. `crate-publish` runs only with `upload-crate: true`, after `publish` and an
   approval in the `crates-io` environment. It holds `contents: read` and
   `id-token: write`. It runs Cargo with `--no-verify`, from outside the
   consumer tree, so it neither compiles consumer code nor reads the tree's
   Cargo configuration. Only the upload step receives the crates.io token.

The release holds 17 assets, for `<stem>-<version>`, and any extra assets:

| Asset | Contents |
| --- | --- |
| `.zip`, `.tar.gz` | deterministic source archives |
| `.spdx.json` | SPDX SBOM of the source |
| `-x86_64-unknown-linux-musl.tar.gz`, `-x86_64-unknown-linux-musl.spdx.json` | Linux x86_64 executables, data files, documents and SBOM |
| `-aarch64-unknown-linux-musl.tar.gz`, `-aarch64-unknown-linux-musl.spdx.json` | Linux arm64 executables, data files, documents and SBOM |
| `-x86_64-apple-darwin.tar.gz`, `-x86_64-apple-darwin.spdx.json` | macOS x86_64 executables, data files, documents and SBOM |
| `-aarch64-apple-darwin.tar.gz`, `-aarch64-apple-darwin.spdx.json` | macOS arm64 executables, data files, documents and SBOM |
| `-x86_64-pc-windows-msvc.zip`, `-x86_64-pc-windows-msvc.spdx.json` | Windows x86_64 executables, data files, documents and SBOM |
| `-aarch64-pc-windows-msvc.zip`, `-aarch64-pc-windows-msvc.spdx.json` | Windows arm64 executables, data files, documents and SBOM |
| `SHA256SUMS` | digests of the 15 assets above and of each extra asset |
| `.intoto.jsonl` | signed provenance bundle |

Each file `extra-assets` lists is a further asset under its own name, without
an SBOM attestation.

`SHA256SUMS` does not list the bundle, because the attestation covers
`SHA256SUMS` and is created after it. Each archive also has an SBOM
attestation. Before publication the workflow verifies every attestation with
the repository, tag, source commit, signer workflow and policy commit pinned.

## Downloading a release

Download an explicit version and target, never `latest`, and check it before
extracting or running anything:

    tag=v1.2.3
    asset=example-tool-1.2.3-x86_64-unknown-linux-musl.tar.gz
    pins=(--repo owner/example-tool --source-ref "refs/tags/$tag"
          --source-digest <tagged-commit-sha>
          --signer-workflow ryanduguid/release-policy/.github/workflows/release-binary.yml
          --signer-digest <release-policy-commit-sha>)
    gh release download "$tag" --repo owner/example-tool --pattern SHA256SUMS --pattern "$asset"
    gh attestation verify SHA256SUMS "${pins[@]}"
    sha256sum --check --ignore-missing SHA256SUMS
    gh attestation verify "$asset" "${pins[@]}"

Use `gh` 2.97.0 or later: older versions read the `--signer-workflow` value as
a regular expression, so a lookalike signer name could match
([GHSA-mm27-mwq9-fr5g](https://github.com/advisories/GHSA-mm27-mwq9-fr5g)).

Verify `SHA256SUMS` before trusting the digest it lists. Add
`--predicate-type https://spdx.dev/Document/v2.3` to the archive check when
relying on its SBOM. Fail closed on any mismatch: a checksum alone, or a
signature check without the pins, is not enough.

The operator confirms release immutability is enabled before tagging; the
workflow token cannot read that setting.

### macOS Gatekeeper and platform signing

`release-binary.yml` publishes GitHub build provenance and SPDX SBOM
attestations, not Apple Developer ID signatures, Apple notarisation or Windows
Authenticode signatures. On macOS, an archive downloaded through a browser
usually carries the `com.apple.quarantine` extended attribute, so Gatekeeper
can block the extracted unnotarised executable when you run it.

Verify `SHA256SUMS` and the archive's pinned attestation first, never after
clearing quarantine. Once verification passes, if Gatekeeper still blocks the
executable, allow it in System Settings under Privacy & Security or remove the
quarantine attribute from that verified file:

    xattr -d com.apple.quarantine ./example-tool

## Installing a release

`scripts/install.sh` (Linux and macOS) and `scripts/install.ps1` (Windows)
download, verify and install one release in a single command. Each takes the
repository, the full tag and, optionally, the directory to install into. On
Linux or macOS:

    curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ryanduguid/release-policy/<full-40-char-commit-sha>/scripts/install.sh | sh -s -- owner/example-tool v1.2.3

In PowerShell on Windows:

    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/ryanduguid/release-policy/<full-40-char-commit-sha>/scripts/install.ps1))) owner/example-tool v1.2.3

Replace `owner/example-tool` and `v1.2.3` with the repository and full tag to
install, and `<full-40-char-commit-sha>` with a commit of this repository that
holds the installers, and read the script at that commit first: the command
runs it unchecked, trusting GitHub and HTTPS to serve that commit's file. A
commit cannot change; a branch such as `main` would run whatever the branch
holds when you run the command. Each installer:

- picks the archive for the running platform: Linux or macOS, x86_64 or
  arm64, through `install.sh`, and Windows x86_64 or arm64 through
  `install.ps1`. On Apple silicon it picks arm64 even from a shell running
  under Rosetta. It refuses any other platform, and Intel macOS and Windows
  on Arm for a release made before those targets were built.
- downloads `SHA256SUMS`, that archive and the provenance bundle from the
  release, and refuses on any failed or partial download, or unless
  `SHA256SUMS` lists exactly one archive for the platform.
- verifies `SHA256SUMS` and the archive against the bundle with
  `gh attestation verify`, pinned to the repository, `refs/tags/<tag>`,
  this repository's `release-binary.yml` as the signer workflow and a
  GitHub-hosted runner, then requires the archive to match its `SHA256SUMS`
  line.
- installs the archive's files, each of which must be a plain file at its top
  level, into the directory: by default `${XDG_DATA_HOME:-$HOME/.local/share}/<stem>`
  or `%LOCALAPPDATA%\Programs\<stem>`. A file of the same name is replaced;
  other files stay. A directory of the same name refuses the install.

Nothing is installed unless every check passes. The files are then renamed
into place one at a time, so an install stopped part way through those renames
can leave old and new files together: run it again. `install.sh` needs `curl`,
`tar` and `sha256sum` or `shasum`; `install.ps1` runs in Windows PowerShell
5.1 or PowerShell 7. Both need the [GitHub CLI](https://cli.github.com/), 2.97.0
or later for the reason above, with no sign-in, because the bundle comes from
the release. Each installer refuses an older version before downloading
anything.

By default neither changes `PATH`: each prints the directory to add. To have
the installer add it, end the command with `--modify-path` for `install.sh`
or `-ModifyPath` for `install.ps1`:

    curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ryanduguid/release-policy/<full-40-char-commit-sha>/scripts/install.sh | sh -s -- owner/example-tool v1.2.3 --modify-path

After a successful install:

- `install.sh` appends one line, which adds the directory to the end of `PATH`
  unless it is already there, to the startup file of the login shell that
  `$SHELL` names: `~/.zshrc` for zsh (in `$ZDOTDIR` when set, also by
  `~/.zshenv`), `~/.bashrc` for bash on Linux and `~/.bash_profile` on macOS,
  `~/.config/fish/config.fish` for fish (in `$XDG_CONFIG_HOME/fish` when
  set) and `~/.profile` for any other shell.
  It checks before downloading anything that it can write that file and
  that the file is not a symbolic link, and the directory must be absolute
  and hold only letters, digits, spaces and
  `_ . / + @ , -`, else nothing is installed. A file that already holds the
  line is left as it is.
- `install.ps1` adds the directory to the end of your user `Path`
  (`HKCU:\Environment`) unless an entry already names it, keeping the rest
  of the value as written and its expandable type, then tells running
  programs that the environment changed. It never reads or writes the
  machine `Path`. A directory holding `;` or `%` is refused before
  anything is installed.

Each prints the file or value it changed and how to undo it. Open a new
terminal for the change to apply.

Unlike the manual check above, the installers do not pin the tagged commit or
the policy commit. They do not establish which commit the tag named, nor
that the run used a policy commit you reviewed, so they trust whoever can push
tags and change workflows in that repository. Use the manual check with both
digests pinned when that matters.
