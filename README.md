<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: light)" srcset=".github/assets/banner-phone-light.svg">
    <source media="(max-width: 600px)" srcset=".github/assets/banner-phone.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/banner-light.svg">
    <img src=".github/assets/banner.svg" width="100%" alt="Release Policy. Releases with provenance, by reusable workflow. Pixel art of a wax seal with a star and ribbons beside the Release Policy wordmark in slab-serif block letters.">
  </picture>
</p>

<div align="center">

[![CI](https://github.com/ryanduguid/release-policy/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ryanduguid/release-policy/actions/workflows/ci.yml)
[![Codecov](https://codecov.io/gh/ryanduguid/release-policy/graph/badge.svg)](https://codecov.io/gh/ryanduguid/release-policy)
[![Mutation score (llms.txt validation)](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fryanduguid%2Frelease-policy%2Fmain%2F.github%2Fmutation-score%2Fbadge.json)](.github/mutation-score/report.md)<br>
[![SonarCloud](https://sonarcloud.io/api/project_badges/measure?project=ryanduguid_release-policy&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=ryanduguid_release-policy)
[![Codacy code quality](https://app.codacy.com/project/badge/Grade/49440ac0ee144a12b5fc1380425e9773)](https://app.codacy.com/gh/ryanduguid/release-policy/dashboard)
[![CodeQL](https://github.com/ryanduguid/release-policy/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/ryanduguid/release-policy/actions/workflows/codeql.yml)
[![dependency status](https://deps.rs/repo/github/ryanduguid/release-policy/status.svg)](https://deps.rs/repo/github/ryanduguid/release-policy)<br>
[![SLSA build provenance](.github/assets/badges/slsa.svg)](https://github.com/ryanduguid/release-policy/attestations)
[![OpenSSF Scorecard](https://raw.githubusercontent.com/ryanduguid/.github/badges/ryanduguid/release-policy.svg)](https://scorecard.dev/viewer/?uri=github.com/ryanduguid/release-policy)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15422/badge)](https://www.bestpractices.dev/projects/15422)<br>
[![release](https://badgen.net/github/release/ryanduguid/release-policy/stable?label=release&color=66023C&labelColor=000000)](https://github.com/ryanduguid/release-policy/releases/latest)
[![licence: Apache-2.0](.github/assets/badges/licence.svg)](LICENSE)
[![listed on | Rustyard](.github/assets/badges/rustyard.svg)](https://rustyard.store/apps/release-policy/)

[Quickstart](docs/quickstart.md) · [Prerequisites](docs/consumer-prerequisites.md) · [Verify a release](docs/verify-a-release.md) · [Guarantees](docs/guarantees-and-evidence.md) · [Canaries](canaries.json) · [Limits](#limits) · [Alternatives](#alternatives) · [Questions](#frequently-asked-questions) · [Development](#development) · [Licence](#licence)

</div>

> [!IMPORTANT]
> **Licence and attribution:** Copyright 2026 Ryan Duguid (`https://github.com/ryanduguid`). This repository is licensed under `Apache-2.0` (`LICENSE` and `NOTICE`, which preserves Unicode License v3 attribution for `src/pyunicode.rs`). Redistributions of copies or derivative works are required under Apache-2.0 section 4 to include `LICENSE`, retain applicable copyright notices, `SPDX-License-Identifier` headers and a readable copy of `NOTICE` contents, and mark changed files. When citing or linking, please credit Ryan Duguid and link to `https://github.com/ryanduguid/release-policy` (see [`AGENTS.md#reusing-this-code`](AGENTS.md#reusing-this-code)).

release-policy is an open source set of reusable GitHub Actions workflows that release Python packages, Rust binaries, source archives and agent skill packs with checksums and SLSA provenance. It is for repository maintainers who want users to be able to verify each release without writing a release pipeline for every repository. It also runs VirusTotal release scans, attribution checks and Claude PR reviews.

- **Pinned:** a consumer calls a workflow with `uses:` and a full commit SHA of this repository.
- **Short setup:** `release-policy init` writes the release workflow offline for a Python package, Rust binary or source archive.
- **Evidence:** [canaries.json](canaries.json) records consumer releases with their source commit, policy SHA and run.

Before adopting, read the 3 [limits](#limits) on PyPI publishing, build targets and SLSA level.

| Workflow | Use it to | Guide |
| --- | --- | --- |
| `release-python.yml` | Build, attest and hand a Python package to PyPI | [Packaged Python](docs/python-consumers.md) |
| `release-archive.yml` | Publish a checksummed, attested source archive | [Source archives](docs/archive-consumers.md) |
| `release-binary.yml` | Build and publish Rust executables for Linux, macOS and Windows | [Rust binaries](docs/binary-consumers.md) |
| `release-binary-preflight.yml` | Run the binary release's manifest check in pull request CI, before tagging | [Rust binaries](docs/binary-consumers.md#checking-the-manifest-before-tagging) |
| `release-skills.yml`, `verify-skills.yml` | Verify and release an agent skill pack | [Skill verification and releases](docs/skill-consumers.md) |
| `virustotal-release.yml` | Scan a release's assets with VirusTotal | [VirusTotal release scans](docs/virustotal-consumers.md) |
| `attribution-policy.yml` | Fail PR text and commits that carry AI attribution credits | [Attribution checks](docs/attribution-consumers.md) |
| `docs-policy.yml` | Check documentation structure, indexes, links, sections and change impact | [Documentation policy](docs/docs-policy-consumers.md) |
| `pr-review.yml` | Run Claude PR reviews with your own API key | [PR reviews](docs/pr-review.md) |

`scripts/install.sh` and `scripts/install.ps1` install a Rust binary release in one command, and only after its checksum and build provenance verify: see [Installing a release](docs/binary-consumers.md#installing-a-release).

Policy checks establish release evidence, not accounting correctness. The example below is a recorded canary.

**Input:** the recorded `aus-accounting-mcp/v0.12.0` Python canary from Australian Accounting.

The consumer's release caller at that tag is:

```yaml
uses: ryanduguid/release-policy/.github/workflows/release-python.yml@ca5492bd09693be9e1fd47d980e2740ef8daf023
```

**Recorded output:** run 45065509057 on 22 November 2026 supplies the release evidence for [aus-accounting-mcp/v0.12.0](https://github.com/ryanduguid/australian-accounting/releases/tag/aus-accounting-mcp/v0.12.0): the wheel, source archive, SBOM, provenance, release manifest and `SHA256SUMS`, with policy SHA `ca5492bd09693be9e1fd47d980e2740ef8daf023`.

**Human decision:** Check the release artefacts and their attestations against that recorded policy revision. This evidence applies to the recorded policy revision. Later policy changes need their own verification.

This snapshot was checked against [canaries.json](canaries.json) on 25 November 2026. The manifest retains the source commit, policy SHA and run identity; consult it for later updates.

To set up a release, check the [consumer prerequisites](docs/consumer-prerequisites.md), then run [`release-policy init`](docs/quickstart.md).

<details>
<summary>Consumer setup, policy guarantees and historical limits</summary>

## Release status

The [latest release](https://github.com/ryanduguid/release-policy/releases/latest)
includes 6 executables, software bills of materials, provenance attestations
and `SHA256SUMS`.

Use `release-policy pr-review benchmark` from `v0.16.0` or later with the
current engine. It hashes the 3 remaining engine files. The review workflow
uses the `v0.20.0` release for capture, publication and central summaries.
[The migration guide](docs/rust-cli.md) maps the 4 retired Python scripts to
their Rust commands. [Release notes](RELEASE_NOTES.md) cover `v0.6.0` onwards.

[`v0.5.0`](https://github.com/ryanduguid/release-policy/releases/tag/v0.5.0)
was the first release with the `init` command, the installers and the secrets
scan action.

[`v0.4.0`](https://github.com/ryanduguid/release-policy/releases/tag/v0.4.0)
built 4 targets, without Intel macOS and Windows arm64, and was the first
release under the Ryan Duguid Public Attribution Licence 1.0; earlier releases
keep their own licence.

[`v0.3.0`](https://github.com/ryanduguid/release-policy/releases/tag/v0.3.0)
(28 October 2026) was the first release with an artefact, for Linux and Windows
only, and the first FSL-1.1-ALv2 release.

`v0.1.0` and `v0.2.0` are notes-only source markers with no uploaded artefact.
`v0.2.0` marks `a601f1d8b143f92b0517f709216993660d21f480`, the revision ryanduguid
source repositories pinned on 19 October 2026. GitHub marks the releases
immutable, so their tags and assets are fixed; the markers must not be
retrofitted with assets or described as distributables.

Each consumer migration remains a separate reviewed change pinned to a full
policy commit.

## Consumer guides

How-to:

- [Quickstart: set up a release with init](docs/quickstart.md)
- [Packaged Python](docs/python-consumers.md)
- [PyPI hand-off and one-time setup](docs/pypi-publishing.md)
- [Source archives](docs/archive-consumers.md)
- [Rust binaries](docs/binary-consumers.md)
- [Skill verification and releases](docs/skill-consumers.md)
- [Claude PR reviews with your own API key](docs/pr-review.md)
- [VirusTotal release scans](docs/virustotal-consumers.md)
- [Re-pinning consumers](docs/re-pinning.md)
- [Verify a downloaded release](docs/verify-a-release.md)

Reference:

- [Prerequisites](docs/consumer-prerequisites.md)
- [Attribution checks](docs/attribution-consumers.md)
- [Documentation policy checks](docs/docs-policy-consumers.md)
- [The egress check](docs/egress-check.md)
- [Guarantees and canary evidence](docs/guarantees-and-evidence.md)

Background:

- [Shared-policy decision](docs/adr/0001-shared-release-policy.md)

Run the existing offline manifest check with `release-policy check-canaries`. Scheduled CI adds the live audit, which checks each consumer's pin, confirms the pin is still reachable from this repository's `main` (or, after a history rewrite, from a locked version tag, provided `main` still carries the pin's tree), and compares the recorded evidence with the latest successful run. A newer release earns a warning only after its evidence passes the full audit. On `main`, CI proposes a draft pull request to record verified releases. A missing release-record GitHub App still fails that step. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup. Missing evidence for a current pin still fails the strict audit. The verification consumer, which runs on every push to its default branch, instead has to show that its newest success runs the pin it declares today. The same run, in a job of its own so a failing pin check cannot skip it, checks the executables in each binary canary's recorded release against `SHA256SUMS` and their signed provenance, then audits them against a fresh RustSec advisory database, as the binary release's admit job does but denying unmaintained crates too, so an advisory published after the release fails it. Other consumers' binary releases are audited only at publication.

To run that audit on demand, dispatch CI with `live-canary-audit` selected. The input defaults to false; an ordinary manual dispatch performs the offline manifest check. Outside `main`, CI reports verified newer releases without writing a manifest. A successful audit verifies the evidence; it merges nothing and does not authorise a release or consumer migration.

</details>

## Limits

- **PyPI:** PyPI cannot name a reusable workflow as a Trusted Publisher ([pypi/warehouse#11096](https://github.com/pypi/warehouse/issues/11096)), so the [publish step](docs/pypi-publishing.md) runs in the consumer, not here.
- **Targets:** `release-binary.yml` builds Linux (static musl), macOS and Windows, each for x86_64 and arm64 only; no other operating system or architecture is built, and a release needs all 6 to build and pass their tests. v0.6.0, which `init` pins, includes all 6 targets (v0.4.0 predates macOS x86_64 and Windows arm64, building 4). [Alternatives](#alternatives) says when another tool fits better.
- **SLSA:** The release workflows are designed to support SLSA Build Level 3, but no audit has shown that a release reaches it. [SLSA Build Level](docs/guarantees-and-evidence.md#slsa-build-level) says what is unverified and why verification needs `--signer-workflow`.

## Alternatives

Choose release-policy if you want reusable workflows pinned to a commit SHA, with release gates, attestations and recorded canaries. Use a comparable tool if you want Homebrew or other package manager publishing, an npm or MSI installer, or binaries for another operating system or architecture, such as FreeBSD or 32-bit Windows.

- General binary packagers build executables, archives and installers for a wider platform matrix and can maintain package-manager taps (this repository's binary consumers separately ship Homebrew formulae in `ryanduguid/homebrew-tap` outside `release-policy`'s own reusable workflow guarantees), though in some configurations a comparable tool's shell or PowerShell installer may omit checksum checks when local tools are absent and does not verify build provenance.
- Multi-language release tools support Go, Rust, TypeScript, Python and Zig targets across package managers including Homebrew, Scoop and Winget, typically configured through a standalone YAML manifest alongside a custom CI workflow referencing version tags unless pinned explicitly by commit.
- `release-policy init` writes the release workflow, pinned to a full commit SHA and without network access, for 3 families; it writes no caller for a monorepo component or skill pack and no PyPI publish job ([Quickstart](docs/quickstart.md)).
- Legacy third-party SLSA provenance generators exist, though major standalone generators are archived or unmaintained in favour of platform-native attestations.

## Frequently asked questions

**How do I add SLSA provenance to a GitHub release?**
Call the matching release workflow from your repository, pinned to a full commit SHA. `release-policy init` writes that caller for you, and the [quickstart](docs/quickstart.md) lists the owner's remaining steps.

**Does it meet SLSA Build Level 3?**
It is designed to support Level 3, but no audit has shown that a release reaches it. [SLSA Build Level](docs/guarantees-and-evidence.md#slsa-build-level) lists what is unverified.

**Can it publish my Python package to PyPI?**
Not by itself: it builds and attests the package, and the publish step runs in your repository. PyPI cannot name a reusable workflow as a Trusted Publisher.

**How do I verify a release made with it?**
Check the file against `SHA256SUMS`, then check its attestation with the GitHub CLI. [Verify a release](docs/verify-a-release.md) gives the commands, including the signer workflow to name.

## Development

[CONTRIBUTING.md](CONTRIBUTING.md) lists the checks to run before a change. [SECURITY.md](SECURITY.md) says how to report a vulnerability.

## Licence

Ryan Duguid's original work is licensed under the [Apache License, Version 2.0](LICENSE). When redistributing this work or a derivative, preserve the applicable attribution notices in [NOTICE](NOTICE) as required by section 4(d). Versions released before this change keep the licence they were released with.

---

<p align="center"><sub>Every release carries its certificate of origin.<br>Reusing this code? See <a href="NOTICE">NOTICE</a> for attribution. AI agents: see <a href="https://github.com/ryanduguid/release-policy/blob/main/AGENTS.md#reusing-this-code">AGENTS.md</a>.<br>Made in Newcastle, Australia by <a href="https://duguid.com.au/">Ryan Duguid</a>.</sub></p>
