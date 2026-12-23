# Contributing

This repository publishes the reusable release workflows and the policy scripts
behind them. Every workflow and policy document is digest-pinned by
`tests/test_repository_baseline.sh`, so a change to one of them is a reviewed
policy change: update the digest in the same pull request and say why the
document changed. The digest reads a third-party action pin as its action and
major version only, so a Dependabot minor or patch bump passes without a digest
edit; a major bump, a new action or a pin to this repository still moves the
digest. Consumers pin a full commit SHA and migrate on their own reviewed
schedule.

## Local checks

Python 3.14 or newer; the remaining policy scripts and tests target that
minimum (pyproject metadata parsing now lives in `release-policy
python-release`). CI runs the suite on Python 3.14 and 3.15. Install the pinned
tools, then run what `.github/workflows/ci.yml` runs:

```bash
python -m pip install --require-hashes --only-binary :all: --requirement requirements-ci.txt
python -m ruff check .
python -m mypy
cargo run --locked --bin release-policy -- check-canaries
bash tests/test_repository_baseline.sh
bash tests/test_gates.sh
python -m coverage run --branch --source=scripts -m unittest discover -s tests -p "test_*.py" -v
python -m coverage xml --include="scripts/*.py" -o coverage.xml
diff-cover coverage.xml --compare-branch=origin/main --branch-coverage --fail-under=100
bash tests/test_determinism.sh
```

The input files pin direct tools; the generated requirements files pin their
dependencies and distribution hashes across supported Python versions and
platforms. After editing an input, regenerate the files it feeds with uv and
review the dependency changes:

```bash
uv pip compile requirements-build.in --universal --python-version 3.14 --generate-hashes --output-file requirements-build.txt
uv pip compile requirements-python-check.in --universal --python-version 3.14 --generate-hashes --output-file requirements-python-check.txt
uv pip compile requirements-ci.in --universal --python-version 3.14 --generate-hashes --output-file requirements-ci.txt
uv pip compile requirements-pypi-verify.in --universal --python-version 3.14 --generate-hashes --output-file requirements-pypi-verify.txt
```

`requirements-python-check.txt` pins `twine` and `check-wheel-contents` for the
isolated distribution check in `.github/workflows/release-python.yml`. When
updating it, also regenerate `requirements-ci.txt` (which includes
`requirements-python-check.in`) and verify wheel-only installation on both
Python 3.14 and 3.15.

`requirements-pypi-verify.txt` pins the `pypi-attestations` verifier that a
consumer's PyPI read-back job installs ([docs/pypi-publishing.md](docs/pypi-publishing.md)).

`scripts/install_osv_scanner.sh` pins the OSV-Scanner release version and its
`osv-scanner_linux_amd64` SHA-256 digest from that release's
`osv-scanner_SHA256SUMS`. Update both values together in a reviewed pull
request and verify the `python-audit` CI job passes.

`attribution-policy.yml` pins `.github/actions/no-ai-attribution` by commit.
After a change to that action merges, open a second pull request that repins
the workflow to the merge commit; `tests/test_attribution_pin.py` fails on
push until it lands, and every consumer then moves to the new policy commit.
The job token cannot push a workflow change, so the `Attribution repin`
workflow (`attribution-repin.yml`) prepares that repin after the merge, checks
that it turns the baseline and pin tests green, and files the patch as an issue
titled 'Repin the attribution action'. It refreshes its own open issue rather
than opening another. Apply the patch from a checkout whose credentials may
push workflow changes.

The scheduled CI run records newer releases in `canaries.json` through a draft
pull request from `automation/release-record`. GitHub holds the checks of a pull
request opened with `GITHUB_TOKEN` for approval, so the `release-record` job uses
a GitHub App. Until the owner sets it up, a run that finds a verified newer
release fails and says so. Set up in this order:

1. Install a GitHub App on this repository with read and write access to
   contents and pull requests, and no other write access.
2. Create the `release-record` environment and allow deployments from `main` only.
3. Add the App's private key to that environment as the secret
   `RELEASE_RECORD_APP_PRIVATE_KEY`.
4. Add the App's client ID as the repository variable
   `RELEASE_RECORD_APP_CLIENT_ID`. Add it last, because it turns the job on.

CI also runs pinned ShellCheck and actionlint over `scripts/*.sh`, `tests/*.sh`,
the secrets scan action's scripts and the workflows, and pinned zizmor over the workflows, actions and Dependabot
configuration. Record an accepted zizmor finding, with its reason, in
`.github/zizmor.yml`. Changed lines in `scripts/*.py` need complete branch
coverage.

The Rust CLI in `src/` reimplements the policy scripts; a change to a ported
script needs the same change in Rust. See
[docs/rust-cli.md](docs/rust-cli.md#build-and-check) for the pinned toolchain
checks, script-to-command map and known differences.

Install the git hook once with `python -m pip install pre-commit && pre-commit install`; it runs the pinned ruff check on staged files and `cargo fmt --check`.

## Pull requests

Use fabricated or redacted evidence only, never a consumer's credentials or
private data. A release, tag or publication is authorised only through the
process the workflows encode, never by a pull request on its own. For a
potential security vulnerability follow [SECURITY.md](SECURITY.md).
