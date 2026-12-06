## Publishing the same distribution to PyPI

PyPI cannot name a reusable workflow as a Trusted Publisher
([pypi/warehouse#11096](https://github.com/pypi/warehouse/issues/11096)), so the
publish step runs in the consumer, not here. This module builds, tests, gates,
SBOMs and attests the distribution, then hands the exact same files to the
caller as a run artefact.

Set the input, then add a second job:

    jobs:
      release:
        permissions:
          actions: read
          attestations: write
          contents: write
          id-token: write
        uses: ryanduguid/release-policy/.github/workflows/release-python.yml@<full-40-char-commit-sha>
        with:
          upload-dist-artifact: true
          required-checks: |
            .github/workflows/ci.yml: lint
            .github/workflows/ci.yml: test (3.14)

      pypi:
        name: publish to PyPI
        needs: release
        runs-on: ubuntu-24.04
        environment:
          name: pypi
          url: https://pypi.org/p/<distribution-name>
        permissions:
          actions: read # Inspect the exact artefact.
          attestations: read # Read the package attestations.
          contents: read # Read the pinned policy.
          id-token: write # Mint the OIDC token PyPI Trusted Publishing verifies.
        steps:
          - name: Check out the policy that built the candidate
            uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
            with:
              repository: ryanduguid/release-policy
              ref: ${{ needs.release.outputs.policy-sha }}
              path: policy
              persist-credentials: false
          - name: Verify artefact identity
            env:
              GH_TOKEN: ${{ github.token }}
              DIST_ID: ${{ needs.release.outputs.dist-id }}
              DIST_DIGEST: ${{ needs.release.outputs.dist-digest }}
              STEM: ${{ needs.release.outputs.stem }}
              VERSION: ${{ needs.release.outputs.version }}
            run: |
              set -euo pipefail
              [[ "$DIST_ID" =~ ^[1-9][0-9]*$ ]]
              [[ "$DIST_DIGEST" =~ ^[0-9a-f]{64}$ ]]
              gh api "repos/$GITHUB_REPOSITORY/actions/artifacts/$DIST_ID" > artifact.json
              jq -e --argjson id "$DIST_ID" --arg digest "sha256:$DIST_DIGEST" \
                --arg name "dist-$STEM-$VERSION" --argjson run "$GITHUB_RUN_ID" \
                --arg sha "$GITHUB_SHA" \
                '.id == $id and .digest == $digest and .name == $name
                 and .expired == false and .workflow_run.id == $run
                 and .workflow_run.head_sha == $sha' artifact.json >/dev/null
          - name: Download the bound distribution
            uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
            with:
              artifact-ids: ${{ needs.release.outputs.dist-id }}
              path: candidate
          - name: Verify candidate bytes and publication attestations
            env:
              GH_TOKEN: ${{ github.token }}
              POLICY_SHA: ${{ needs.release.outputs.policy-sha }}
              STEM: ${{ needs.release.outputs.stem }}
              VERSION: ${{ needs.release.outputs.version }}
            run: |
              set -euo pipefail
              . policy/scripts/gates.sh
              RELEASE_POLICY="$(release_policy_bin)"
              "$RELEASE_POLICY" python-release verify-candidate \
                --directory candidate --stem "$STEM" --version "$VERSION" \
                --tag "$GITHUB_REF_NAME" --repository "$GITHUB_REPOSITORY" \
                --commit "$GITHUB_SHA" --policy-sha "$POLICY_SHA" \
                --run-id "$GITHUB_RUN_ID" --run-attempt "$GITHUB_RUN_ATTEMPT"
              mkdir dist
              for file in "candidate/$STEM-$VERSION-py3-none-any.whl" "candidate/$STEM-$VERSION.tar.gz"; do
                gh attestation verify "$file" --repo "$GITHUB_REPOSITORY" \
                  --source-digest "$GITHUB_SHA" --source-ref "$GITHUB_REF" \
                  --signer-workflow ryanduguid/release-policy/.github/workflows/release-python.yml \
                  --signer-digest "$POLICY_SHA"
                cp "$file" dist/
              done
          - name: Publish to PyPI
            uses: pypa/gh-action-pypi-publish@dc37677b2e1c63e2034f94d8a5b11f265b73ba33 # v1.14.2

      pypi-readback:
        name: read the publication back from PyPI
        needs: [release, pypi]
        runs-on: ubuntu-24.04
        permissions:
          contents: read # Read the pinned policy.
        steps:
          - name: Check out the policy that built the candidate
            uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
            with:
              repository: ryanduguid/release-policy
              ref: ${{ needs.release.outputs.policy-sha }}
              path: policy
              persist-credentials: false
          - name: Set up Python
            uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
            with:
              python-version: "3.14"
          - name: Download the bound distribution
            uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
            with:
              artifact-ids: ${{ needs.release.outputs.dist-id }}
              path: candidate
          - name: Compare PyPI's files and provenance with the candidate
            env:
              STEM: ${{ needs.release.outputs.stem }}
              VERSION: ${{ needs.release.outputs.version }}
            run: |
              set -euo pipefail
              python -m pip install --require-hashes --only-binary :all: \
                --requirement policy/requirements-pypi-verify.txt
              . policy/scripts/gates.sh
              RELEASE_POLICY="$(release_policy_bin)"
              "$RELEASE_POLICY" verify-pypi --project "$STEM" --version "$VERSION" \
                --repository "$GITHUB_REPOSITORY" --commit "$GITHUB_SHA" --workflow release.yml \
                --file "candidate/$STEM-$VERSION-py3-none-any.whl" \
                --file "candidate/$STEM-$VERSION.tar.gz"

The `required-checks` selectors above are an example. Replace them with the
consumer's own mandatory checks, each naming exactly one job of its run, as
[the packaged-Python guide](python-consumers.md) describes.

The `release` job exposes `stem`, `version`, `dist-id`, `dist-digest` and
`policy-sha`. The optional hand-off contains the wheel, sdist, SBOM, manifest
and SHA256SUMS. Download by ID and verify the run, commit and digest before
checking the candidate and its attestations. Only the verified wheel and sdist
enter the PyPI upload directory. Existing callers must adopt these steps when
upgrading their policy pin; their old name-only download does not meet this contract. Consumer tests and the build
run on separate `contents: read` jobs with sibling source and policy checkouts.
A fresh `candidate` job binds the built wheel and sdist without executing
consumer code, generates the SPDX SBOM and writes the verified candidate
manifest.
The publication job keeps source, policy and candidate data in 3 sibling
directories, downloads by immutable Actions artefact ID, verifies the API
digest, run and source identity, then verifies the policy-owned candidate
manifest before using write authority.

When a caller moves its pin past this change, its read-back step must change:
`scripts/verify_pypi.py` and `scripts/repin_issue.py` are gone, and the
`release-policy` binary's `verify-pypi` and `repin-issue` replace them. Replace
`python policy/scripts/verify_pypi.py ...` with `. policy/scripts/gates.sh`,
`RELEASE_POLICY="$(release_policy_bin)"` and
`"$RELEASE_POLICY" verify-pypi --project "$STEM" --version "$VERSION" --repository "$GITHUB_REPOSITORY" --commit "$GITHUB_SHA" --workflow release.yml --file ...`,
with the same flags as before. A caller that keeps the old line fails on a
missing file after the upload, so investigate that failure as a stale step, not
as a bad release.

The `pypi-readback` job checks what PyPI serves after the upload. It fails
unless PyPI's JSON API lists exactly the wheel and sdist for the version, each
with the candidate's SHA-256 digest, and unless the provenance PyPI's Integrity
API serves for each file names the caller repository and `release.yml` as its
publisher, was signed at the release commit, and verifies against the
candidate file with `pypi-attestations`. A missing or extra file, a digest
mismatch, missing or unverifiable provenance, a redirect away from
`https://pypi.org` and a failed request all fail it. Only a version or file
PyPI does not list yet is read again, every 15 seconds for up to 5 minutes.
The job installs the verifier from the hash-pinned
`requirements-pypi-verify.txt` and holds no `id-token` scope, so nothing it
installs can mint a publishing token. It cannot undo an upload: any other
failure means PyPI serves something this run did not build or cannot prove it
did, so investigate before anyone installs the release. After a failed
request, re-run the job.

A pass rests on what the check trusts: PyPI's TLS certificate as the runner's
Python validates it, the digests PyPI's JSON API reports (the job does not
download the files from PyPI), and Sigstore's root of trust as the pinned
`sigstore` package ships it and refreshes it through TUF. It is one reading
taken after the upload and does not watch for a later deletion or yank.

### One-time PyPI setup, per distribution

Done by a person at pypi.org, not by any workflow:

1. Sign in at [pypi.org](https://pypi.org/) and open **Your account** then
   **Publishing**.
2. Add a **pending** GitHub publisher, which creates the project on first use:
   - PyPI Project Name: the `[project] name` from `pyproject.toml`
   - Owner: `ryanduguid`
   - Repository name: the consumer repository
   - Workflow name: `release.yml` (the caller, never `release-python.yml`)
   - Environment name: `pypi`
3. In the consumer repository, create an environment named `pypi` under
   **Settings** then **Environments**. Add a required reviewer if the publish
   should pause for approval, since a PyPI upload cannot be undone and a
   version number cannot be reused.

The environment name in step 2 and step 3 must match, or the upload is
rejected.
