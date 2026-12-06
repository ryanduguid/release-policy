#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Shared publication core for publish_python.sh and publish_archives.sh.
# Sourced, never executed on its own.
#
# Both publish paths must survive the same GitHub state, so the draft
# creation, asset inventory, inspection, publication and verification are
# written once here. The families differ only in which assets they ship and
# where those assets sit, which stays in each caller.
#
# The caller sets `tag`, `expected_commit`, `source_path`, `source_directory`
# and the `assets` array of file paths, then calls `create_draft`,
# `upload_asset` once per asset, `finalise_release` and `write_release_summary`.

# Fail at source time, not half way through a publication, when a caller
# forgets one of them. The assignments also tell shellcheck these come from
# the caller.
tag="${tag:?publish_common.sh: the caller must set tag}"
expected_commit="${expected_commit:?publish_common.sh: the caller must set expected_commit}"
source_path="${source_path:?publish_common.sh: the caller must set source_path}"
source_directory="${source_directory:?publish_common.sh: the caller must set source_directory}"
assets=("${assets[@]:?publish_common.sh: the caller must set the assets array}")

release_id=""
published=false

cleanup_current_draft() {
  status="$?"
  trap - EXIT
  if [[ "$status" -ne 0 ]] && [[ -n "$release_id" ]] && [[ "$published" != true ]]; then
    if gh api \
        -H "X-GitHub-Api-Version: 2026-03-10" \
        "repos/$GITHUB_REPOSITORY/releases/$release_id" \
        > /tmp/cleanup-release.json \
      && jq -e \
        --argjson release_id "$release_id" \
        --arg tag "$tag" \
        '.id == $release_id and .draft == true and .prerelease == false
         and .tag_name == $tag and .name == $tag' \
        /tmp/cleanup-release.json >/dev/null; then
      gh api --method DELETE \
        -H "X-GitHub-Api-Version: 2026-03-10" \
        "repos/$GITHUB_REPOSITORY/releases/$release_id" \
        >/dev/null
    else
      echo "refusing cleanup because the exact current draft identity was not proven" >&2
    fi
  fi
  exit "$status"
}

create_draft() {
  jq -n \
    --arg tag "$tag" \
    --rawfile body "$source_path/RELEASE_NOTES.md" \
    '{tag_name: $tag, name: $tag, body: $body,
      draft: true, prerelease: false}' \
    > /tmp/create-release.json
  # The existing-tag check sits immediately before creating the draft, so a
  # tag that moved between the workflow's own re-check and this point cannot
  # acquire a release.
  create_tag_commit="$(git ls-remote \
    "https://github.com/$GITHUB_REPOSITORY.git" \
    "refs/tags/$tag^{}" | cut -f1)"
  [[ -n "$create_tag_commit" ]]
  [[ "$create_tag_commit" = "$expected_commit" ]]
  gh api --method POST \
    -H "X-GitHub-Api-Version: 2026-03-10" \
    "repos/$GITHUB_REPOSITORY/releases" \
    --input /tmp/create-release.json \
    > /tmp/created-release.json
  release_id="$(jq -er '.id | select(type == "number") | tostring' \
    /tmp/created-release.json)"
  upload_url="https://uploads.github.com/repos/$GITHUB_REPOSITORY/releases/$release_id/assets"
  # A fresh draft can report an untagged-* placeholder until its tag settles.
  # Retry only that state, always by the ID returned from creation.
  for attempt in 1 2 3 4 5; do
    jq -e --argjson release_id "$release_id" --arg tag "$tag" \
      '.id == $release_id and .draft == true and .prerelease == false
       and .name == $tag' /tmp/created-release.json >/dev/null
    if jq -e --arg tag "$tag" '.tag_name == $tag' \
        /tmp/created-release.json >/dev/null; then
      break
    fi
    jq -e '.tag_name | startswith("untagged-")' /tmp/created-release.json >/dev/null
    [[ "$attempt" -lt 5 ]]
    sleep 5
    gh api -H "X-GitHub-Api-Version: 2026-03-10" \
      "repos/$GITHUB_REPOSITORY/releases/$release_id" > /tmp/created-release.json
  done
  # Keep raw jq output byte-exact on Windows; allow only CRLF/LF equivalence in notes.
  jq -bj '.body' /tmp/created-release.json > /tmp/created-release-notes.md
  diff -u --strip-trailing-cr "$source_path/RELEASE_NOTES.md" /tmp/created-release-notes.md
}

# The label is optional: the source-archive family names each asset in the
# release page's list, the Python family ships the wheel and sdist unlabelled.
upload_asset() {
  file="$1"
  media_type="$2"
  label="${3:-}"
  name="$(basename "$file")"
  [[ "$name" =~ ^[A-Za-z0-9._-]+$ ]]
  query="name=$name"
  if [[ -n "$label" ]]; then
    query="$query&label=$label"
  fi
  gh api --method POST \
    -H "Content-Type: $media_type" \
    "$upload_url?$query" \
    --input "$file" \
    >/dev/null
}

finalise_release() {
  # The asset inventory is derived from the same array the caller uploaded
  # from, so the expected names and digests cannot drift from what was sent.
  expected_assets="$(printf '%s\n' "${assets[@]##*/}" | LC_ALL=C sort)"
  for file in "${assets[@]}"; do
    printf '%s\tsha256:%s\n' \
      "$(basename "$file")" \
      "$(sha256sum "$file" | cut -d' ' -f1)"
  done | LC_ALL=C sort > /tmp/expected-digests

  # GitHub computes asset digests asynchronously, so a freshly uploaded
  # asset can still report a null digest. Retry until every digest is a
  # string and the whole inventory matches.
  draft_ready=false
  for _ in 1 2 3 4 5; do
    gh api \
      -H "X-GitHub-Api-Version: 2026-03-10" \
      "repos/$GITHUB_REPOSITORY/releases/$release_id" \
      > /tmp/draft-release.json
    jq -br '.assets[] | [.name, .digest] | @tsv' \
      /tmp/draft-release.json | LC_ALL=C sort > /tmp/draft-digests
    if jq -e \
        --argjson release_id "$release_id" \
        --argjson count "${#assets[@]}" \
        --arg tag "$tag" \
        '.id == $release_id and .draft == true and .prerelease == false
         and .tag_name == $tag and .name == $tag
         and (.assets | length) == $count
         and all(.assets[]; (.digest | type) == "string")' \
        /tmp/draft-release.json >/dev/null \
      && diff -u /tmp/expected-digests /tmp/draft-digests; then
      draft_ready=true
      break
    fi
    sleep 5
  done
  [[ "$draft_ready" = true ]]
  draft_assets="$(jq -br '.assets[].name' /tmp/draft-release.json | LC_ALL=C sort)"
  [[ "$draft_assets" = "$expected_assets" ]]
  jq -bj '.body' /tmp/draft-release.json > /tmp/draft-release-notes.md
  diff -u --strip-trailing-cr "$source_path/RELEASE_NOTES.md" /tmp/draft-release-notes.md

  # Withdraw the identified draft instead of publishing it if the release tag
  # moved, or main changed the component or the caller workflow, while the
  # draft was being inspected. An unrelated merge to main does not stop it.
  final_tag_commit="$(git ls-remote \
    "https://github.com/$GITHUB_REPOSITORY.git" \
    "refs/tags/$tag^{}" | cut -f1)"
  [[ -n "$final_tag_commit" ]]
  [[ "$final_tag_commit" = "$expected_commit" ]]
  [[ "$GITHUB_SHA" = "$expected_commit" ]]
  unset RELEASE_POLICY_BIN
  # shellcheck source=scripts/gates.sh
  . "$GITHUB_WORKSPACE/policy/scripts/gates.sh"
  rp="$(release_policy_bin)"
  "$rp" gates main-contains "$expected_commit" "$GITHUB_REPOSITORY" "$source_directory"
  # The draft this run created must be the only release carrying the tag.
  release_ids="$(gh api --paginate \
    -H "X-GitHub-Api-Version: 2026-03-10" \
    "repos/$GITHUB_REPOSITORY/releases?per_page=100" \
    --jq ".[] | select(.tag_name == \"$tag\") | .id")"
  [[ "$release_ids" = "$release_id" ]]

  gh api --method PATCH \
    -H "X-GitHub-Api-Version: 2026-03-10" \
    "repos/$GITHUB_REPOSITORY/releases/$release_id" \
    -F draft=false \
    -f make_latest=true \
    >/dev/null
  published=true

  published_ready=false
  for _ in 1 2 3 4 5; do
    gh api \
      -H "X-GitHub-Api-Version: 2026-03-10" \
      "repos/$GITHUB_REPOSITORY/releases/$release_id" \
      > /tmp/published-release.json
    jq -br '.assets[] | [.name, .digest] | @tsv' \
      /tmp/published-release.json | LC_ALL=C sort > /tmp/published-digests
    if jq -e \
        --argjson release_id "$release_id" \
        --argjson count "${#assets[@]}" \
        --arg tag "$tag" \
        '.id == $release_id and .draft == false and .prerelease == false
         and .immutable == true and .tag_name == $tag and .name == $tag
         and (.assets | length) == $count' \
        /tmp/published-release.json >/dev/null \
      && diff -u /tmp/expected-digests /tmp/published-digests; then
      published_ready=true
      break
    fi
    sleep 5
  done
  [[ "$published_ready" = true ]]
  [[ "$(git ls-remote \
    "https://github.com/$GITHUB_REPOSITORY.git" \
    "refs/tags/$tag^{}" | cut -f1)" = "$expected_commit" ]]
  published_assets="$(jq -br '.assets[].name' \
    /tmp/published-release.json | LC_ALL=C sort)"
  [[ "$published_assets" = "$expected_assets" ]]
  jq -bj '.body' /tmp/published-release.json > /tmp/published-release-notes.md
  diff -u --strip-trailing-cr "$source_path/RELEASE_NOTES.md" /tmp/published-release-notes.md

  # Another component can become latest while this release is being verified.
  # Release identity, immutability and asset checks above remain authoritative.

  release_verified=false
  for _ in 1 2 3 4 5; do
    if gh release verify "$tag" --repo "$GITHUB_REPOSITORY"; then
      release_verified=true
      break
    fi
    sleep 5
  done
  [[ "$release_verified" = true ]]
  for file in "${assets[@]}"; do
    asset_verified=false
    for _ in 1 2 3 4 5; do
      if gh release verify-asset "$tag" "$file" --repo "$GITHUB_REPOSITORY"; then
        asset_verified=true
        break
      fi
      sleep 5
    done
    [[ "$asset_verified" = true ]]
  done
  trap - EXIT
}

# Prints the summary only once the digest file holds a well-formed row for
# exactly the assets finalise_release checked, so a reader never sees a partial
# table. The caller's `if` suspends errexit here, so each failure returns itself.
render_release_summary() {
  local digests name digest policy
  digests="$(cat /tmp/expected-digests)" || return 1
  # The policy checkout beside this script, which the workflow has already
  # required to be the commit it runs, so it is the signer digest.
  policy="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse HEAD)" || return 1
  [[ "$policy" =~ ^[0-9a-f]{40}$ ]] || return 1
  [[ "$(cut -f1 <<< "$digests")" = "$expected_assets" ]] || return 1
  printf '## Release %s\n\n| Asset | SHA-256 |\n| --- | --- |\n' "$tag"
  while IFS=$'\t' read -r name digest; do
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
    # shellcheck disable=SC2016 # The backticks are Markdown.
    printf '| `%s` | `%s` |\n' "$name" "${digest#sha256:}"
  done <<< "$digests"
  # shellcheck disable=SC2016 # The backticks are Markdown.
  printf '\nVerify a downloaded asset, with `ASSET` set to its path:\n\n```bash\n'
  printf 'ASSET=SHA256SUMS\n'
  # shellcheck disable=SC2016 # The reader's shell expands ASSET.
  printf 'gh attestation verify "$ASSET" --repo %s \\\n' "$GITHUB_REPOSITORY"
  printf '  --signer-workflow ryanduguid/release-policy/.github/workflows/%s.yml \\\n' "$1"
  printf '  --signer-digest %s \\\n' "$policy"
  printf '  --source-ref refs/tags/%s --source-digest %s\n```\n' "$tag" "$expected_commit"
}

# Runs last, so a job summary never reports a release that failed. The release
# is already published here, so a summary that cannot be read or written warns
# and must not fail it.
write_release_summary() {
  [[ -n "${GITHUB_STEP_SUMMARY:-}" ]] || return 0
  local summary
  if ! summary="$(render_release_summary "$1")" \
      || ! printf '%s\n' "$summary" >> "$GITHUB_STEP_SUMMARY"; then
    echo "could not write the job summary" >&2
  fi
}
