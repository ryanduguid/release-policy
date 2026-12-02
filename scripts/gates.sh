#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Release-readiness gates. Source this file; each gate returns 0 on pass,
# non-zero with a stderr message on fail. Fail closed (ADR-0001).
set -euo pipefail

PYTHON="${PYTHON:-python3}"
GH="${GH:-gh}"

gate_tag_format() {
  local tag="$1" tag_prefix="${2:-}"
  if ! derive_release_tag "$tag" "$tag_prefix" >/dev/null; then
    echo "gate_tag_format: '$tag' is not the canonical tag for prefix '$tag_prefix'" >&2
    return 1
  fi
}

RELEASE_POLICY_VERSION="0.7.0"
RELEASE_POLICY_ARCHIVE_BASE_URL="https://github.com/ryanduguid/release-policy/releases/download/v${RELEASE_POLICY_VERSION}"

_release_policy_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-musl tar.gz release-policy 5f612b9631ad7a0950ef1785530a8e1d35d8bd158cba00ae23b75da9c62f83ca f8106dfb101bba49d4c442790252afb712a9a979965827bf2ea01a5c6a63ead6" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-musl tar.gz release-policy 79c060bf50ec0755501d88996cdd460cb84f3eea2184d0f7a24c4aca41aa3e21 2f6b77c759679bb00cfe1e895a6cfc22fab2ffd178c604f8d82edc435168735a" ;;
        *) echo "release-policy: unsupported Linux architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64|amd64) echo "x86_64-apple-darwin tar.gz release-policy 657fb8aec7d804e07b777a53ae868f11030655e5a4e95c871d33cf88e9e582c2 4cd4a7b62e94172306ff65e4befede22410332b2b36a928da949786b4752a579" ;;
        aarch64|arm64) echo "aarch64-apple-darwin tar.gz release-policy 748149582145ff29b0022c8ee36327b897317bd993c613a88726af3f2905fb4d 94a99ea8057fd0aa08321892dd82da1e60c0076f06bb4d8bee0b5eac5c45c726" ;;
        *) echo "release-policy: unsupported macOS architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      case "$arch" in
        x86_64|amd64) echo "x86_64-pc-windows-msvc zip release-policy.exe 659f9aa9129658bcd0b531cc118153b542f127561f2f3cf85893ac1e508f5fe7 8db19cc3ca4b9e7999357f1bded7fc2ecf2addccb1294c808f7d996959bde558" ;;
        aarch64|arm64) echo "aarch64-pc-windows-msvc zip release-policy.exe 2f6de6752b98f20a62793e5d2d6e2709ee189c9217215b06b6d123583ef75410 9e9aef67bd7a0dc2b9945d50c9a97d74626c9fee06cfd6c18c114898cea88511" ;;
        *) echo "release-policy: unsupported Windows architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    *) echo "release-policy: unsupported OS: $os" >&2; return 1 ;;
  esac
}

_release_policy_sha256_check() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum --check --strict - >/dev/null
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 --check --status -
  else
    echo "release-policy: sha256sum or shasum is required" >&2
    return 1
  fi
}

release_policy_bin() {
  if [ -n "${RELEASE_POLICY_BIN:-}" ]; then
    if [ ! -f "$RELEASE_POLICY_BIN" ] || [ ! -x "$RELEASE_POLICY_BIN" ]; then
      echo "release-policy: RELEASE_POLICY_BIN is not an executable file: $RELEASE_POLICY_BIN" >&2
      return 1
    fi
    printf '%s\n' "$RELEASE_POLICY_BIN"
    return 0
  fi

  local target_spec target ext bin_name archive_sha256 bin_sha256 cache_root dest_dir dest_bin
  target_spec="$(_release_policy_target)" || return 1
  read -r target ext bin_name archive_sha256 bin_sha256 <<< "$target_spec"

  cache_root="${RUNNER_TEMP:-${XDG_CACHE_HOME:-${HOME:+$HOME/.cache}}}"
  if [ -z "$cache_root" ]; then
    echo "release-policy: set RELEASE_POLICY_BIN, RUNNER_TEMP, XDG_CACHE_HOME or HOME" >&2
    return 1
  fi
  dest_dir="$cache_root/release-policy-$RELEASE_POLICY_VERSION-$target"
  dest_bin="$dest_dir/$bin_name"

  if [ -f "$dest_bin" ] && [ -x "$dest_bin" ]; then
    if (cd "$dest_dir" && printf '%s  %s\n' "$bin_sha256" "$bin_name" | _release_policy_sha256_check); then
      printf '%s\n' "$dest_bin"
      return 0
    fi
  fi

  (umask 077 && mkdir -p "$dest_dir") || return 1
  (
    set -euo pipefail
    local tmp_dir="" archive
    trap 'if [ -n "$tmp_dir" ]; then rm -rf "$tmp_dir"; fi' EXIT
    tmp_dir="$(mktemp -d "$dest_dir/.dl.XXXXXX")" || exit 1
    archive="release-policy-${RELEASE_POLICY_VERSION}-${target}.${ext}"
    curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 3 \
      -o "$tmp_dir/$archive" \
      "$RELEASE_POLICY_ARCHIVE_BASE_URL/$archive" || exit 1
    (cd "$tmp_dir" && printf '%s  %s\n' "$archive_sha256" "$archive" | _release_policy_sha256_check) || exit 1
    if [ "$ext" = "zip" ]; then
      unzip -q -o "$tmp_dir/$archive" "$bin_name" -d "$tmp_dir" || exit 1
    else
      tar -xzf "$tmp_dir/$archive" -C "$tmp_dir" "$bin_name" || exit 1
    fi
    (cd "$tmp_dir" && printf '%s  %s\n' "$bin_sha256" "$bin_name" | _release_policy_sha256_check) || exit 1
    chmod 0755 "$tmp_dir/$bin_name" || exit 1
    mv -f "$tmp_dir/$bin_name" "$dest_bin" || exit 1
  ) || return 1
  printf '%s\n' "$dest_bin"
}

gate_required_checks() {
  local commit="$1" repository="$2" required="$3" rp
  rp="$(release_policy_bin)" || return 1
  printf '%s\n' "$required" \
    | "$rp" required-checks --repository "$repository" --commit "$commit" --wait-seconds 600
}

validate_release_inputs() {
  local source_directory="$1" tag_prefix="$2" rp
  rp="$(release_policy_bin)" || return 1
  (set -o pipefail; "$rp" python-release validate-inputs \
    --root . \
    --source-directory "$source_directory" \
    --tag-prefix "$tag_prefix" \
    --format lines \
    | tr -d '\r')
}

write_release_input_outputs() {
  local supplied_source="$1" supplied_prefix="$2" checkout_directory="$3"
  local source_directory tag_prefix source_root source_path
  { read -r source_directory; read -r tag_prefix; } < <(
    validate_release_inputs "$supplied_source" "$supplied_prefix"
  )
  source_root="$checkout_directory"
  if [[ "$source_directory" != "." ]]; then
    source_root="$source_root/$source_directory"
  fi
  source_path="$GITHUB_WORKSPACE/$source_root"
  {
    echo "source-directory=$source_directory"
    echo "tag-prefix=$tag_prefix"
    echo "source-root=$source_root"
    echo "source-path=$source_path"
  } >> "$GITHUB_OUTPUT"
}

derive_release_tag() {
  local tag="$1" tag_prefix="$2" rp
  rp="$(release_policy_bin)" || return 1
  (set -o pipefail; "$rp" python-release tag \
    --tag "$tag" \
    --tag-prefix "$tag_prefix" \
    --format lines \
    | tr -d '\r')
}

gate_component_identity() {
  local source_directory="$1" tag_prefix="$2" release_identity="$3" identity_label="$4"
  local directory_identity
  if [[ "$source_directory" = "." ]]; then
    if [[ -n "$tag_prefix" ]]; then
      echo "gate_component_identity: root releases require an empty tag-prefix" >&2
      return 1
    fi
    return 0
  fi

  directory_identity="${source_directory##*/}"
  if [[ -z "$tag_prefix" ]]; then
    echo "gate_component_identity: nested releases require a tag-prefix" >&2
    return 1
  fi
  if [[ "$directory_identity" != "$tag_prefix" ]]; then
    echo "gate_component_identity: directory identity '$directory_identity' != tag-prefix '$tag_prefix'" >&2
    return 1
  fi
  if [[ "$release_identity" != "$tag_prefix" ]]; then
    echo "gate_component_identity: $identity_label '$release_identity' != tag-prefix '$tag_prefix'" >&2
    return 1
  fi
}

gate_annotated_tag() {
  local tag="$1"
  if [[ "$(git cat-file -t "refs/tags/$tag" 2>/dev/null)" != "tag" ]]; then
    echo "gate_annotated_tag: '$tag' is not an annotated tag object" >&2
    return 1
  fi
}

gate_tag_commit_matches() {
  local tag="$1" expected="$2" actual
  actual="$(git rev-parse "refs/tags/$tag^{commit}")"
  if [[ "$actual" != "$expected" ]]; then
    echo "gate_tag_commit_matches: tag commit $actual != expected $expected" >&2
    return 1
  fi
}

gate_notes_header() {
  local version_tag="$1" source_directory="${2:-.}" first notes
  notes="$source_directory/RELEASE_NOTES.md"
  if [[ ! -f "$notes" ]]; then
    echo "gate_notes_header: RELEASE_NOTES.md missing" >&2
    return 1
  fi
  first="$(sed -n '1p' "$notes")"
  if [[ "$first" != "# $version_tag" ]]; then
    echo "gate_notes_header: first line '$first' != '# $version_tag'" >&2
    return 1
  fi
}

gate_clean_tree() {
  local changes
  changes="$(git status --porcelain --untracked-files=no)" || {
    echo "gate_clean_tree: could not read the working tree status" >&2
    return 1
  }
  if [[ -n "$changes" ]]; then
    echo "gate_clean_tree: working tree has tracked modifications" >&2
    return 1
  fi
}

# The first job of a release run requires main's head, so the run starts from
# main's current caller workflow, policy pin and required-checks list.
gate_main_matches() {
  local expected="$1" repo="$2" main_sha
  if [[ ! "$expected" =~ ^[0-9a-f]{40}$ ]]; then
    echo "gate_main_matches: '$expected' is not a full commit SHA" >&2
    return 1
  fi
  main_sha="$("$GH" api -H "X-GitHub-Api-Version: 2026-03-10" \
    "repos/$repo/git/ref/heads/main" --jq '.object.sha')" || main_sha=""
  if [[ "$main_sha" != "$expected" ]]; then
    echo "gate_main_matches: origin main ${main_sha:-unreadable} != $expected" >&2
    return 1
  fi
}

# Every later gate accepts main's head, or an ancestor of it when main's copy of
# the component directory and of the run's caller workflow still match the
# commit's. An unrelated merge during the run no longer fails it; a merge that
# changes the component, or the caller's policy pin, inputs or required checks,
# still does. The comparison is of the two trees, not of each commit between
# them, so a change followed by its exact revert passes. A root release ('.')
# owns every path. The caller is the file GITHUB_WORKFLOW_REF names: the
# tag-triggered workflow, which must call this policy directly.
gate_main_contains() {
  local expected="$1" repo="$2" source_directory="${3:-}" caller main_sha verdict
  caller="${GITHUB_WORKFLOW_REF:-}"
  caller="${caller%@*}"
  caller="${caller#"$repo/"}"
  if [[ -z "$source_directory" ]]; then
    echo "gate_main_contains: a source directory is required" >&2
    return 1
  fi
  if [[ "${GITHUB_WORKFLOW_REF:-}" != "$repo/$caller@"* \
      || ! "$caller" =~ ^\.github/workflows/[^/]+\.ya?ml$ ]]; then
    echo "gate_main_contains: GITHUB_WORKFLOW_REF does not name a workflow in $repo" >&2
    return 1
  fi
  if [[ ! "$expected" =~ ^[0-9a-f]{40}$ ]]; then
    echo "gate_main_contains: '$expected' is not a full commit SHA" >&2
    return 1
  fi
  main_sha="$("$GH" api -H "X-GitHub-Api-Version: 2026-03-10" \
    "repos/$repo/git/ref/heads/main" \
    --jq 'select(.ref == "refs/heads/main" and .object.type == "commit") | .object.sha')" \
    || main_sha=""
  if [[ ! "$main_sha" =~ ^[0-9a-f]{40}$ ]]; then
    echo "gate_main_contains: origin main is not a readable commit" >&2
    return 1
  fi
  if [[ "$main_sha" = "$expected" ]]; then
    return 0
  fi
  # GitHub lists at most 300 changed files for a comparison, so a list that
  # long may be incomplete and fails closed. Each file needs a documented
  # change status, since a rename must also name its source.
  verdict="$("$GH" api -H "X-GitHub-Api-Version: 2026-03-10" \
    "repos/$repo/compare/$expected...$main_sha" \
    | jq -r --arg base "$expected" --arg dir "$source_directory" --arg caller "$caller" '
        def owned: . == $caller or $dir == "." or . == $dir or startswith($dir + "/");
        def names: [.filename]
          + (if has("previous_filename") or .status == "renamed"
             then [.previous_filename] else [] end);
        if .status != "ahead" or .merge_base_commit.sha != $base
            or .base_commit.sha != $base then
          "is not an ancestor of"
        elif (.files | type) != "array" or (.files | length) >= 300 then
          "has 300 or more changed files, too many to check, before"
        elif any(.files[]; type != "object"
            or (.status | IN("added", "removed", "modified", "renamed",
                             "copied", "changed", "unchanged") | not)
            or any(names[]; type != "string" or length == 0)) then
          "has an unreadable comparison with"
        elif any(.files[]; any(names[]; owned)) then
          "is older than a change to \(first(.files[] | names[] | select(owned))) on"
        else
          "ok"
        end')" || verdict=""
  if [[ "$verdict" != "ok" ]]; then
    echo "gate_main_contains: $expected ${verdict:-could not be compared with} origin main $main_sha" >&2
    return 1
  fi
}

gate_no_existing_release() {
  # Precondition: TAG must already have passed gate_tag_format. TAG is
  # interpolated into the jq program below; the format gate is what makes
  # that safe.
  local tag="$1" repo="$2" ids
  ids="$("$GH" api --paginate -H "X-GitHub-Api-Version: 2026-03-10" \
    "repos/$repo/releases?per_page=100" \
    --jq ".[] | select(.tag_name == \"$tag\") | .id")" || {
    echo "gate_no_existing_release: could not list releases for $repo" >&2
    return 1
  }
  if [[ -n "$ids" ]]; then
    echo "gate_no_existing_release: a release for $tag already exists; refusing to replace it" >&2
    return 1
  fi
}

derive_name_version() {
  local version_parser="$1" version_file="$2" source_directory="${3:-.}" rp
  rp="$(release_policy_bin)" || return 1
  (set -o pipefail; "$rp" python-release metadata \
    --root "$source_directory" \
    --version-parser "$version_parser" \
    --version-file "$version_file" \
    --format lines \
    | tr -d '\r')
}

derive_archive_metadata() {
  local artifact_stem="$1" version_file="$2" supplied_source="${3:-.}"
  local source_directory _
  { read -r source_directory; read -r _; } < <(
    validate_release_inputs "$supplied_source" ""
  )
  "$PYTHON" - "$artifact_stem" "$version_file" "$source_directory" <<'PY' | tr -d '\r'
from __future__ import annotations

from pathlib import Path, PurePosixPath
import re
import sys


stem, supplied_path, source_directory = sys.argv[1:]
if re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", stem) is None:
    raise SystemExit("derive_archive_metadata: artifact-stem must be lower-case and hyphenated")

if "\\" in supplied_path:
    raise SystemExit("derive_archive_metadata: version-file must use a safe relative POSIX path")
relative = PurePosixPath(supplied_path)
if (
    not supplied_path
    or relative.is_absolute()
    or any(part in {"", ".", ".."} for part in relative.parts)
):
    raise SystemExit("derive_archive_metadata: version-file must be a safe relative path")

root = (Path.cwd() / source_directory).resolve()
candidate = (root / Path(*relative.parts)).resolve()
if candidate == root or root not in candidate.parents or not candidate.is_file():
    raise SystemExit("derive_archive_metadata: version-file is missing, outside the checkout, or not a file")

try:
    text = candidate.read_bytes().decode("utf-8")
except UnicodeDecodeError as error:
    raise SystemExit("derive_archive_metadata: version-file must be UTF-8") from error
if text.startswith("\ufeff"):
    raise SystemExit("derive_archive_metadata: version-file must not contain a BOM")
match = re.fullmatch(
    r"((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))(?:\r?\n)?",
    text,
)
if match is None:
    raise SystemExit("derive_archive_metadata: version-file must contain one canonical MAJOR.MINOR.PATCH line")

print(stem)
print(match.group(1))
PY
}

run_release_gates() {
  local tag="$1" head_sha="$2" repo="$3" version_parser="$4" version_file="$5"
  local supplied_source="${6:-.}" supplied_prefix="${7:-}"
  local source_directory tag_prefix stem version tag_version version_tag full_tag artifact_tag
  local distribution_identity
  { read -r source_directory; read -r tag_prefix; } < <(
    validate_release_inputs "$supplied_source" "$supplied_prefix"
  )
  gate_tag_format "$tag" "$tag_prefix" || return 1
  { read -r tag_version; read -r version_tag; read -r full_tag; read -r artifact_tag; } < <(
    derive_release_tag "$tag" "$tag_prefix"
  )
  gate_annotated_tag "$tag" || return 1
  gate_tag_commit_matches "$tag" "$head_sha" || return 1
  gate_main_contains "$head_sha" "$repo" "$source_directory" || return 1
  gate_notes_header "$version_tag" "$source_directory" || return 1
  gate_clean_tree || return 1
  gate_no_existing_release "$tag" "$repo" || return 1
  { read -r stem; read -r version; } < <(
    derive_name_version "$version_parser" "$version_file" "$source_directory"
  )
  distribution_identity="${stem//_/-}"
  if ! gate_component_identity \
    "$source_directory" "$tag_prefix" "$distribution_identity" "distribution identity"; then
    return 1
  fi
  if [[ "$tag_version" != "$version" ]]; then
    echo "run_release_gates: tag version $tag_version != $version from project metadata" >&2
    return 1
  fi
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
      echo "tag=$full_tag"
      echo "version-tag=$version_tag"
      echo "artifact-tag=$artifact_tag"
      echo "source-directory=$source_directory"
      echo "tag-prefix=$tag_prefix"
      echo "version=$version"
      echo "stem=$stem"
      echo "commit=$head_sha"
    } >> "$GITHUB_OUTPUT"
  fi
}

run_archive_release_gates() {
  local tag="$1" head_sha="$2" repo="$3" artifact_stem="$4" version_file="$5"
  local supplied_source="${6:-.}" supplied_prefix="${7:-}"
  local source_directory tag_prefix stem version tag_version version_tag full_tag artifact_tag
  { read -r source_directory; read -r tag_prefix; } < <(
    validate_release_inputs "$supplied_source" "$supplied_prefix"
  )
  gate_tag_format "$tag" "$tag_prefix" || return 1
  { read -r tag_version; read -r version_tag; read -r full_tag; read -r artifact_tag; } < <(
    derive_release_tag "$tag" "$tag_prefix"
  )
  gate_annotated_tag "$tag" || return 1
  gate_tag_commit_matches "$tag" "$head_sha" || return 1
  gate_main_contains "$head_sha" "$repo" "$source_directory" || return 1
  gate_notes_header "$version_tag" "$source_directory" || return 1
  gate_clean_tree || return 1
  gate_no_existing_release "$tag" "$repo" || return 1
  { read -r stem; read -r version; } < <(
    derive_archive_metadata "$artifact_stem" "$version_file" "$source_directory"
  )
  if ! gate_component_identity \
    "$source_directory" "$tag_prefix" "$stem" "artifact-stem"; then
    return 1
  fi
  if [[ "$tag_version" != "$version" ]]; then
    echo "run_archive_release_gates: tag version $tag_version != $version from $version_file" >&2
    return 1
  fi
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
      echo "tag=$full_tag"
      echo "version-tag=$version_tag"
      echo "artifact-tag=$artifact_tag"
      echo "source-directory=$source_directory"
      echo "tag-prefix=$tag_prefix"
      echo "version=$version"
      echo "stem=$stem"
      echo "prefix=$stem-$version/"
      echo "commit=$head_sha"
    } >> "$GITHUB_OUTPUT"
  fi
}

# Each line of a skill-archives list names a tracked skill directory, relative
# to the repository root and inside the release's source directory, that ships
# as its own upload ZIP holding one top-level folder with exactly one SKILL.md.
# Prints each directory once checked, and refuses the whole list on any bad
# entry: an unsafe path, a folder name that is not lower-case hyphenated, a
# repeated folder name, a directory with no tracked files at the commit, an
# executable, symbolic link, submodule or .gitattributes inside it, or a
# SKILL.md missing from its top or present below in any letter case.
validate_skill_archives() {
  local commit="$1" source_directory="$2" list="$3" directory name entries paths count seen=" "
  while IFS= read -r directory; do
    directory="${directory%$'\r'}"
    [[ -n "$directory" ]] || continue
    if ! is_safe_skill_path "$directory"; then
      echo "validate_skill_archives: '$directory' is not a safe relative path" >&2
      return 1
    fi
    if [[ "$source_directory" != "." && "$directory" != "$source_directory/"* ]]; then
      echo "validate_skill_archives: $directory is outside $source_directory" >&2
      return 1
    fi
    name="${directory##*/}"
    if [[ ! "$name" =~ ^[a-z0-9][a-z0-9-]*$ ]]; then
      echo "validate_skill_archives: '$name' is not a lower-case hyphenated name" >&2
      return 1
    fi
    if [[ "$seen" == *" $name "* ]]; then
      echo "validate_skill_archives: '$name' is listed twice" >&2
      return 1
    fi
    seen+="$name "
    # NUL-separated, so git leaves unusual paths unquoted; an embedded newline
    # becomes a slash, keeping one line per entry.
    if ! entries="$(git ls-tree -r -z --full-tree "$commit" -- "$directory/" | tr '\n\0' '/\n')" \
        || [[ -z "$entries" ]]; then
      echo "validate_skill_archives: $directory has no tracked files at $commit" >&2
      return 1
    fi
    if grep -qv '^100644 blob ' <<<"$entries"; then
      echo "validate_skill_archives: $directory holds an executable, link or submodule" >&2
      return 1
    fi
    paths="$(cut -f2- <<<"$entries")"
    # git archive of the directory applies its own attributes, so export-ignore
    # there could drop SKILL.md from a ZIP these checks passed.
    if grep -q '\(^\|/\)\.gitattributes$' <<<"$paths"; then
      echo "validate_skill_archives: $directory holds a .gitattributes file" >&2
      return 1
    fi
    # Any letter case: OpenAI also reads skill.md, and a case-insensitive file
    # system would merge the two.
    count="$(grep -ci '\(^\|/\)skill\.md$' <<<"$paths" || true)"
    if [[ "$count" != 1 ]] || ! grep -qxF "$directory/SKILL.md" <<<"$paths"; then
      echo "validate_skill_archives: $directory needs exactly one SKILL.md, at its top" >&2
      return 1
    fi
    printf '%s\n' "$directory"
  done <<<"$list"
}

# A relative path of plain segments, none of them . or ..
is_safe_skill_path() {
  [[ "$1" =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ && "/$1/" != */./* && "/$1/" != */../* ]]
}

# A skill-archives list may instead be one line, <parent>/*, standing for every
# directory directly inside that tracked parent at the commit; the workflow
# ships their ZIPs in one bundle. Prints those directories in byte order once
# validate_skill_archives passes all of them, so one that is not a skill fails
# the release. Files directly in the parent are left out. Refuses a parent line
# with any other line, an unsafe parent, and a parent holding a symbolic link
# or submodule or no directory. Any other list goes to validate_skill_archives.
expand_skill_archives() {
  local commit="$1" source_directory="$2" list="$3" line lines=0 parent_line="" parent entries directories
  while IFS= read -r line; do
    line="${line%$'\r'}"
    [[ -n "$line" ]] || continue
    lines=$((lines + 1))
    [[ "$line" != *"/*" ]] || parent_line="$line"
  done <<<"$list"
  if [[ -z "$parent_line" ]]; then
    validate_skill_archives "$commit" "$source_directory" "$list"
    return
  fi
  parent="${parent_line%/\*}"
  if [[ "$lines" != 1 ]]; then
    echo "expand_skill_archives: a parent line ($parent/*) must be the only skill-archives line" >&2
    return 1
  fi
  if ! is_safe_skill_path "$parent"; then
    echo "expand_skill_archives: '$parent' is not a safe relative path" >&2
    return 1
  fi
  # One NUL-separated level, as validate_skill_archives reads its entries.
  entries="$(git ls-tree -z --full-tree "$commit" -- "$parent/" | tr '\n\0' '/\n')" || entries=""
  if grep -q '^1[26]0000 ' <<<"$entries"; then
    echo "expand_skill_archives: $parent holds a symbolic link or submodule" >&2
    return 1
  fi
  directories="$(grep '^040000 tree ' <<<"$entries" | cut -f2- | LC_ALL=C sort || true)"
  if [[ -z "$directories" ]]; then
    echo "expand_skill_archives: $parent has no skill directories at $commit" >&2
    return 1
  fi
  validate_skill_archives "$commit" "$source_directory" "$directories"
}
