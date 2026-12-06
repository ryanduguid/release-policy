#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Release-readiness gates. Source this file; each gate returns 0 on pass,
# non-zero with a stderr message on fail. Fail closed (ADR-0001). Each gate
# runs `release-policy gates` from the pinned binary; docs/rust-cli.md lists
# where it is stricter than the shell it replaced.
set -euo pipefail

GH="${GH:-gh}"

RELEASE_POLICY_VERSION="0.9.0"
RELEASE_POLICY_ARCHIVE_BASE_URL="https://github.com/ryanduguid/release-policy/releases/download/v${RELEASE_POLICY_VERSION}"

_release_policy_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-musl tar.gz release-policy d181319a7ac28508f138c138275458185f51a616eb3ba1f1c30cb6b06a431677 08cd31e1145be1f006d1b3639c304e1715ec91be7db264d4aef0b107aa279df3" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-musl tar.gz release-policy f25bcaa971d9873d399cb7623bb9ee7b5ab06796e6e8406bcc35379e59f82318 4f451ccf8daa4be87fb3108af9af93cf8dec04547ff3640467bd7f195321fa18" ;;
        *) echo "release-policy: unsupported Linux architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64|amd64) echo "x86_64-apple-darwin tar.gz release-policy 97f18e7c617789f62b99220916941ca816a523440f7169179c5d6277146803b1 bda6f4336a8278caa8e20f75f578994f5d36415d4c8f8bee118b23ce2890ac96" ;;
        aarch64|arm64) echo "aarch64-apple-darwin tar.gz release-policy f61d1d0acaf7d843e222a8577873e679cdd809ca60b050954f3b2e38d31c32ac 42a3f3964300794cf1ec3f26b2dd2690274d56bdc8e555155221f85e643f4ea8" ;;
        *) echo "release-policy: unsupported macOS architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      case "$arch" in
        x86_64|amd64) echo "x86_64-pc-windows-msvc zip release-policy.exe c39b31f782879237be60803a59e570fd52356c2c5cf3e16e139edef7be9d12a1 dc390ef7cda1635607136aceda638f48cec55c69033b6baa62d32fcb8fb8c05d" ;;
        aarch64|arm64) echo "aarch64-pc-windows-msvc zip release-policy.exe 892b866eefee915795208c7800d193bd19dea2342ff16af5730755d25747b8e6 248dcf917c0c21f0fbac7a2c9366a68cce4bac729a79267a7ce6fef1eaecd8c0" ;;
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

# Runs `release-policy gates GATE ARG...`. The binary reads GH and the
# workflow variables from its environment, so each that is set here, exported
# or not, is passed on; one that is unset stays unset.
_release_policy_gates() {
  local rp
  rp="$(release_policy_bin)" || return 1
  (
    export GH
    for name in GITHUB_OUTPUT GITHUB_WORKSPACE GITHUB_WORKFLOW_REF; do
      [[ -z "${!name+set}" ]] || export "${name?}"
    done
    exec "$rp" gates "$@"
  )
}

# The same for a skill-archive gate, which prints; on Windows, without the
# carriage returns the binary writes there.
_release_policy_gates_lines() {
  case "${OSTYPE:-}" in
    msys*|cygwin*) (set -o pipefail; _release_policy_gates "$@" | tr -d '\r') ;;
    *) _release_policy_gates "$@" ;;
  esac
}

gate_tag_format() {
  _release_policy_gates tag-format "$@"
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
  _release_policy_gates release-inputs "$@"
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
  _release_policy_gates component-identity "$@"
}

gate_annotated_tag() {
  _release_policy_gates annotated-tag "$@"
}

gate_tag_commit_matches() {
  _release_policy_gates tag-commit-matches "$@"
}

gate_notes_header() {
  _release_policy_gates notes-header "$@"
}

gate_clean_tree() {
  _release_policy_gates clean-tree "$@"
}

# The first job of a release run requires main's head, so the run starts from
# main's current caller workflow, policy pin and required-checks list.
gate_main_matches() {
  _release_policy_gates main-matches "$@"
}

# Every later gate accepts main's head, or an ancestor of it when main's copy of
# the component directory and of the run's caller workflow, the file
# GITHUB_WORKFLOW_REF names, still match the commit's. A root release ('.')
# owns every path.
gate_main_contains() {
  _release_policy_gates main-contains "$@"
}

gate_no_existing_release() {
  _release_policy_gates no-existing-release "$@"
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
  (set -o pipefail; _release_policy_gates archive-metadata "$@" | tr -d '\r')
}

run_release_gates() {
  _release_policy_gates release "$@"
}

run_archive_release_gates() {
  _release_policy_gates archive-release "$@"
}

# Each line of a skill-archives list names a tracked skill directory that
# ships as its own upload ZIP. Prints each directory once checked, and refuses
# the whole list on any bad entry.
validate_skill_archives() {
  _release_policy_gates_lines validate-skill-archives "$@"
}

# A relative path of plain segments, none of them . or ..
is_safe_skill_path() {
  [[ "$1" =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ && "/$1/" != */./* && "/$1/" != */../* ]]
}

# A skill-archives list may instead be one line, <parent>/*, standing for every
# directory directly inside that tracked parent at the commit. Any other list
# goes to validate_skill_archives.
expand_skill_archives() {
  _release_policy_gates_lines skill-archives "$@"
}
