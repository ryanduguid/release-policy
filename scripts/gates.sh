#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Source this file for release_policy_bin, which prints the path of the pinned,
# digest-checked release-policy binary. Call each release gate as
# `"$(release_policy_bin)" gates GATE ARG...`; each returns 0 on pass, non-zero
# with a stderr message on fail. Fail closed (ADR-0001).
set -euo pipefail

RELEASE_POLICY_VERSION="0.10.0"
RELEASE_POLICY_ARCHIVE_BASE_URL="https://github.com/ryanduguid/release-policy/releases/download/v${RELEASE_POLICY_VERSION}"

_release_policy_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-musl tar.gz release-policy 3eea0569e2d1264d8da5d8307a73d76b5c503b2769fb8b1293d1f6d52edd8469 3874fa5fc9f9cd9403d378798743ac879582c019d5207156a53dc6d549fa396d" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-musl tar.gz release-policy f92b6ec20f1ead37ebb29819270c4bd8d683c088d634038f6548880b70370922 adcbc80a0e34d401ba45300ea2304b6ebaf87da5489a731b6ca8f932a5f9c2a4" ;;
        *) echo "release-policy: unsupported Linux architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64|amd64) echo "x86_64-apple-darwin tar.gz release-policy f38e2e18339364422b05ce6865281318b70932698f7d94e850bb234d7bbcdc68 f016655b2724bb7bc58f478f547bec44a9e370d8a64d109fe1d2ab0e5fea8ea4" ;;
        aarch64|arm64) echo "aarch64-apple-darwin tar.gz release-policy 17e192405cd5fd9a5c5c55bb3ecfc5c3f2313a375bc803a12acb76a21d3100d8 323cea50020a8e33b88bf60a4eab570371dd2f378d2ff45a2e6ad9792cfaa954" ;;
        *) echo "release-policy: unsupported macOS architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      case "$arch" in
        x86_64|amd64) echo "x86_64-pc-windows-msvc zip release-policy.exe 161bdae7d7c475e4c230704d89c1b3b7c0c7cc0869b26d517fd609493e23faa0 f0136bc9564c8c9dabb1c39cdb359df8b77715ab5987ab75d48858695b99565c" ;;
        aarch64|arm64) echo "aarch64-pc-windows-msvc zip release-policy.exe 47c543c3e260ead4b63bd4f3eed68e9657a6c0ef800d4d7fef16be1f4bb0c106 b801278a612d822c2222aeaa957d556ae2d92bc8bc261d26ac70ceb4a13064cb" ;;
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

_release_policy_extract_zip() {
  local dir="$1" archive="$2" member="$3"
  if command -v unzip >/dev/null 2>&1; then
    unzip -q -o "$dir/$archive" "$member" -d "$dir"
  elif command -v 7z >/dev/null 2>&1; then
    (cd "$dir" && 7z x -y -bd "$archive" "$member" >/dev/null)
  else
    echo "release-policy: unzip or 7z is required" >&2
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
      _release_policy_extract_zip "$tmp_dir" "$archive" "$bin_name" || exit 1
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
