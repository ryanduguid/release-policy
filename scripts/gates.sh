#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Source this file for release_policy_bin, which prints the path of the pinned,
# digest-checked release-policy binary. Call each release gate as
# `"$(release_policy_bin)" gates GATE ARG...`; each returns 0 on pass, non-zero
# with a stderr message on fail. Fail closed (ADR-0001).
set -euo pipefail

RELEASE_POLICY_VERSION="0.15.0"
RELEASE_POLICY_ARCHIVE_BASE_URL="https://github.com/ryanduguid/release-policy/releases/download/v${RELEASE_POLICY_VERSION}"

_release_policy_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-musl tar.gz release-policy 1211147a717006c8db8abb10cda9c074d8da64e27128200db0bf77178578e9bc 09318610a537017817e6c5355ea2c4197895d5f97891d4b67221bbed52d3986d" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-musl tar.gz release-policy b35b4f29f17cf0bd71439da623b2d5291b55b5c3bc1364b4ed4c60a39064dcaa 1d9521e61d009bcecca53e688a53933af40739211720d1ac0b9bd66e8fde4605" ;;
        *) echo "release-policy: unsupported Linux architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64|amd64) echo "x86_64-apple-darwin tar.gz release-policy 207cb74a0be5de0fa8537718768be85b1827451c31df0985981a50e52ee08d5b ce74861f599adde6c6ae01c23cd3ecb1fe06ce7adcef58dbdd63f7e6dbf657be" ;;
        aarch64|arm64) echo "aarch64-apple-darwin tar.gz release-policy 9bf419bd1c61063270891fb3d8aa2f65624f4764eb904382c71cc897a162d404 b6a829b30c19afbfd5eba3c17c37dfb169cfcf60c8f79193b659860f8566e0a7" ;;
        *) echo "release-policy: unsupported macOS architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      case "$arch" in
        x86_64|amd64) echo "x86_64-pc-windows-msvc zip release-policy.exe c6863c58d116ba0e6f9c26ef8acee2d7da5082b6f7cb934f6fc54de7175a01a7 52bed4a0d43ab1496c11615aaee8fa2a3ee555d338d8583f91e07d4a9f75f161" ;;
        aarch64|arm64) echo "aarch64-pc-windows-msvc zip release-policy.exe 1e9b96a081797e4fabe75c9d69847bcb388dd8c40d9b6992049b6386430ec20d 6a723bf2cffb876cfc98112111dc4a3499b25e8076c6a868b9aa95506e1d1b5b" ;;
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
