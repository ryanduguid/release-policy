#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Source this file for release_policy_bin, which prints the path of the pinned,
# digest-checked release-policy binary. Call each release gate as
# `"$(release_policy_bin)" gates GATE ARG...`; each returns 0 on pass, non-zero
# with a stderr message on fail. Fail closed (ADR-0001).
set -euo pipefail

RELEASE_POLICY_VERSION="0.14.0"
RELEASE_POLICY_ARCHIVE_BASE_URL="https://github.com/ryanduguid/release-policy/releases/download/v${RELEASE_POLICY_VERSION}"

_release_policy_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-musl tar.gz release-policy be523fffcf886322edd9b3f24890f111a74fe864fc7499fa097b60357b4996e5 1b15363074267d7acacdcedbb1d9bfb3dfbb74671f31321ad42fdb169a7b75c1" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-musl tar.gz release-policy b5ed2669c09fc2d32ec8bfc30f501d9518ece4d79fd5f4e9aee6d147bce47e58 8ef90058accf219eb0d1d2dbf4404c12e95a21e156a14fa7f9a54826eb7a7f2d" ;;
        *) echo "release-policy: unsupported Linux architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64|amd64) echo "x86_64-apple-darwin tar.gz release-policy c420009a7d27385b4e173f7115a4a3ef7e88f73fb9639cd927002fc49dc30e5e e26aef9501953a660f710cd8354a92f9c4bebe221557784051f7da4083d4d395" ;;
        aarch64|arm64) echo "aarch64-apple-darwin tar.gz release-policy 83332b2fa51dc6941694b77118ee14de7eb81e501a72567eae7d19e276992c5d 46f82f898a0d497e984cf64c95c03728ba15641756539aad89cdbcfa035d0b2d" ;;
        *) echo "release-policy: unsupported macOS architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      case "$arch" in
        x86_64|amd64) echo "x86_64-pc-windows-msvc zip release-policy.exe fdb419fde51b42c413da5ef2f2a270bacef5f1673aa7aa948d1284ec18b0a14a 6366968266d51ed9329d39e730156c829b13d401cdfc7368e0367b44d24a8975" ;;
        aarch64|arm64) echo "aarch64-pc-windows-msvc zip release-policy.exe 0c7a307eca11f34950d65ad997787f4428afb443426118c4894b7c84b39c3708 c52d2ab8b106f038ba0c2fb0f89cd536f8de684d1319ba4f20bf8987dc4e71b7" ;;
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
