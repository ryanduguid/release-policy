#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Source this file for release_policy_bin, which prints the path of the pinned,
# digest-checked release-policy binary. Call each release gate as
# `"$(release_policy_bin)" gates GATE ARG...`; each returns 0 on pass, non-zero
# with a stderr message on fail. Fail closed (ADR-0001).
set -euo pipefail

RELEASE_POLICY_VERSION="0.15.1"
RELEASE_POLICY_ARCHIVE_BASE_URL="https://github.com/ryanduguid/release-policy/releases/download/v${RELEASE_POLICY_VERSION}"

_release_policy_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-musl tar.gz release-policy 308fdcd0542186cb4c9ded2920e8d3255242e44f35e829be302adfbaac912d98 a42e6d4c3dee314b088e242d06024fc7ed48877936b559a3c1161599910d9e48" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-musl tar.gz release-policy 9aefac3c6c284989e3413bab716ded13dd4ace2c58e4701c311b5cb5fea495bc a537f7b578779147cb14f8f6d463283489f52dcb055f57daaa9e4f0e3f4e8275" ;;
        *) echo "release-policy: unsupported Linux architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64|amd64) echo "x86_64-apple-darwin tar.gz release-policy 42fbc170bf550001ff31367faf1e9d5d633c6f41c68aad9c11220242c603249f c1f71186dce72ffa9f979aa89712e1929672458c610145defc16c3e64b71dc7f" ;;
        aarch64|arm64) echo "aarch64-apple-darwin tar.gz release-policy b6a3edc9d3f781cea656023c56ea464b139785d6572cc333a926dc1e66d40044 82538199df1ec87b19382b530cbf44449abe32cc6f8393da1d1e0c5beab00641" ;;
        *) echo "release-policy: unsupported macOS architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      case "$arch" in
        x86_64|amd64) echo "x86_64-pc-windows-msvc zip release-policy.exe 1efbb61274cd46dfea4ec589bdd9957bba7e838a7e0029ba0e70b5a03f29e1e5 d5528808be4e16749cf5dc50c0799e424575e20345bd5cd14236d76db02cecf7" ;;
        aarch64|arm64) echo "aarch64-pc-windows-msvc zip release-policy.exe d3b629d123a8653ba9c2285ddc7d4fc19adf0e31b95f919b265ad378599b1fcc b83044549f6794207f8f4f15dcb45ff5e943e964ddd2bf52db770a3499361cf3" ;;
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
    _rp_tmp_dir=""
    _rp_archive=""
    _rp_rc=0
    trap '_rp_rc=$?; if [ -n "${_rp_tmp_dir:-}" ]; then rm -rf "$_rp_tmp_dir"; fi; exit "$_rp_rc"' EXIT
    _rp_tmp_dir="$(mktemp -d "$dest_dir/.dl.XXXXXX")" || exit $?
    _rp_archive="release-policy-${RELEASE_POLICY_VERSION}-${target}.${ext}"
    curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 3 \
      -o "$_rp_tmp_dir/$_rp_archive" \
      "$RELEASE_POLICY_ARCHIVE_BASE_URL/$_rp_archive" || exit $?
    (cd "$_rp_tmp_dir" && printf '%s  %s\n' "$archive_sha256" "$_rp_archive" | _release_policy_sha256_check) || exit $?
    if [ "$ext" = "zip" ]; then
      _release_policy_extract_zip "$_rp_tmp_dir" "$_rp_archive" "$bin_name" || exit $?
    else
      tar -xzf "$_rp_tmp_dir/$_rp_archive" -C "$_rp_tmp_dir" "$bin_name" || exit $?
    fi
    (cd "$_rp_tmp_dir" && printf '%s  %s\n' "$bin_sha256" "$bin_name" | _release_policy_sha256_check) || exit $?
    chmod 0755 "$_rp_tmp_dir/$bin_name" || exit $?
    mv -f "$_rp_tmp_dir/$bin_name" "$dest_bin" || exit $?
  ) || return $?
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
