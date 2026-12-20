#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Source this file for release_policy_bin, which prints the path of the pinned,
# digest-checked release-policy binary. Call each release gate as
# `"$(release_policy_bin)" gates GATE ARG...`; each returns 0 on pass, non-zero
# with a stderr message on fail. Fail closed (ADR-0001).
set -euo pipefail

RELEASE_POLICY_VERSION="0.16.0"
RELEASE_POLICY_ARCHIVE_BASE_URL="https://github.com/ryanduguid/release-policy/releases/download/v${RELEASE_POLICY_VERSION}"

_release_policy_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-musl tar.gz release-policy d60fcd3970ca71fedd6c119b06f9ec80e8432c0456da398e87faed80fefa317f 672f20f1901a2bc4dcaee625bfd4792d4c02130bd3f22ba1d0650e8c864667af" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-musl tar.gz release-policy ab32bc2531ff750fc3dc821d2e4302dfc11518996701866f6243a74e23cdd30a 88a13ffa560d3ce05b7020ea56b90554b646860fea745f24a6fb48c8e3e7829a" ;;
        *) echo "release-policy: unsupported Linux architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64|amd64) echo "x86_64-apple-darwin tar.gz release-policy d0407fe5e6afc71c6855eb3e708e16d4c2a2b441fe79dde6b63938b4aa9b96b8 c0a5d9a000652e24a3fc2c58473c39a28ff1a5c7727a2afdf72af49c053f9fef" ;;
        aarch64|arm64) echo "aarch64-apple-darwin tar.gz release-policy 32f8e641ea6977df63f531d6efb18471f9a728815dfaf5f071ca8d15778f5b28 038aacce68f7259446b5dc60fa4c968d7d46bc704f92b96b914fc9e999e5cc68" ;;
        *) echo "release-policy: unsupported macOS architecture: $arch" >&2; return 1 ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      case "$arch" in
        x86_64|amd64) echo "x86_64-pc-windows-msvc zip release-policy.exe a9854ec7d7d0e56b09b5dcfc799b9bedd12139b9f641032b437efcb91b7c257e d6f818ec48335ca58d2ec083fc92ebdbc30edfc71d3c705845cc4c2303b0013f" ;;
        aarch64|arm64) echo "aarch64-pc-windows-msvc zip release-policy.exe 044fbf8c3b01e36a829d2d425d137e1d7c71458a101ab383f7aaa82f59e1e752 5f205152bd71315ca82fdf4ecf15020587af3601aef9089902e812f55b6ca561" ;;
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

# stage_extra_assets INCOMING DIST NAMES RESERVED VERSION
# NAMES and RESERVED hold one file name per line; blank lines in NAMES are
# skipped. Each name must be a plain file name of at most 128 characters, not
# ending in a dot, that repeats no other and no RESERVED name, ignoring case,
# and does not end like a RESERVED target archive, -VERSION-TARGET.tar.gz or
# .zip, which the installers pick by that ending. INCOMING must hold exactly
# those names, each a non-empty regular file. Only then is each copied into
# DIST and its name printed. With no names, INCOMING must not exist.
stage_extra_assets() {
  local LC_ALL=C
  local incoming="$1" dist="$2" names="$3" reserved="$4" version="$5" name fixed repeated
  local -a wanted=()
  while IFS= read -r name; do
    [ -n "$name" ] || continue
    if [[ ! "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ || "$name" == *..* || "$name" == *. || ${#name} -gt 128 ]]; then
      echo "extra asset name is not a plain file name: $name" >&2
      return 1
    fi
    while IFS= read -r fixed; do
      case "$fixed" in
        *"-$version-"*.tar.gz | *"-$version-"*.zip)
          if [[ "$name" == *"-$version-${fixed##*-"$version"-}" ]]; then
            echo "extra asset name ends like the target archive $fixed: $name" >&2
            return 1
          fi
          ;;
      esac
    done <<< "$reserved"
    wanted+=("$name")
  done <<< "$names"
  if [ "${#wanted[@]}" -eq 0 ]; then
    [ ! -e "$incoming" ] && [ ! -L "$incoming" ] && return 0
    echo "extra-assets-artifact is set but extra-assets lists no file" >&2
    return 1
  fi
  repeated="$({ printf '%s\n' "${wanted[@]}"; printf '%s\n' "$reserved"; } \
    | tr '[:upper:]' '[:lower:]' | LC_ALL=C sort | uniq -d)"
  if [ -n "$repeated" ]; then
    echo "extra asset names repeat each other or a fixed asset: $repeated" >&2
    return 1
  fi
  for name in "${wanted[@]}"; do
    if [ -L "$incoming/$name" ] || [ ! -f "$incoming/$name" ] || [ ! -s "$incoming/$name" ]; then
      echo "extra asset is missing, empty, a symbolic link or not a regular file: $name" >&2
      return 1
    fi
  done
  # Each listed name is a distinct regular file there, so any other entry
  # makes the count differ.
  if [ "$(find "$incoming" -mindepth 1 -maxdepth 1 | wc -l)" -ne "${#wanted[@]}" ]; then
    echo "the extra assets artefact holds a file extra-assets does not list" >&2
    return 1
  fi
  for name in "${wanted[@]}"; do
    cp -- "$incoming/$name" "$dist/$name" || return 1
  done
  printf '%s\n' "${wanted[@]}"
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
