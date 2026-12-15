#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Installs the pinned OSV-Scanner release for Python dependency auditing.
# Verify the downloaded binary against the reviewed SHA-256 before making it
# executable or moving it into the destination directory.
set -euo pipefail

# The release tested with release-policy audit-python-deps, and the SHA-256 that release's
# osv-scanner_SHA256SUMS gives for osv-scanner_linux_amd64. Change both together.
OSV_SCANNER_VERSION=2.7.1
OSV_SCANNER_SHA256=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8

if [[ -z "$OSV_SCANNER_VERSION" || ! "$OSV_SCANNER_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
  echo "::error::OSV-Scanner version or SHA-256 pin is missing or malformed." >&2
  exit 1
fi

platform="$(uname -s)-$(uname -m)"
if [[ "$platform" != "Linux-x86_64" ]]; then
  echo "::error::The Python dependency audit installs the Linux x86_64 osv-scanner binary; this runner is $platform." >&2
  exit 1
fi

destination="${1:-${RUNNER_TEMP:?}/osv-scanner}"
asset="osv-scanner_linux_amd64"
staging="$(mktemp -d)"
trap 'rm -rf -- "$staging"' EXIT

curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 3 \
  --output "$staging/$asset" \
  "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/$asset"

printf '%s  %s\n' "$OSV_SCANNER_SHA256" "$staging/$asset" | sha256sum --check --strict -
chmod 0755 "$staging/$asset"
mkdir -p "$destination"
mv -f -- "$staging/$asset" "$destination/osv-scanner"

if [[ "$#" -eq 0 && -n "${GITHUB_PATH:-}" ]]; then
  echo "$destination" >> "$GITHUB_PATH"
fi
