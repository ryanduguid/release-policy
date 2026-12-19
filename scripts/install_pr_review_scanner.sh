#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Install the pinned PR-review secret scanner binaries into the workspace.
set -euo pipefail

curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
  https://github.com/betterleaks/betterleaks/releases/download/v2.0.3/betterleaks_2.0.3_linux_x64.tar.gz \
  --output betterleaks.tar.gz
echo '08300905d9c526a19712779ba05084a734ed9fdcc633da72a8ec4a708a6ba2ac  betterleaks.tar.gz' | sha256sum --check
tar -xzf betterleaks.tar.gz betterleaks
# The rules of Gitleaks 8.30.1; the capture refuses any other SHA-256 and
# translates them to Betterleaks v2 syntax in a temporary file before scanning.
curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
  https://raw.githubusercontent.com/gitleaks/gitleaks/83d9cd684c87d95d656c1458ef04895a7f1cbd8e/config/gitleaks.toml \
  --output gitleaks-8.30.1.toml
mkdir evidence
