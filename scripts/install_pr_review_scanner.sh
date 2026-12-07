#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Install the pinned PR-review secret scanner binaries into the workspace.
set -euo pipefail

curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
  https://github.com/betterleaks/betterleaks/releases/download/v1.10.1/betterleaks_1.10.1_linux_x64.tar.gz \
  --output betterleaks.tar.gz
echo 'c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e  betterleaks.tar.gz' | sha256sum --check
tar -xzf betterleaks.tar.gz betterleaks
# The rules of Gitleaks 8.30.1; the capture refuses any other SHA-256.
curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
  https://raw.githubusercontent.com/gitleaks/gitleaks/83d9cd684c87d95d656c1458ef04895a7f1cbd8e/config/gitleaks.toml \
  --output gitleaks-8.30.1.toml
mkdir evidence
