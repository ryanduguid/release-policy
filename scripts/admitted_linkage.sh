#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Check the linkage of every admitted executable in the release's admit job.
#
# The build jobs run the same check, but they also ran consumer code, which
# could replace an archive after its own check. This runs on the bytes the
# admit job admitted, which the publisher admits again and requires to be the
# same, with llvm-readobj from a toolchain pinned here rather than by the
# consumer, and from outside the consumer tree. A macOS executable goes
# through `release-policy binary-release macho-linkage` instead, which reads
# its load commands directly. EXTRACTED_ROOT holds one directory for each TARGET;
# BINARY names the executables, separated by spaces.
set -euo pipefail

if [[ "$#" -lt 3 ]]; then
  echo "usage: admitted_linkage.sh EXTRACTED_ROOT BINARY TARGET..." >&2
  exit 64
fi

extracted="$1"
read -r -a names <<< "$2"
shift 2
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/gates.sh
. "$here/gates.sh"
rp="$(release_policy_bin)"
toolchain=1.99.1
work="$(mktemp -d)"

cd "$work"
rustup toolchain install "$toolchain" --profile minimal --component llvm-tools --no-self-update >&2
host="$(rustc "+$toolchain" -vV | sed -n 's/^host: //p' | tr -d '\r')"
readobj="$(rustc "+$toolchain" --print sysroot | tr -d '\r')/lib/rustlib/$host/bin/llvm-readobj"

for target in "$@"; do
  # As in build_binary.sh: an ELF executable's program headers show any
  # interpreter, and a macOS executable's load commands are read directly.
  case "$target" in
    *-linux-musl) suffix="" headers=(--program-headers) ;;
    *-apple-darwin) suffix="" ;;
    *-windows-msvc) suffix=".exe" headers=() ;;
    *) echo "admitted_linkage.sh: unsupported target $target" >&2; exit 64 ;;
  esac
  for name in "${names[@]}"; do
    executable="$extracted/$target/$name$suffix"
    if [[ "$target" == *-apple-darwin ]]; then
      "$rp" binary-release macho-linkage --executable "$executable" \
        --target "$target"
      continue
    fi
    "$readobj" --file-headers --needed-libs ${headers[@]+"${headers[@]}"} "$executable" \
      > "$work/readobj.txt"
    "$rp" binary-release linkage --readobj-output "$work/readobj.txt" \
      --target "$target"
  done
done
