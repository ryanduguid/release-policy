#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Fail-closed Python dependency audit wrapper around SHA256-pinned OSV-Scanner.
#
# Audits every explicitly named uv.lock or requirements*.txt lockfile against
# live OSV vulnerability data with a policy-controlled empty configuration,
# no dependency resolution, no call-graph filtering and no vulnerability
# exclusions. Every supplied lockfile is audited before returning an aggregate
# failure so one run reports every problem.
set -euo pipefail

if [[ "$#" -lt 1 ]]; then
  echo "usage: audit_python_deps.sh LOCKFILE..." >&2
  exit 64
fi

scanner="${OSV_SCANNER_BIN:-osv-scanner}"
if ! command -v "$scanner" >/dev/null 2>&1; then
  echo "OSV-Scanner executable not found: $scanner" >&2
  exit 127
fi

max_attempts="${OSV_AUDIT_MAX_ATTEMPTS:-3}"
retry_delay="${OSV_AUDIT_RETRY_DELAY:-2}"
if [[ ! "$max_attempts" =~ ^[1-9][0-9]*$ || ! "$retry_delay" =~ ^[0-9]+$ ]]; then
  echo "invalid retry configuration: OSV_AUDIT_MAX_ATTEMPTS=$max_attempts OSV_AUDIT_RETRY_DELAY=$retry_delay" >&2
  exit 64
fi

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
config="$work/empty-osv-config.toml"
: > "$config"

config_arg="$config"
if command -v cygpath >/dev/null 2>&1; then
  config_arg="$(cygpath -m "$config")"
fi

parsers=()
abs_paths=()
displays=()
failed=()

for arg in "$@"; do
  base="$(basename -- "$arg")"
  case "$base" in
    uv.lock)
      parser="uv.lock"
      ;;
    requirements*.txt)
      parser="requirements.txt"
      ;;
    *)
      echo "unsupported Python lockfile format: $arg" >&2
      failed+=("$arg")
      continue
      ;;
  esac
  if [[ ! -f "$arg" || -L "$arg" ]]; then
    echo "missing or non-regular lockfile: $arg" >&2
    failed+=("$arg")
    continue
  fi
  abs="$(cd "$(dirname -- "$arg")" && pwd)/$base"
  if command -v cygpath >/dev/null 2>&1; then
    abs="$(cygpath -m "$abs")"
  fi
  parsers+=("$parser")
  abs_paths+=("$abs")
  displays+=("$arg")
done

cd "$work"

for idx in "${!abs_paths[@]}"; do
  parser="${parsers[$idx]}"
  abs="${abs_paths[$idx]}"
  display="${displays[$idx]}"
  log="$work/audit-$idx.log"
  rc=0

  for ((attempt = 1; attempt <= max_attempts; attempt++)); do
    set +e
    "$scanner" scan source \
      --no-resolve \
      --no-call-analysis=all \
      --all-vulns \
      --config "$config_arg" \
      -L "${parser}:${abs}" >"$log" 2>&1
    rc=$?
    set -e

    cat "$log"

    if [[ "$rc" -eq 0 ]]; then
      if ! grep -Eq 'found [1-9][0-9]* package' "$log"; then
        echo "OSV-Scanner extracted zero packages from $display" >&2
        rc=1
      fi
      break
    fi

    # Exit 1 means vulnerabilities were found; exit 128 means zero package
    # sources were extracted. Neither is transient.
    if [[ "$rc" -eq 1 || "$rc" -eq 128 ]]; then
      break
    fi

    if [[ "$attempt" -lt "$max_attempts" ]]; then
      echo "Transient OSV-Scanner error (exit $rc) auditing $display; retrying ($attempt/$max_attempts)..." >&2
      sleep "$retry_delay"
    fi
  done

  if [[ "$rc" -ne 0 ]]; then
    failed+=("$display")
  fi
done

if [[ "${#failed[@]}" -gt 0 ]]; then
  printf 'Python dependency audit failed for %s\n' "${failed[@]}" >&2
  exit 1
fi
