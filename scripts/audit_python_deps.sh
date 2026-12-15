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

if [[ "${1:-}" == "--resolve-uv-lock" ]]; then
  if [[ "$#" -ne 3 ]]; then
    echo "usage: audit_python_deps.sh --resolve-uv-lock REPO_ROOT SOURCE_DIRECTORY" >&2
    exit 64
  fi
  repo_root="$2"
  source_dir="$3"
  if command -v cygpath >/dev/null 2>&1; then
    repo_root="$(cygpath -w "$repo_root")"
  fi
  python_bin="${PYTHON:-python3}"
  command -v "$python_bin" >/dev/null 2>&1 || python_bin=python
  "$python_bin" - "$repo_root" "$source_dir" <<'PY'
from __future__ import annotations

import sys
import tomllib
from pathlib import Path


def fail(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(1)


def is_regular_file(path: Path) -> bool:
    return path.exists() and path.is_file() and not path.is_symlink()


def matches_any(root: Path, target: Path, patterns: list[str]) -> bool:
    target_resolved = target.resolve()
    for pattern in patterns:
        if not isinstance(pattern, str):
            fail(f"invalid workspace glob pattern in {root / 'pyproject.toml'}")
        for matched in root.glob(pattern):
            if matched.resolve() == target_resolved:
                return True
    return False


repo_root = Path(sys.argv[1]).resolve()
source_dir = sys.argv[2]
component = repo_root if source_dir == "." else (repo_root / source_dir).resolve()
try:
    component.relative_to(repo_root)
except ValueError:
    fail(f"component directory escapes repository root: {source_dir}")
if not component.is_dir():
    fail(f"component directory does not exist: {source_dir}")
component_pyproject = component / "pyproject.toml"
if component_pyproject.is_symlink():
    fail(f"refusing symlinked pyproject.toml: {component_pyproject}")

# Walk strict ancestors from nearest parent up to repo_root to detect uv workspaces.
ancestors: list[Path] = []
cur = component
while cur != repo_root:
    cur = cur.parent
    ancestors.append(cur)

workspace_root: Path | None = None
for anc in ancestors:
    pyproject = anc / "pyproject.toml"
    if pyproject.is_symlink():
        fail(f"refusing symlinked pyproject.toml: {pyproject}")
    if not pyproject.is_file():
        continue
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        fail(f"failed to parse {pyproject}: {exc}")
    workspace = data
    for key in ("tool", "uv", "workspace"):
        if key not in workspace:
            break
        workspace = workspace[key]
        if not isinstance(workspace, dict):
            fail(f"malformed [tool.uv.workspace] in {pyproject}")
    else:
        members = workspace.get("members", [])
        exclude = workspace.get("exclude", [])
        if not isinstance(members, list) or not isinstance(exclude, list):
            fail(f"malformed [tool.uv.workspace] in {pyproject}")
        if matches_any(anc, component, exclude):
            continue
        if matches_any(anc, component, members):
            workspace_root = anc
            break
        fail(
            f"ambiguous uv workspace layout: component '{source_dir}' is under "
            f"workspace root '{anc.relative_to(repo_root).as_posix()}' but is "
            "neither listed in members nor exclude"
        )

if workspace_root is not None:
    # A workspace member always uses the workspace root's shared uv.lock,
    # never an incidental or decoy member-local uv.lock.
    lock = workspace_root / "uv.lock"
    if not is_regular_file(lock):
        fail(f"missing or non-regular workspace uv.lock: {lock}")
    print(lock.as_posix())
else:
    lock = component / "uv.lock"
    if not is_regular_file(lock):
        fail(f"no regular uv.lock found for component '{source_dir}'")
    print(lock.as_posix())
PY
  exit $?
fi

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
