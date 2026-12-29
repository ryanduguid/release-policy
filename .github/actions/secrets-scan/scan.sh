#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# The secrets scan behind action.yml. A push scans the commits it adds, a pull
# request the commits between its base and its head, and a scheduled or manual
# run the full history.
#
# Every scan reads its configuration from git objects, never from the work
# tree: git log and betterleaks run in an empty folder that holds one named
# commit's .gitleaks.toml and .gitleaksignore and this action's own rules.toml,
# with GIT_DIR pointing git at the checkout's history. git log writes the
# patches and betterleaks reads them from stdin (--git-diff). So no scan reads
# a .gitattributes, a .betterleaks.toml or a .betterleaksignore, and the shared
# rules always come from the pinned action, not from the caller's mirror.
# betterleaks loads only the .gitleaksignore it is named (--ignore-file), whose
# entries are SHA-256 fingerprints of secret values (betterleaks fingerprint).
#
# A pull request is scanned twice, on pull_request or pull_request_target.
# The event scan reads the pull request's own configuration (the merge
# commit's, or the head's on pull_request_target), which proves a changed
# .gitleaks.toml still loads: the gate
# reads the base's copy, so a broken one that reached the base would fail every
# later pull request, its own fix included. The gate reads the base commit's
# .gitleaks.toml and .gitleaksignore and ignores gitleaks:allow and
# betterleaks:allow comments, so a pull request cannot allowlist what it adds.
# A new allowlist entry or fingerprint must reach the base first, in its own
# pull request.
#
# --diff-merges=remerge shows what a two-parent merge adds beyond its parents.
# Git shows nothing for a merge of three or more parents, so a push or pull
# request holding one fails, as does a pull request range holding no commit.
# --text makes Git show every file as text: without it one NUL byte in a file
# turns its diff into 'Binary files differ' and hides the rest from the scan.
set -euo pipefail
# betterleaks 2.0.3 reads these variables. Inherited, they could name another
# ignore file, supply rules, key fingerprints so .gitleaksignore stops matching
# or send a found secret to its provider. The scan sets what it needs by flag.
unset BETTERLEAKS_IGNORE_FILE BETTERLEAKS_VALIDATE BETTERLEAKS_ANALYZE BETTERLEAKS_CONFIG \
  BETTERLEAKS_CONFIG_TOML BETTERLEAKS_FINGERPRINT_HMAC_KEY

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
rules="$here/rules.toml"
ident_rules="$here/identifier-rules.toml"
# Where a caller's .gitleaks.toml expects the shared rules ([extend] path).
mirror=.github/secrets-rules.toml
ident_mirror=.github/identifier-rules.toml
git_dir="$(git rev-parse --absolute-git-dir)"
work="$(mktemp -d "${RUNNER_TEMP:?}/secrets-scan.XXXXXX")"

error() {
  echo "::error::$1"
}

refuse_octopus() { # <range>
  local octopus
  octopus="$(git rev-list --min-parents=3 "$1")"
  if [ -n "$octopus" ]; then
    error "A merge of three or more parents cannot be scanned for what it adds: ${octopus//$'\n'/ }"
    exit 1
  fi
}

# The caller's copy exists for local hooks and scans, which need the file the
# caller's .gitleaks.toml extends. It must equal the rules this action runs.
check_mirror() { # <commit>
  if ! git show "$1:$mirror" 2> /dev/null | cmp -s - "$rules"; then
    error "$mirror in $1 is missing or differs from the shared rules. Copy .github/actions/secrets-scan/rules.toml from the pinned ryanduguid/release-policy commit to $mirror."
    return 1
  fi
}

# Scans with <commit>'s configuration. Every step is checked by hand because
# the callers below test this function's status, which turns errexit off in it.
scan() { # <label> <commit> <git log options> [betterleaks stdin arguments]
  local label=$1 commit=$2 folder="$work/$1" canary=0 ident_canary=0 ignore log_opts pass_rc=0
  read -r -a log_opts <<< "$3"
  shift 3
  mkdir -p "$folder/.github" || return 1
  if ! git show "$commit:.gitleaks.toml" > "$folder/.gitleaks.toml"; then
    error "Commit $commit has no .gitleaks.toml, so the $label scan has no reviewed configuration to scan with."
    return 1
  fi
  # A commit without .gitleaksignore leaves every finding in force. ls-tree
  # lists nothing for an absent file and fails only when Git itself does.
  ignore="$(git ls-tree --name-only "$commit" -- .gitleaksignore)" || return 1
  if [ -n "$ignore" ]; then
    git show "$commit:.gitleaksignore" > "$folder/.gitleaksignore" || return 1
  fi
  cp "$rules" "$folder/$mirror" || return 1
  cp "$ident_rules" "$folder/$ident_mirror" || return 1
  # A configuration that stopped extending the shared rules would still load
  # and pass. This fabricated ABN fails the ABN checksum; the composed
  # configuration must report it. Exit 42 is a finding; 1 is a failed load.
  (cd "$folder" && printf 'Supplier ABN: 98 765 432 100\n' | betterleaks stdin \
    --config .gitleaks.toml --redact --no-banner --exit-code 42 > "$work/$label-canary.log" 2>&1) || canary=$?
  if [ "$canary" -ne 42 ]; then
    cat "$work/$label-canary.log"
    error "The .gitleaks.toml of commit $commit does not load with the shared rules, or does not report a labelled ABN. It must hold [extend] path = \"$mirror\" and no allowlist for the fabricated ABN 98 765 432 100."
    return 1
  fi
  # Derive a second configuration that extends identifier-rules.toml (no
  # default path allowlist) whilst preserving the caller's prefilter/filter.
  # Parse with tomllib so comments, dotted keys, inline tables and multiline
  # strings are handled strictly and only extend.path = .github/secrets-rules.toml
  # is accepted.
  if ! (cd "$folder" && python3 - "$mirror" "$ident_mirror" <<'PY'
import json, math, re, sys, tomllib

mirror, target = sys.argv[1], sys.argv[2]
with open(".gitleaks.toml", "rb") as f:
    doc = tomllib.load(f)

ext = doc.get("extend")
if not isinstance(ext, dict) or set(ext) != {"path"} or not isinstance(ext["path"], str):
    sys.exit(1)
raw_path = ext["path"][2:] if ext["path"].startswith("./") else ext["path"]
if raw_path != mirror:
    sys.exit(1)
doc["extend"] = {"path": target}

def key_s(k: str) -> str:
    return k if re.fullmatch(r"[A-Za-z0-9_-]+", k) else json.dumps(k, ensure_ascii=False)

def val_s(v: object) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if not math.isfinite(v):
            raise ValueError("non-finite float")
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(val_s(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{key_s(k)} = {val_s(x)}" for k, x in v.items()) + " }"
    raise ValueError(f"unsupported TOML value type: {type(v).__name__}")

def is_table_array(v: object) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(x, dict) for x in v)

lines = [f"{key_s(k)} = {val_s(v)}" for k, v in doc.items() if not isinstance(v, dict) and not is_table_array(v)]
for k, v in doc.items():
    if isinstance(v, dict):
        lines.append(f"\n[{key_s(k)}]")
        lines.extend(f"{key_s(sk)} = {val_s(sv)}" for sk, sv in v.items())
    elif is_table_array(v):
        for item in v:
            lines.append(f"\n[[{key_s(k)}]]")
            lines.extend(f"{key_s(sk)} = {val_s(sv)}" for sk, sv in item.items())

with open(".gitleaks-identifiers.toml", "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
PY
  ); then
    error "The .gitleaks.toml of commit $commit must set [extend] with only path = \"$mirror\", so the identifier-rules scan cannot run."
    return 1
  fi
  (cd "$folder" && printf 'diff --git a/bun.lock b/bun.lock\nnew file mode 100644\n--- /dev/null\n+++ b/bun.lock\n@@ -0,0 +1 @@\n+Supplier ABN: 98 765 432 100\n' | betterleaks stdin \
    --git-diff --config .gitleaks-identifiers.toml --redact --no-banner --exit-code 42 > "$work/$label-ident-canary.log" 2>&1) || ident_canary=$?
  if [ "$ident_canary" -ne 42 ]; then
    cat "$work/$label-ident-canary.log"
    error "The identifier-rules configuration of commit $commit does not report a labelled ABN in bun.lock. It must hold [extend] path = \"$mirror\", must not allowlist bun.lock and must have no allowlist for the fabricated ABN 98 765 432 100."
    return 1
  fi
  if [ -n "$ignore" ]; then
    set -- --ignore-file .gitleaksignore "$@"
  fi
  # Stream the diff into both passes simultaneously via tee and a FIFO so both
  # scan identical bytes without materialising the full history diff on disk.
  # betterleaks reads only <commit>'s .gitleaksignore; a failed git log fails the scan.
  (
    cd "$folder" || exit 1
    fifo="$folder/ident.fifo"
    mkfifo "$fifo" || exit 1
    rc1=0
    rc2=0
    {
      prc=0
      betterleaks stdin --git-diff --config .gitleaks-identifiers.toml --redact --no-banner "$@" || prc=$?
      cat > /dev/null || true
      exit "$prc"
    } < "$fifo" &
    pid2=$!
    GIT_DIR="$git_dir" git log -p --text --format=medium --no-abbrev-commit \
      --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ "${log_opts[@]}" \
      | tee "$fifo" \
      | betterleaks stdin --git-diff --config .gitleaks.toml --redact --no-banner "$@" || rc1=$?
    wait "$pid2" || rc2=$?
    rm -f "$fifo"
    [ "$rc1" -eq 0 ] && [ "$rc2" -eq 0 ]
  ) || pass_rc=1
  return "$pass_rc"
}

status=0
case "${EVENT_NAME:?}" in
  pull_request | pull_request_target)
    range="${BASE_SHA:?}..${HEAD_SHA:?}"
    if [ -z "$(git rev-list -n 1 "$range")" ]; then
      error "No commit lies between the base and the head, so nothing would be scanned."
      exit 1
    fi
    refuse_octopus "$range"
    check_mirror "${CONFIG_SHA:?}" || status=1
    scan event "$CONFIG_SHA" "--diff-merges=remerge $range" || status=1
    if ! scan gate "$BASE_SHA" "--diff-merges=remerge $range" --no-allow-signatures; then
      status=1
      # Only names the files; their changes still cannot pass the gate.
      changed="$(git diff --name-only "$BASE_SHA...$HEAD_SHA" -- .gitleaks.toml .gitleaksignore || true)"
      if [ -n "$changed" ]; then
        error "This pull request changes ${changed//$'\n'/ and }, which may be why the gate failed: it uses the base's copy, so land that change in its own pull request first."
      fi
    fi
    ;;
  push)
    range="${BASE_SHA:?}..${HEAD_SHA:?}"
    refuse_octopus "$range"
    check_mirror "${CONFIG_SHA:?}" || status=1
    scan event "$CONFIG_SHA" "--diff-merges=remerge $range" || status=1
    ;;
  schedule | workflow_dispatch)
    check_mirror "${CONFIG_SHA:?}" || status=1
    # betterleaks 1.x's own git log arguments for a full history.
    scan event "$CONFIG_SHA" "--full-history --all --diff-filter=tuxdb" || status=1
    ;;
  *)
    error "The secrets scan does not support the $EVENT_NAME event."
    exit 1
    ;;
esac
exit "$status"
