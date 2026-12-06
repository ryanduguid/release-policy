#!/usr/bin/env bash
# Temporary: show why the binary cannot use the Windows gh stub.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/gates.sh
source "$HERE/../scripts/gates.sh"
rp="$(release_policy_bin)"; echo "rp=$rp"
echo "BASH=$BASH win=$(cygpath -w "$BASH")"; command -v jq; echo "OSTYPE=$OSTYPE"
d="$(mktemp -d)"
cat > "$d/gh" <<'STUB'
#!/usr/bin/env bash
echo "stub: argc=$#" >&2
for a in "$@"; do printf 'stub arg [%s]\n' "$a" >&2; done
echo "stub: jq=$(command -v jq) PATH=$PATH" >&2
printf '{"ref":"refs/heads/main","object":{"type":"commit","sha":"%s"}}\n' "$(printf 'a%.0s' {1..40})" | jq -r "${@: -1}"
STUB
chmod +x "$d/gh"
printf '@"%s" "%%~dp0gh" %%*\r\n' "$(cygpath -w "$BASH")" > "$d/gh.cmd"
cmd="$(cygpath -w "$d/gh.cmd")"; echo "cmd=$cmd"; od -c "$d/gh.cmd"
echo '--- 1: cmd /c the stub'
MSYS_NO_PATHCONV=1 cmd /c "$cmd" api 'a b' '.object.sha'; echo "exit=$?"
echo '--- 2: binary main-matches through the .cmd'
GH="$cmd" "$rp" gates main-matches "$(printf 'a%.0s' {1..40})" ryanduguid/example; echo "exit=$?"
echo '--- 3: binary main-matches through the bare script'
GH="$(cygpath -w "$d/gh")" "$rp" gates main-matches "$(printf 'a%.0s' {1..40})" ryanduguid/example; echo "exit=$?"
echo '--- 4: shim function through the .cmd'
GH="$cmd" gate_main_matches "$(printf 'a%.0s' {1..40})" ryanduguid/example; echo "exit=$?"
exit 0
