#!/usr/bin/env bash
# Differential parity of `release-policy commit-msg`, through scripts/commit-msg,
# with the Python hook in .githooks/commit-msg. Every case of both hook test
# files runs through tests/commit_msg_parity_hook.sh; any difference in exit
# code or standard error bytes fails the run. The generated corpus of credits
# and look-alikes is compared in one process instead, by the corpus test in
# tests/rust/commit_msg.rs, as a process per case takes hours.
#
#     bash tests/test_commit_msg_parity.sh <directory holding release-policy>
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$(cd "${1:?usage: test_commit_msg_parity.sh <directory holding release-policy>}" && pwd)
WORK=$(mktemp -d)
trap 'cd /; rm -rf "$WORK"' EXIT
export PARITY_ROOT=$ROOT PARITY_BIN=$BIN PARITY_LOG=$WORK/parity.log
HOOK=$ROOT/tests/commit_msg_parity_hook.sh
: >"$PARITY_LOG"

bash "$ROOT/tests/test_commit_msg_hook.sh" "$HOOK"
bash "$ROOT/tests/test_commit_msg_hook_cases.sh" "$HOOK"

same=$(grep -c '^same:' "$PARITY_LOG" || true)
unpaired=$(grep -c '^unpaired:' "$PARITY_LOG" || true)
different=$(grep -c '^DIFFERENT:' "$PARITY_LOG" || true)
echo "commit-msg parity: $same inputs identical, $different different, $unpaired unpaired (no Python on PATH)"
if [[ "$different" -ne 0 ]]; then
	grep -v -e '^same:' -e '^unpaired:' "$PARITY_LOG"
	exit 1
fi
