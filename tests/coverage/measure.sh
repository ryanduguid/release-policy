#!/usr/bin/env bash
# Measure the line coverage of .githooks/commit-msg under its tests and copy
# kcov's own Codecov report to coverage/codecov.json, failing below 100%.
#
#     KCOV=/path/to/kcov bash tests/coverage/measure.sh
#
# kcov runs the hook under bash; jq reads its summary.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
out=$repo/coverage
rm -rf "$out"
mkdir -p "$out"

export HOOK_COVERAGE_REPO=$repo HOOK_COVERAGE_DIR=$out
HOOK_COVERAGE_KCOV=$(command -v "${KCOV:-kcov}")
export HOOK_COVERAGE_KCOV

status=0
for test in "$repo"/tests/test_commit_msg_hook*.sh; do
	bash "$test" "$repo/tests/coverage/hook" || status=1
done

report=$out/kcov/commit-msg
real_repo=$(cd "$repo" && pwd -P)
jq --arg prefix "${repo%/}/" --arg real_prefix "${real_repo%/}/" \
	'.coverage |= with_entries(.key |= (ltrimstr($prefix) | ltrimstr($real_prefix)))' \
	"$report/codecov.json" > "$out/codecov.json"
jq -r '"commit-msg: \(.covered_lines) of \(.total_lines) lines ran (\(.percent_covered)%)"' "$report/coverage.json"
if ! jq -e '.coverage[".githooks/commit-msg"] != null' "$out/codecov.json" >/dev/null; then
	echo "commit-msg: coverage report missing .githooks/commit-msg" >&2
	status=1
fi
if ! jq -e '.total_lines > 0 and .covered_lines == .total_lines' "$report/coverage.json" >/dev/null; then
	echo "commit-msg: lines never run: $(jq -r '[.coverage[] | to_entries[] | select(.value == 0) | .key] | join(", ")' "$out/codecov.json")"
	status=1
fi
exit "$status"
