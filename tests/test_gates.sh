#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATES="$HERE/../scripts/gates.sh"
FAILURES=0

run_case() {
  local name="$1"; shift
  local started=$SECONDS
  if "$@" >/dev/null 2>&1; then echo "ok   $name"; else echo "FAIL $name"; FAILURES=$((FAILURES+1)); fi
  printf 'elapsed %ss: %s\n' "$((SECONDS-started))" "$name"
}

expect_fail() {
  local name="$1"; shift
  local started=$SECONDS
  if "$@" >/dev/null 2>&1; then echo "FAIL $name (expected failure)"; FAILURES=$((FAILURES+1)); else echo "ok   $name"; fi
  printf 'elapsed %ss: %s\n' "$((SECONDS-started))" "$name"
}

make_repo() {
  local dir
  dir="$(mktemp -d)"
  cd "$dir"
  git init --quiet -b main
  git config user.name "Test" && git config user.email "test@example.invalid"
  git config tag.gpgSign false
  printf '# v1.2.3\n\nRehabilitated.\n' > RELEASE_NOTES.md
  git add -A && git commit --quiet -m "init"
}

finish() {
  echo "----"
  if [[ "$FAILURES" -eq 0 ]]; then echo "all gate tests passed"; else echo "$FAILURES gate test(s) failed"; exit 1; fi
}

# shellcheck source=scripts/gates.sh
. "$GATES"

# The cases call the pinned binary as the workflows do. A gate that prints is
# read without the carriage returns the binary writes on Windows.
RP="$(release_policy_bin)"
gates() { "$RP" gates "$@"; }
gate_lines() { (set -o pipefail; "$RP" gates "$@" | tr -d '\r'); }
name_version() {
  (set -o pipefail; "$RP" python-release metadata --root "${3:-.}" \
    --version-parser "$1" --version-file "$2" --format lines | tr -d '\r')
}

# --- tag format ---
run_case  "tag format accepts v1.2.3"        gates tag-format "v1.2.3"
run_case  "tag format accepts v0.1.0"        gates tag-format "v0.1.0"
run_case  "tag format accepts exact namespace" \
  gates tag-format "payday-super-checker/v1.2.3" "payday-super-checker"
expect_fail "tag format rejects v1.2"        gates tag-format "v1.2"
expect_fail "tag format rejects v01.2.3"     gates tag-format "v01.2.3"
expect_fail "tag format rejects 1.2.3"       gates tag-format "1.2.3"
expect_fail "tag format rejects v1.2.3-rc1"  gates tag-format "v1.2.3-rc1"
expect_fail "tag format rejects namespace mismatch" \
  gates tag-format "other/v1.2.3" "payday-super-checker"

# --- component-directory and tag-prefix validation ---
make_repo
mkdir -p packages/example-tool
printf 'tracked\n' > packages/example-tool/source.txt
mkdir -p 'packages/[glob]'
printf 'tracked\n' > 'packages/[glob]/source.txt'
git add packages/example-tool/source.txt 'packages/[glob]/source.txt' \
  && git commit --quiet -m "tracked components"
run_case "release inputs accept root defaults" validate_release_inputs "." ""
run_case "release inputs accept tracked nested component" \
  validate_release_inputs "packages/example-tool" ""
run_case "release inputs accept lower-case hyphenated prefix" \
  validate_release_inputs "packages/example-tool" "example-tool"
# A Windows runner names its workspace in Windows form, as the binary reads it.
workspace="$PWD/workspace"
case "${OSTYPE:-}" in msys*|cygwin*) workspace="$(cygpath -m "$PWD")/workspace" ;; esac
root_input_outputs="$(mktemp)"
GITHUB_OUTPUT="$root_input_outputs" GITHUB_WORKSPACE="$workspace" \
  run_case "release input outputs preserve the root checkout path" \
    gates release-inputs "." "" source
run_case "root input outputs contain the root source path" \
  grep -q "^source-path=$workspace/source$" "$root_input_outputs"
nested_input_outputs="$(mktemp)"
GITHUB_OUTPUT="$nested_input_outputs" GITHUB_WORKSPACE="$workspace" \
  run_case "release input outputs scope the nested checkout path" \
    gates release-inputs "packages/example-tool" "example-tool" source
run_case "nested input outputs contain the component source path" \
  grep -q "^source-path=$workspace/source/packages/example-tool$" \
    "$nested_input_outputs"
run_case "nested input outputs preserve the validated tag prefix" \
  grep -q '^tag-prefix=example-tool$' "$nested_input_outputs"
expect_fail "release inputs reject empty source directory" validate_release_inputs "" ""
expect_fail "release inputs reject absolute source directory" \
  validate_release_inputs "$PWD/packages/example-tool" ""
expect_fail "release inputs reject source traversal" \
  validate_release_inputs "../example-tool" ""
expect_fail "release inputs reject backslash source path" \
  validate_release_inputs 'packages\example-tool' ""
expect_fail "release inputs reject artifact-glob source path" \
  validate_release_inputs 'packages/[glob]' ""
expect_fail "release inputs reject tracked file as source directory" \
  validate_release_inputs "RELEASE_NOTES.md" ""
mkdir -p packages/untracked
printf 'untracked\n' > packages/untracked/source.txt
expect_fail "release inputs reject untracked source directory" \
  validate_release_inputs "packages/untracked" ""
if ln -s example-tool packages/linked-tool 2>/dev/null; then
  expect_fail "release inputs reject symlinked source directory" \
    validate_release_inputs "packages/linked-tool" ""
else
  echo "skip release input symlink case (symlinks unavailable)"
fi
for prefix in "Example-Tool" "example/tool" "example tool" "example--tool" \
  "-example" "example-" 'example;touch executed'; do
  expect_fail "release inputs reject prefix: $prefix" \
    validate_release_inputs "packages/example-tool" "$prefix"
done
run_case "prefix metacharacter fixture did not execute" test ! -e executed

# --- annotated tag + commit match ---
make_repo
git tag -a v1.2.3 -m "release v1.2.3"
head_sha="$(git rev-parse HEAD)"
run_case  "annotated tag accepted"           gates annotated-tag "v1.2.3"
run_case  "tag commit matches HEAD"          gates tag-commit-matches "v1.2.3" "$head_sha"
expect_fail "wrong expected sha rejected"    gates tag-commit-matches "v1.2.3" "0000000000000000000000000000000000000000"

make_repo
git tag v9.9.9   # lightweight
expect_fail "lightweight tag rejected"       gates annotated-tag "v9.9.9"

# --- notes header ---
make_repo
run_case  "notes header matches tag"     gates notes-header "v1.2.3"
expect_fail "notes header mismatch"      gates notes-header "v1.2.4"
rm RELEASE_NOTES.md
expect_fail "missing notes file"         gates notes-header "v1.2.3"

# --- clean tree ---
make_repo
run_case  "clean tree accepted"          gates clean-tree
echo dirty >> RELEASE_NOTES.md
expect_fail "dirty tree rejected"        gates clean-tree
GIT_DIR="$PWD/missing" expect_fail "a failed git status fails" gates clean-tree

# --- API gates via stub gh ---
make_repo
stub_dir="$(mktemp -d)"
cat > "$stub_dir/gh" <<'STUB'
#!/usr/bin/env bash
# Stub: emits canned responses driven by env vars. The main ref goes through
# the caller's --jq filter, as gh would apply it, so its parsing is tested.
filter=""
for ((i=1; i<=$#; i++)); do
  if [[ "${!i}" = --jq ]]; then j=$((i+1)); filter="${!j}"; fi
done
case "$*" in
  *git/ref/heads/main*)
    ref="${STUB_MAIN_REF:-}"
    [[ -n "$ref" ]] || ref="$(jq -cn --arg sha "${STUB_MAIN_SHA:?}" \
      '{ref: "refs/heads/main", object: {type: "commit", sha: $sha}}')"
    # gh ends lines with LF; native jq on Windows writes CRLF.
    printf '%s\n' "$ref" | jq -r "$filter" | tr -d '\r'
    [[ -z "${STUB_MAIN_FAIL:-}" ]] || exit 1 ;;
  *"repos/ryanduguid/example/compare/${STUB_COMPARE_RANGE:-none}")
    printf '%s\n' "${STUB_COMPARE:?}"
    [[ -z "${STUB_COMPARE_FAIL:-}" ]] || exit 1 ;;
  *releases*)
    printf '%s' "${STUB_RELEASE_IDS:-}"
    [[ -z "${STUB_RELEASE_FAIL:-}" ]] || exit 1 ;;
  *) echo "stub gh: unexpected args: $*" >&2; exit 64 ;;
esac
STUB
chmod +x "$stub_dir/gh"
# The gates run GH from the binary; on Windows a command file runs the stub.
stub_gh="$stub_dir/gh"
case "${OSTYPE:-}" in
  msys*|cygwin*)
    printf '@"%s" "%%~dp0gh" %%*\r\n' "$(cygpath -w "$BASH")" > "$stub_dir/gh.cmd"
    stub_gh="$(cygpath -w "$stub_dir/gh.cmd")"
    ;;
esac
export GH="$stub_gh"
export GITHUB_WORKFLOW_REF="ryanduguid/example/.github/workflows/release.yml@refs/tags/v1.2.3"

head_commit="$(printf 'a%.0s' {1..40})"
old_commit="$(printf 'b%.0s' {1..40})"
other_commit="$(printf 'c%.0s' {1..40})"

# compare_response STATUS MERGE_BASE FILE... writes a compare response for
# old_commit...head_commit (COMPARE_BASE overrides the base); each FILE is
# "name" or "old=>new" for a rename.
compare_response() {
  local status="$1" merge_base="$2"; shift 2
  STUB_COMPARE="$(printf '%s\n' "$@" | jq -Rn \
    --arg status "$status" --arg merge_base "$merge_base" --arg base "${COMPARE_BASE:-$old_commit}" '
      {status: $status, base_commit: {sha: $base}, merge_base_commit: {sha: $merge_base},
       files: [inputs | select(. != "") | split("=>")
               | if length == 2
                 then {filename: .[1], previous_filename: .[0], status: "renamed"}
                 else {filename: .[0], status: "modified"} end]}')"
  export STUB_COMPARE
}
contains() { gates main-contains "$old_commit" "ryanduguid/example" "${1-packages/example-tool}"; }

export STUB_MAIN_SHA="$head_commit" STUB_COMPARE_RANGE="$old_commit...$head_commit"
run_case  "main matches"                  gates main-matches "$head_commit" "ryanduguid/example"
expect_fail "main mismatch"               gates main-matches "$old_commit" "ryanduguid/example"
STUB_MAIN_FAIL=1 expect_fail "a failed main read fails even when it printed the head" \
  gates main-matches "$head_commit" "ryanduguid/example"
STUB_MAIN_FAIL=1 expect_fail "an empty expected commit fails when main cannot be read" \
  gates main-matches "" "ryanduguid/example"
STUB_MAIN_REF='{"ref":"refs/heads/main","object":{"type":"commit","sha":"aaaa"}}' \
  expect_fail "an abbreviated expected commit fails even when main reads the same" \
  gates main-matches "aaaa" "ryanduguid/example"
run_case "main head is contained" \
  gates main-contains "$head_commit" "ryanduguid/example" "."
compare_response ahead "$old_commit" "packages/other-tool/source.py" "README.md" \
  ".github/workflows/ci.yml"
run_case "ancestor with only other paths changed passes" contains
expect_fail "the first gate still refuses that ancestor" \
  gates main-matches "$old_commit" "ryanduguid/example"
STUB_MAIN_FAIL=1 expect_fail "a failed main read fails the later gate" contains
STUB_COMPARE_FAIL=1 expect_fail "a failed comparison fails even when it printed a pass" contains
for ref in '{"ref":"refs/heads/main","object":{"type":"commit","sha":"aaaa"}}' \
  '{"ref":"refs/heads/other","object":{"type":"commit","sha":"'"$head_commit"'"}}' \
  '{"ref":"refs/heads/main","object":{"type":"tag","sha":"'"$head_commit"'"}}' \
  '{"ref":"refs/heads/main"}'; do
  STUB_MAIN_REF="$ref" expect_fail "an unusable main ref fails: $ref" contains
done
GITHUB_WORKFLOW_REF="" expect_fail "a missing caller workflow ref fails" contains
GITHUB_WORKFLOW_REF="someone/else/.github/workflows/release.yml@refs/tags/v1.2.3" \
  expect_fail "a caller workflow in another repository fails" contains
GITHUB_WORKFLOW_REF="ryanduguid/example/../release.yml@refs/tags/v1.2.3" \
  expect_fail "a caller outside .github/workflows fails" contains
GITHUB_WORKFLOW_REF=".github/workflows/release.yml" \
  expect_fail "a caller ref without repository and ref fails" contains
GITHUB_WORKFLOW_REF="ryanduguid/example/.github/workflows/release python.yml@refs/tags/v1.2.3" \
  run_case "a caller filename with a space is accepted" contains
# Inputs are checked even when the release commit is main's head.
GITHUB_WORKFLOW_REF="" expect_fail "a missing caller workflow ref fails at main's head" \
  gates main-contains "$head_commit" "ryanduguid/example" "."
expect_fail "an empty source directory fails at main's head" \
  gates main-contains "$head_commit" "ryanduguid/example" ""
STUB_COMPARE_RANGE="bbbbbbb...$head_commit" \
  STUB_COMPARE="$(jq -c '.base_commit.sha = "bbbbbbb" | .merge_base_commit.sha = "bbbbbbb"' <<<"$STUB_COMPARE")" \
  expect_fail "an abbreviated release commit fails" \
  gates main-contains "bbbbbbb" "ryanduguid/example" "packages/example-tool"
compare_response ahead "$old_commit" "packages/example-tool-two/source.py"
run_case "a sibling sharing the directory name prefix is another component" contains
expect_fail "an empty source directory fails closed" contains ""
expect_fail "a missing source directory fails closed" \
  gates main-contains "$old_commit" "ryanduguid/example"
compare_response ahead "$old_commit" "packages/example-tool/source.py"
expect_fail "ancestor with the component changed since fails" contains
compare_response ahead "$old_commit" ".github/workflows/release.yml"
expect_fail "a change to the caller workflow fails" contains
compare_response ahead "$old_commit" ".github/workflows/release.yml=>.github/workflows/old.yml"
expect_fail "a rename of the caller workflow fails" contains
compare_response ahead "$old_commit" "packages/example-tool/old.py=>packages/moved/old.py"
expect_fail "a rename out of the component counts as a change" contains
compare_response ahead "$old_commit" "packages/moved/new.py=>packages/example-tool/new.py"
expect_fail "a rename into the component counts as a change" contains
compare_response ahead "$old_commit" "packages/example-tool"
expect_fail "a file at the component path counts as a change" contains
compare_response ahead "$old_commit" "packages/other-tool/source.py"
expect_fail "a root release fails on any change since its commit" contains "."
compare_response ahead "$old_commit"
run_case "a root release passes when the trees match" contains "."
compare_response diverged "$other_commit" "packages/other-tool/source.py"
expect_fail "a commit that is not an ancestor of main fails" contains
compare_response behind "$old_commit"
expect_fail "a commit ahead of main fails" contains
compare_response ahead "$other_commit" "packages/other-tool/source.py"
expect_fail "an ahead status with another merge base fails" contains
compare_response ahead "$old_commit" "packages/other-tool/source.py"
STUB_COMPARE="$(jq -c --arg sha "$other_commit" '.base_commit.sha = $sha' <<<"$STUB_COMPARE")" \
  expect_fail "a comparison of another base commit fails" contains
for record in '{"filename":""}' '{"filename":null}' '"README.md"' \
  '{"filename":"README.md","status":"renamed"}' \
  '{"filename":"README.md","status":"renamed","previous_filename":false}' \
  '{"filename":"README.md","previous_filename":""}' \
  '{"filename":"README.md"}' '{"filename":"README.md","status":null}' \
  '{"filename":"README.md","status":1}' '{"filename":"README.md","status":"moved"}'; do
  STUB_COMPARE="$(jq -c --argjson record "$record" '.files += [$record]' <<<"$STUB_COMPARE")" \
    expect_fail "a malformed file record fails: $record" contains
done
mapfile -t many_files < <(seq -f "packages/other-tool/f%g.py" 1 300)
compare_response ahead "$old_commit" "${many_files[@]}"
expect_fail "a possibly truncated file list fails closed" contains
compare_response ahead "$old_commit" "${many_files[@]:1}"
run_case "299 unrelated changed files pass" contains
STUB_COMPARE="$(jq -c 'del(.files)' <<<"$STUB_COMPARE")" \
  expect_fail "a response without a file list fails closed" contains
STUB_COMPARE="$(jq -c '.files = {"a": {"filename": "README.md", "status": "modified"}}' <<<"$STUB_COMPARE")" \
  expect_fail "a file list that is not an array fails closed" contains

# Real compare responses captured from api.github.com (see each _source).
# real_compare FIXTURE HEAD serves FIXTURE for base...HEAD with main at HEAD.
real_compare() {
  STUB_COMPARE="$(cat "$HERE/../fixtures/github-compare/$1")"
  real_base="$(jq -r .base_commit.sha <<<"$STUB_COMPARE")"
  export STUB_COMPARE STUB_MAIN_SHA="$2" STUB_COMPARE_RANGE="$real_base...$2"
}
real_compare pr-184.json db555fbbeb74b3f41fc5b535d70527cbcd09f758
run_case "a real comparison passes a component it left untouched" \
  gates main-contains "$real_base" "ryanduguid/example" "scripts"
expect_fail "a real comparison fails a component it changed" \
  gates main-contains "$real_base" "ryanduguid/example" "src"
GITHUB_WORKFLOW_REF="ryanduguid/example/.github/workflows/ci.yml@refs/tags/v1.2.3" \
  expect_fail "a real comparison fails a caller workflow it changed" \
  gates main-contains "$real_base" "ryanduguid/example" "scripts"
real_compare rename.json 171aa487dbc0a8f437ed84407f0d506f814548c1
run_case "a real rename record is readable and passes an untouched component" \
  gates main-contains "$real_base" "ryanduguid/example" "src"
unset STUB_COMPARE STUB_COMPARE_RANGE real_base

export STUB_RELEASE_IDS=""
run_case  "no existing release"           gates no-existing-release "v1.2.3" "ryanduguid/example"
export STUB_RELEASE_IDS="12345"
expect_fail "existing release rejected"   gates no-existing-release "v1.2.3" "ryanduguid/example"
STUB_RELEASE_IDS="" STUB_RELEASE_FAIL=1 expect_fail "a failed release listing fails" \
  gates no-existing-release "v1.2.3" "ryanduguid/example"
unset GH STUB_MAIN_SHA STUB_RELEASE_IDS

write_demo_pyproject() {
  cat > pyproject.toml <<'EOF'
[project]
name = "demo-pkg"
version = "1.2.3"
EOF
}

# --- name/version derivation ---
make_repo
write_demo_pyproject
git add pyproject.toml && git commit --quiet -m "static metadata"
run_case "derive static version" \
  test "$(name_version "pyproject" "pyproject.toml" | tr '\n' ' ')" = "demo_pkg 1.2.3 "

cat > pyproject.toml <<'EOF'
[project]
name = "dyn-pkg"
dynamic = ["version"]
EOF
cat > version.py <<'EOF'
raise RuntimeError("the release gate must not import this file")
__version__ = "9.8.7"
EOF
git add pyproject.toml version.py && git commit --quiet -m "dynamic metadata"
run_case "derive dynamic version via literal parser" \
  test "$(name_version "python-literal" "version.py" | tr '\n' ' ')" = "dyn_pkg 9.8.7 "
expect_fail "unknown parser fails closed" name_version "shell" "version.py"
expect_fail "untracked version file fails closed" name_version "python-literal" "missing.py"
expect_fail "shell metacharacters are data, never commands" \
  name_version "python-literal" "version.py; touch executed"
run_case "metacharacter fixture did not execute" test ! -e executed

mkdir -p packages/nested-pkg
cat > packages/nested-pkg/pyproject.toml <<'EOF'
[project]
name = "nested-pkg"
version = "1.2.3"
EOF
git add packages/nested-pkg/pyproject.toml && git commit --quiet -m "nested metadata"
run_case "derive nested static version" \
  test "$(name_version "pyproject" "pyproject.toml" "packages/nested-pkg" | tr '\n' ' ')" = "nested_pkg 1.2.3 "

# --- entrypoint ---
make_repo
write_demo_pyproject
git add -A && git commit --quiet -m "pyproject"
git tag -a v1.2.3 -m "release v1.2.3"
git tag -a root-prefix/v1.2.3 -m "release root-prefix v1.2.3"
head_sha="$(git rev-parse HEAD)"
export GH="$stub_gh" STUB_MAIN_SHA="$head_sha" STUB_RELEASE_IDS=""
out_file="$(mktemp)"
GITHUB_OUTPUT="$out_file" run_case "entrypoint passes and writes outputs" \
  gates release "v1.2.3" "$head_sha" "ryanduguid/example" "pyproject" "pyproject.toml"
run_case "outputs contain stem" grep -q '^stem=demo_pkg$' "$out_file"
run_case "outputs contain version" grep -q '^version=1.2.3$' "$out_file"
expect_fail "Python root release rejects a non-empty tag prefix" \
  gates release "root-prefix/v1.2.3" "$head_sha" \
    "ryanduguid/example" "pyproject" "pyproject.toml" "." "root-prefix"

git tag -a v1.2.4 -m "mismatched"   # tag does not match pyproject version
expect_fail "version/tag mismatch rejected" \
  gates release "v1.2.4" "$head_sha" "ryanduguid/example" "pyproject" "pyproject.toml"
unset GH STUB_MAIN_SHA STUB_RELEASE_IDS

# --- namespaced Python entrypoint ---
make_repo
mkdir -p packages/payday-super-checker
cat > packages/payday-super-checker/pyproject.toml <<'EOF'
[project]
name = "payday-super-checker"
version = "1.2.3"
EOF
printf '# v1.2.3\n\nComponent notes.\n' > packages/payday-super-checker/RELEASE_NOTES.md
mkdir -p packages/target-prefix
cat > packages/target-prefix/pyproject.toml <<'EOF'
[project]
name = "sibling-package"
version = "1.2.3"
EOF
printf '# v1.2.3\n\nComponent notes.\n' > packages/target-prefix/RELEASE_NOTES.md
mkdir -p packages/demo-pkg
cat > packages/demo-pkg/pyproject.toml <<'EOF'
[project]
name = "Demo.Pkg"
version = "1.2.3"
EOF
printf '# v1.2.3\n\nComponent notes.\n' > packages/demo-pkg/RELEASE_NOTES.md
git add -A && git commit --quiet -m "nested package"
git tag -a payday-super-checker/v1.2.3 -m "release payday-super-checker v1.2.3"
git tag -a v1.2.3 -m "release unprefixed v1.2.3"
git tag -a target-prefix/v1.2.3 -m "release target-prefix v1.2.3"
git tag -a demo-pkg/v1.2.3 -m "release demo-pkg v1.2.3"
head_sha="$(git rev-parse HEAD)"
export GH="$stub_gh" STUB_MAIN_SHA="$head_sha" STUB_RELEASE_IDS=""
namespaced_out="$(mktemp)"
GITHUB_OUTPUT="$namespaced_out" run_case "namespaced entrypoint passes" \
  gates release "payday-super-checker/v1.2.3" "$head_sha" \
    "ryanduguid/example" "pyproject" "pyproject.toml" \
    "packages/payday-super-checker" "payday-super-checker"
run_case "namespaced outputs contain full tag" \
  grep -q '^tag=payday-super-checker/v1.2.3$' "$namespaced_out"
run_case "namespaced outputs contain plain version tag" \
  grep -q '^version-tag=v1.2.3$' "$namespaced_out"
run_case "namespaced outputs contain slash-free artifact tag" \
  grep -q '^artifact-tag=payday-super-checker-v1.2.3$' "$namespaced_out"
run_case "namespaced outputs contain component directory" \
  grep -q '^source-directory=packages/payday-super-checker$' "$namespaced_out"
expect_fail "nested Python release rejects an empty tag prefix" \
  gates release "v1.2.3" "$head_sha" \
    "ryanduguid/example" "pyproject" "pyproject.toml" \
    "packages/payday-super-checker" ""
expect_fail "Python release rejects a directory leaf and prefix mismatch" \
  gates release "target-prefix/v1.2.3" "$head_sha" \
    "ryanduguid/example" "pyproject" "pyproject.toml" \
    "packages/payday-super-checker" "target-prefix"
expect_fail "Python release rejects a distribution and prefix mismatch" \
  gates release "target-prefix/v1.2.3" "$head_sha" \
    "ryanduguid/example" "pyproject" "pyproject.toml" \
    "packages/target-prefix" "target-prefix"
run_case "Python release accepts dotted distribution normalised to its prefix" \
  gates release "demo-pkg/v1.2.3" "$head_sha" \
    "ryanduguid/example" "pyproject" "pyproject.toml" \
    "packages/demo-pkg" "demo-pkg"
export STUB_MAIN_SHA="$other_commit" STUB_COMPARE_RANGE="$head_sha...$other_commit"
COMPARE_BASE="$head_sha" compare_response ahead "$head_sha" "packages/target-prefix/source.py"
run_case "Python entrypoint passes after an unrelated merge to main" \
  gates release "payday-super-checker/v1.2.3" "$head_sha" \
    "ryanduguid/example" "pyproject" "pyproject.toml" \
    "packages/payday-super-checker" "payday-super-checker"
COMPARE_BASE="$head_sha" compare_response ahead "$head_sha" "packages/payday-super-checker/source.py"
moved_out="$(mktemp)"
GITHUB_OUTPUT="$moved_out" expect_fail "Python entrypoint fails after a merge that changed the component" \
  gates release "payday-super-checker/v1.2.3" "$head_sha" \
    "ryanduguid/example" "pyproject" "pyproject.toml" \
    "packages/payday-super-checker" "payday-super-checker"
run_case "a refused Python entrypoint writes no outputs" test ! -s "$moved_out"
unset GH STUB_MAIN_SHA STUB_RELEASE_IDS STUB_COMPARE STUB_COMPARE_RANGE

# --- source-archive metadata ---
make_repo
printf '1.2.3\n' > VERSION
git add VERSION && git commit --quiet -m "archive version"
run_case "derive archive metadata" \
  test "$(gate_lines archive-metadata "example-toolkit" "VERSION" | tr '\n' ' ')" = "example-toolkit 1.2.3 "
expect_fail "archive stem rejects uppercase" gate_lines archive-metadata "Example-Toolkit" "VERSION"
expect_fail "archive stem rejects path separators" gate_lines archive-metadata "../example" "VERSION"
expect_fail "archive version path rejects traversal" gate_lines archive-metadata "example-toolkit" "../VERSION"
expect_fail "archive version path rejects a directory" gate_lines archive-metadata "example-toolkit" "."

printf '01.2.3\n' > VERSION
expect_fail "archive version rejects leading zero" gate_lines archive-metadata "example-toolkit" "VERSION"
printf '1.2.3\nextra\n' > VERSION
expect_fail "archive version rejects multiple lines" gate_lines archive-metadata "example-toolkit" "VERSION"
printf '1.2.3\n' > VERSION
git tag -a v1.2.3 -m "release v1.2.3"
git tag -a root-archive/v1.2.3 -m "release root-archive v1.2.3"
head_sha="$(git rev-parse HEAD)"
export GH="$stub_gh" STUB_MAIN_SHA="$head_sha" STUB_RELEASE_IDS=""
archive_out="$(mktemp)"
GITHUB_OUTPUT="$archive_out" run_case "archive entrypoint passes and writes outputs" \
  gates archive-release "v1.2.3" "$head_sha" "ryanduguid/example" "example-toolkit" "VERSION"
run_case "archive outputs contain stem" grep -q '^stem=example-toolkit$' "$archive_out"
run_case "archive outputs contain version" grep -q '^version=1.2.3$' "$archive_out"
run_case "archive outputs contain prefix" grep -q '^prefix=example-toolkit-1.2.3/$' "$archive_out"
expect_fail "archive root release rejects a non-empty tag prefix" \
  gates archive-release "root-archive/v1.2.3" "$head_sha" \
    "ryanduguid/example" "example-toolkit" "VERSION" "." "root-archive"
expect_fail "archive tag/version mismatch rejected" \
  gates archive-release "v1.2.4" "$head_sha" "ryanduguid/example" "example-toolkit" "VERSION"
unset GH STUB_MAIN_SHA STUB_RELEASE_IDS

# --- namespaced source-archive entrypoint ---
make_repo
mkdir -p packages/example-toolkit
printf '1.2.3\n' > packages/example-toolkit/VERSION
printf '# v1.2.3\n\nComponent notes.\n' > packages/example-toolkit/RELEASE_NOTES.md
mkdir -p packages/target-prefix
printf '1.2.3\n' > packages/target-prefix/VERSION
printf '# v1.2.3\n\nComponent notes.\n' > packages/target-prefix/RELEASE_NOTES.md
git add -A && git commit --quiet -m "nested archive"
run_case "derive nested archive metadata" \
  test "$(gate_lines archive-metadata "example-toolkit" "VERSION" "packages/example-toolkit" | tr '\n' ' ')" = "example-toolkit 1.2.3 "
git tag -a example-toolkit/v1.2.3 -m "release example-toolkit v1.2.3"
git tag -a v1.2.3 -m "release unprefixed v1.2.3"
git tag -a target-prefix/v1.2.3 -m "release target-prefix v1.2.3"
head_sha="$(git rev-parse HEAD)"
export GH="$stub_gh" STUB_MAIN_SHA="$head_sha" STUB_RELEASE_IDS=""
namespaced_archive_out="$(mktemp)"
GITHUB_OUTPUT="$namespaced_archive_out" run_case "namespaced archive entrypoint passes" \
  gates archive-release "example-toolkit/v1.2.3" "$head_sha" \
    "ryanduguid/example" "example-toolkit" "VERSION" \
    "packages/example-toolkit" "example-toolkit"
run_case "namespaced archive outputs contain full tag" \
  grep -q '^tag=example-toolkit/v1.2.3$' "$namespaced_archive_out"
run_case "namespaced archive outputs contain plain version tag" \
  grep -q '^version-tag=v1.2.3$' "$namespaced_archive_out"
run_case "namespaced archive outputs contain slash-free artifact tag" \
  grep -q '^artifact-tag=example-toolkit-v1.2.3$' "$namespaced_archive_out"
expect_fail "nested archive release rejects an empty tag prefix" \
  gates archive-release "v1.2.3" "$head_sha" \
    "ryanduguid/example" "example-toolkit" "VERSION" \
    "packages/example-toolkit" ""
expect_fail "archive release rejects a directory leaf and prefix mismatch" \
  gates archive-release "target-prefix/v1.2.3" "$head_sha" \
    "ryanduguid/example" "target-prefix" "VERSION" \
    "packages/example-toolkit" "target-prefix"
expect_fail "archive release rejects an artifact stem and prefix mismatch" \
  gates archive-release "target-prefix/v1.2.3" "$head_sha" \
    "ryanduguid/example" "sibling-archive" "VERSION" \
    "packages/target-prefix" "target-prefix"
export STUB_MAIN_SHA="$other_commit" STUB_COMPARE_RANGE="$head_sha...$other_commit"
COMPARE_BASE="$head_sha" compare_response ahead "$head_sha" "packages/target-prefix/VERSION"
run_case "archive entrypoint passes after an unrelated merge to main" \
  gates archive-release "example-toolkit/v1.2.3" "$head_sha" \
    "ryanduguid/example" "example-toolkit" "VERSION" \
    "packages/example-toolkit" "example-toolkit"
COMPARE_BASE="$head_sha" compare_response ahead "$head_sha" ".github/workflows/release.yml"
moved_archive_out="$(mktemp)"
GITHUB_OUTPUT="$moved_archive_out" expect_fail "archive entrypoint fails after a merge that changed the caller" \
  gates archive-release "example-toolkit/v1.2.3" "$head_sha" \
    "ryanduguid/example" "example-toolkit" "VERSION" \
    "packages/example-toolkit" "example-toolkit"
run_case "a refused archive entrypoint writes no outputs" test ! -s "$moved_archive_out"
unset GH STUB_MAIN_SHA STUB_RELEASE_IDS STUB_COMPARE STUB_COMPARE_RANGE

# --- entrypoints stop at a failed gate when called as a condition ---
# expect_fail calls each entrypoint inside `if`, where Bash ignores set -e.
make_repo
write_demo_pyproject
printf '1.2.3\n' > VERSION
git add -A && git commit --quiet -m "release metadata"
git tag -a v1.2.3 -m "release v1.2.3"
head_sha="$(git rev-parse HEAD)"
export GH="$stub_gh" STUB_MAIN_SHA="$head_sha" STUB_RELEASE_IDS=""
python_gates() {
  gates release "v1.2.3" "$head_sha" "ryanduguid/example" "pyproject" "pyproject.toml"
}
archive_gates() {
  gates archive-release "v1.2.3" "$head_sha" "ryanduguid/example" "demo-pkg" "VERSION"
}
run_case "Python entrypoint passes the gate fixture" python_gates
run_case "archive entrypoint passes the gate fixture" archive_gates
STUB_RELEASE_IDS="12345" expect_fail "Python entrypoint stops at an existing release" python_gates
STUB_RELEASE_IDS="12345" expect_fail "archive entrypoint stops at an existing release" archive_gates
STUB_RELEASE_FAIL=1 expect_fail "Python entrypoint stops at a failed release listing" python_gates
STUB_RELEASE_FAIL=1 expect_fail "archive entrypoint stops at a failed release listing" archive_gates
# Main is stubbed at the earlier commit too, so only the tag commit gate differs.
parent_sha="$(git rev-parse HEAD~1)"
head_sha="$parent_sha" STUB_MAIN_SHA="$parent_sha" \
  expect_fail "Python entrypoint stops at a tag on another commit" python_gates
head_sha="$parent_sha" STUB_MAIN_SHA="$parent_sha" \
  expect_fail "archive entrypoint stops at a tag on another commit" archive_gates
git tag -f v1.2.3 >/dev/null   # lightweight
expect_fail "Python entrypoint stops at a lightweight tag" python_gates
expect_fail "archive entrypoint stops at a lightweight tag" archive_gates
git tag -f -a v1.2.3 -m "release v1.2.3" >/dev/null
printf 'dirty\n' >> RELEASE_NOTES.md
expect_fail "Python entrypoint stops at a dirty tree" python_gates
expect_fail "archive entrypoint stops at a dirty tree" archive_gates
printf '# v9.9.9\n\nWrong header.\n' > RELEASE_NOTES.md
git commit --quiet -am "wrong notes header"
git tag -f -a v1.2.3 -m "release v1.2.3" >/dev/null
head_sha="$(git rev-parse HEAD)"
export STUB_MAIN_SHA="$head_sha"
expect_fail "Python entrypoint stops at a wrong notes header" python_gates
expect_fail "archive entrypoint stops at a wrong notes header" archive_gates
unset GH STUB_MAIN_SHA STUB_RELEASE_IDS

# --- skill upload ZIP directories ---
make_repo
mkdir -p skills/good-skill/references skills/other-skill other/good-skill \
  skills/nested-skill/inner skills/deep-skill/inner skills/bare-skill skills/Bad_Name packages/tool
for file in skills/good-skill/SKILL.md skills/other-skill/SKILL.md other/good-skill/SKILL.md \
    skills/nested-skill/SKILL.md skills/nested-skill/inner/SKILL.md \
    skills/deep-skill/inner/SKILL.md skills/Bad_Name/SKILL.md; do
  printf 'skill\n' > "$file"
done
printf 'notes\n' > skills/good-skill/references/notes.md
printf 'notes\n' > skills/bare-skill/notes.md
printf 'tool\n' > packages/tool/source.txt
git add -A
# Modes set in the index, so the fixture needs no executable bit or link on disk.
blob="$(git hash-object -w skills/good-skill/SKILL.md)"
git update-index --add \
  --cacheinfo "100644,$blob,skills/run-skill/SKILL.md" \
  --cacheinfo "100755,$blob,skills/run-skill/run.sh" \
  --cacheinfo "100644,$blob,skills/link-skill/SKILL.md" \
  --cacheinfo "120000,$blob,skills/link-skill/link" \
  --cacheinfo "100644,$blob,skills/quoted-skill/SKILL.md" \
  --cacheinfo "100644,$blob,skills/quoted-skill/caf"$'\xc3\xa9'"/SKILL.md" \
  --cacheinfo "100644,$blob,skills/case-skill/SKILL.md" \
  --cacheinfo "100644,$blob,skills/case-skill/references/skill.md" \
  --cacheinfo "100644,$blob,skills/attr-skill/SKILL.md" \
  --cacheinfo "100644,$blob,skills/attr-skill/references/.gitattributes"
# A listing longer than a pipe buffer, with SKILL.md sorted first.
{
  printf '100644 %s\tskills/big-skill/SKILL.md\n' "$blob"
  for index in $(seq 1 2000); do
    printf '100644 %s\tskills/big-skill/references/note-%04d-padding-to-lengthen.md\n' "$blob" "$index"
  done
} | git update-index --add --index-info
# Plain git output quotes the non-ASCII path above, whatever the user's setting.
git config core.quotePath true
git commit --quiet -m "skills"
skill_commit="$(git rev-parse HEAD)"
mkdir -p skills/loose-skill && printf 'skill\n' > skills/loose-skill/SKILL.md
skills_print() {
  local printed
  printed="$(gate_lines validate-skill-archives "$skill_commit" "$1" "$2")" && [[ "$printed" == "$3" ]]
}
# Passes only when the list is refused for the given reason, so each guard is
# shown to be the one that fires.
skills_refuse() {
  local errors
  if errors="$(gate_lines validate-skill-archives "$skill_commit" "${3:-.}" "$2" 2>&1 >/dev/null)"; then
    return 1
  fi
  [[ "$errors" == *"$1"* ]]
}
run_case "skill archives pass tracked skill directories" skills_print . \
  $'skills/good-skill\r\n\nskills/other-skill' $'skills/good-skill\nskills/other-skill'
run_case "skill archives pass inside the source directory" \
  skills_print skills skills/good-skill skills/good-skill
run_case "skill archives print nothing for an empty list" skills_print . "" ""
run_case "skill archives pass a directory with a long listing" \
  skills_print . skills/big-skill skills/big-skill
run_case "skill archives refuse a nested SKILL.md git would quote" \
  skills_refuse "exactly one SKILL.md" skills/quoted-skill
run_case "skill archives refuse a nested lower-case skill.md" \
  skills_refuse "exactly one SKILL.md" skills/case-skill
run_case "skill archives refuse a .gitattributes, which git archive applies" \
  skills_refuse "holds a .gitattributes file" skills/attr-skill
run_case "skill archives refuse an executable" \
  skills_refuse "an executable, link or submodule" skills/run-skill
run_case "skill archives refuse a symbolic link" \
  skills_refuse "an executable, link or submodule" skills/link-skill
run_case "skill archives refuse a nested SKILL.md" \
  skills_refuse "exactly one SKILL.md" skills/nested-skill
run_case "skill archives refuse a SKILL.md only below the top" \
  skills_refuse "exactly one SKILL.md" skills/deep-skill
run_case "skill archives refuse a missing SKILL.md" \
  skills_refuse "exactly one SKILL.md" skills/bare-skill
run_case "skill archives refuse an upper-case name" \
  skills_refuse "not a lower-case hyphenated name" skills/Bad_Name
run_case "skill archives refuse a repeated name" \
  skills_refuse "listed twice" $'skills/good-skill\nother/good-skill'
run_case "skill archives refuse an untracked directory" \
  skills_refuse "no tracked files" skills/loose-skill
run_case "skill archives refuse parent traversal" \
  skills_refuse "not a safe relative path" skills/../skills/good-skill
run_case "skill archives refuse a dot segment" \
  skills_refuse "not a safe relative path" skills/./good-skill
run_case "skill archives refuse an absolute path" \
  skills_refuse "not a safe relative path" /skills/good-skill
run_case "skill archives refuse a directory outside the source directory" \
  skills_refuse "outside packages/tool" skills/good-skill packages/tool
run_case "skill archives refuse a bad entry after a good one" \
  skills_refuse "exactly one SKILL.md" $'skills/good-skill\nskills/bare-skill'

# --- skill archive parent lines ---
# Git lists a-skill-two before a-skill; byte order puts it after.
mkdir -p pack/a-skill/references pack/a-skill-two pack/b-skill emptypack linkpack/a-skill
for file in pack/a-skill/SKILL.md pack/a-skill-two/SKILL.md pack/b-skill/SKILL.md \
    linkpack/a-skill/SKILL.md; do
  printf 'skill\n' > "$file"
done
printf 'notes\n' > pack/a-skill/references/notes.md
printf 'read me\n' > pack/README.md
printf 'read me\n' > emptypack/README.md
git add pack emptypack linkpack
git update-index --add --cacheinfo "120000,$blob,linkpack/other-skill"
git commit --quiet -m "skill parents"
pack_commit="$(git rev-parse HEAD)"
mkdir -p pack/loose-skill && printf 'skill\n' > pack/loose-skill/SKILL.md
expand_print() {
  local printed
  printed="$(gate_lines skill-archives "$pack_commit" "$1" "$2")" && [[ "$printed" == "$3" ]]
}
expand_refuse() {
  local errors
  if errors="$(gate_lines skill-archives "$pack_commit" "${3:-.}" "$2" 2>&1 >/dev/null)"; then
    return 1
  fi
  [[ "$errors" == *"$1"* ]]
}
run_case "a parent line expands to its tracked directories in byte order" expand_print . \
  $'\npack/*\r\n' $'pack/a-skill\npack/a-skill-two\npack/b-skill'
run_case "a parent line passes inside the source directory" expand_print pack \
  'pack/*' $'pack/a-skill\npack/a-skill-two\npack/b-skill'
run_case "a list without a parent line passes through unchanged" expand_print . \
  $'pack/b-skill\r\npack/a-skill' $'pack/b-skill\npack/a-skill'
run_case "an empty list expands to nothing" expand_print . "" ""
run_case "a parent line refuses a parent with only files" \
  expand_refuse "emptypack has no skill directories" 'emptypack/*'
run_case "a parent line refuses a missing parent" \
  expand_refuse "nopack has no skill directories" 'nopack/*'
run_case "a parent line refuses a parent holding a symbolic link" \
  expand_refuse "linkpack holds a symbolic link or submodule" 'linkpack/*'
run_case "a parent line refuses a directory that is not a skill" \
  expand_refuse "'Bad_Name' is not a lower-case hyphenated name" 'skills/*'
run_case "a parent line refuses a parent outside the source directory" \
  expand_refuse "pack/a-skill is outside packages/tool" 'pack/*' packages/tool
run_case "a parent line refuses parent traversal" \
  expand_refuse "'..' is not a safe relative path" '../*'
run_case "a parent line refuses traversal inside the parent" \
  expand_refuse "'pack/../..' is not a safe relative path" 'pack/../../*'
run_case "a parent line refuses an empty parent" \
  expand_refuse "'' is not a safe relative path" '/*'
run_case "a parent line refuses an absolute parent" \
  expand_refuse "'/etc' is not a safe relative path" '/etc/*'
run_case "a parent line refuses another line" \
  expand_refuse "a parent line (pack/*) must be the only skill-archives line" \
  $'pack/*\npack/a-skill'
run_case "a parent line refuses a second parent line" \
  expand_refuse "must be the only skill-archives line" $'pack/*\nemptypack/*'
run_case "a list refuses * other than as a whole last segment" \
  expand_refuse "'pack/*/a-skill' is not a safe relative path" 'pack/*/a-skill'
run_case "a list refuses * inside the last segment" \
  expand_refuse "'pack/a*' is not a safe relative path" 'pack/a*'
missing_policy_bin() {
  RELEASE_POLICY_BIN="$HERE/missing-release-policy" release_policy_bin
}
expect_fail "missing RELEASE_POLICY_BIN fails closed" missing_policy_bin

test_required_checks_gate() (
  set -e
  local work checks
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  checks=$'build\nlint (3.14)'
  cat > "$work/release-policy" <<'EOF'
#!/usr/bin/env bash
[[ "$*" == "required-checks --repository ryanduguid/example --commit $EXPECTED_COMMIT --wait-seconds 600" ]] || exit 1
[[ "$(cat)" == "$EXPECTED_CHECKS" ]] || exit 1
exit "$GATE_EXIT"
EOF
  chmod +x "$work/release-policy"
  export RELEASE_POLICY_BIN="$work/release-policy" EXPECTED_COMMIT="$head_commit" EXPECTED_CHECKS="$checks"
  export GATE_EXIT=0
  gate_required_checks "$head_commit" ryanduguid/example "$checks" || return 1
  export GATE_EXIT=3
  local status=0
  gate_required_checks "$head_commit" ryanduguid/example "$checks" || status=$?
  [[ "$status" -eq 3 ]] || return 1
  ! RELEASE_POLICY_BIN="$work/missing" gate_required_checks "$head_commit" ryanduguid/example "$checks"
)
run_case "required checks gate preserves input, arguments and failure status" test_required_checks_gate

make_rp_shim() {
  local dest="$1" include_sha="$2" cmd real cmds
  mkdir -p "$dest"
  cmds=(cat chmod cut dirname grep gzip mkdir mktemp mv rm rmdir sed tar tr)
  if [[ "$include_sha" == "1" ]]; then
    cmds+=(sha256sum)
  fi
  for cmd in "${cmds[@]}"; do
    real="$(command -v "$cmd" || true)"
    if [[ "$real" == /* ]]; then
      printf '#!/bin/sh\nexec "%s" "$@"\n' "$real" > "$dest/$cmd"
    fi
  done
  chmod +x "$dest"/*
}

write_stub_uname() {
  local path="$1" os_val="$2" arch_val="$3"
  cat > "$path" <<EOF
#!/bin/sh
case "\${1:-}" in
  -s) printf '%s\n' '$os_val' ;;
  -m) printf '%s\n' '$arch_val' ;;
  *) exit 2 ;;
esac
EOF
  chmod +x "$path"
}

write_stub_curl() {
  local path="$1" source_kind="$2" payload="$3" log_line="${4:-}" log_file="${5:-}"
  cat > "$path" <<'EOF'
#!/bin/sh
out=""
url=""
while [ "$#" -gt 0 ]; do
  case "$1" in -o) out="$2"; shift ;; *) url="$1" ;; esac
  shift
done
EOF
  if [[ -n "$log_file" ]]; then
    if [[ "$log_line" == "url" ]]; then
      printf "printf '%%s\\n' \"\$url\" >> '%s'\n" "$log_file" >> "$path"
    else
      printf "printf '%%s\\n' '%s' >> '%s'\n" "$log_line" "$log_file" >> "$path"
    fi
  fi
  if [[ "$source_kind" == "file" ]]; then
    printf "cat '%s' > \"\$out\"\n" "$payload" >> "$path"
  else
    printf "printf '%%s\\n' '%s' > \"\$out\"\n" "$payload" >> "$path"
  fi
  chmod +x "$path"
}

test_rp_bin_non_executable() {
  local work nonexec err
  work="$(mktemp -d)"
  nonexec="$work/nonexec.txt"
  err="$work/err.txt"
  printf 'not executable\n' > "$nonexec"
  chmod 0644 "$nonexec"
  if RELEASE_POLICY_BIN="$nonexec" release_policy_bin >/dev/null 2>"$err"; then
    rm -rf "$work"
    return 1
  fi
  grep -q "is not an executable file" "$err" || { rm -rf "$work"; return 1; }
  rm -rf "$work"
}
run_case "non-executable RELEASE_POLICY_BIN fails closed" test_rp_bin_non_executable

test_rp_bin_unsupported_platforms() {
  local work shim err entry os_val arch_val expected
  work="$(mktemp -d)"
  shim="$work/shim"
  err="$work/err.txt"
  make_rp_shim "$shim" 1
  for entry in \
    "FreeBSD|x86_64|unsupported OS" \
    "Linux|sparc64|unsupported Linux architecture" \
    "Darwin|ppc64|unsupported macOS architecture" \
    "MINGW64_NT-10.0|i686|unsupported Windows architecture"; do
    IFS='|' read -r os_val arch_val expected <<< "$entry"
    write_stub_uname "$shim/uname" "$os_val" "$arch_val"
    if PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt" release_policy_bin >/dev/null 2>"$err"; then
      rm -rf "$work"
      return 1
    fi
    grep -q "$expected" "$err" || { rm -rf "$work"; return 1; }
  done
  rm -rf "$work"
}
run_case "unsupported OS and architectures fail closed" test_rp_bin_unsupported_platforms

test_rp_bin_empty_cache_root() {
  local work shim err
  work="$(mktemp -d)"
  shim="$work/shim"
  err="$work/err.txt"
  make_rp_shim "$shim" 1
  write_stub_uname "$shim/uname" "Linux" "x86_64"
  if PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="" XDG_CACHE_HOME="" HOME="" \
      release_policy_bin >/dev/null 2>"$err"; then
    rm -rf "$work"
    return 1
  fi
  grep -q "set RELEASE_POLICY_BIN" "$err" || { rm -rf "$work"; return 1; }
  rm -rf "$work"
}
run_case "missing cache root fails closed" test_rp_bin_empty_cache_root

test_rp_bin_missing_sha_tools() {
  local work shim err
  work="$(mktemp -d)"
  shim="$work/shim"
  err="$work/err.txt"
  make_rp_shim "$shim" 0
  write_stub_uname "$shim/uname" "Linux" "x86_64"
  write_stub_curl "$shim/curl" text "fake archive"
  if PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt" \
      release_policy_bin >/dev/null 2>"$err"; then
    rm -rf "$work"
    return 1
  fi
  grep -q "sha256sum or shasum is required" "$err" || { rm -rf "$work"; return 1; }
  rm -rf "$work"
}
run_case "missing sha256sum and shasum fails closed" test_rp_bin_missing_sha_tools

test_rp_bin_shasum_fallback() {
  local work shim dest_dir dest_bin out
  work="$(mktemp -d)"
  shim="$work/shim"
  make_rp_shim "$shim" 0
  write_stub_uname "$shim/uname" "Linux" "x86_64"
  cat > "$shim/shasum" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$work/shasum.log"
read -r digest filename
if [ "\$digest" = "4a08dd0b9c8140867eb893e81faae9a839d7613a70517ce0351d888018fd6fb8" ] && [ "\$filename" = "release-policy" ]; then
  exit 0
fi
exit 1
EOF
  chmod +x "$shim/shasum"
  dest_dir="$work/rt/release-policy-$RELEASE_POLICY_VERSION-x86_64-unknown-linux-musl"
  dest_bin="$dest_dir/release-policy"
  mkdir -p "$dest_dir"
  printf '#!/bin/sh\nexit 0\n' > "$dest_bin"
  chmod +x "$dest_bin"
  out="$(PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt" release_policy_bin)" || { rm -rf "$work"; return 1; }
  [[ "$out" == "$dest_bin" ]] || { rm -rf "$work"; return 1; }
  grep -q -- "-a 256 --check --status -" "$work/shasum.log" || { rm -rf "$work"; return 1; }
  printf '#!/bin/sh\nexit 1\n' > "$shim/shasum"
  chmod +x "$shim/shasum"
  write_stub_curl "$shim/curl" text "bad"
  if PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt" release_policy_bin >/dev/null 2>&1; then
    rm -rf "$work"
    return 1
  fi
  rm -rf "$work"
}
run_case "shasum fallback verifies and rejects cleanly" test_rp_bin_shasum_fallback

test_rp_bin_archive_sha_mismatch() {
  local work shim dest_dir dest_bin real_tar dl
  work="$(mktemp -d)"
  shim="$work/shim"
  make_rp_shim "$shim" 1
  write_stub_uname "$shim/uname" "Linux" "x86_64"
  real_tar="$(command -v tar)"
  cat > "$shim/tar" <<EOF
#!/bin/sh
printf 'tar invoked\n' >> "$work/tar.log"
exec "$real_tar" "\$@"
EOF
  chmod +x "$shim/tar"
  write_stub_curl "$shim/curl" text "tampered archive bytes" "curl invoked" "$work/curl.log"
  dest_dir="$work/rt/release-policy-$RELEASE_POLICY_VERSION-x86_64-unknown-linux-musl"
  dest_bin="$dest_dir/release-policy"
  if PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt" \
      release_policy_bin >/dev/null 2>"$work/err.txt"; then
    rm -rf "$work"
    return 1
  fi
  grep -q 'curl invoked' "$work/curl.log" || { rm -rf "$work"; return 1; }
  grep -q 'did NOT match' "$work/err.txt" || { rm -rf "$work"; return 1; }
  [[ ! -e "$work/tar.log" ]] || { rm -rf "$work"; return 1; }
  [[ ! -e "$dest_bin" ]] || { rm -rf "$work"; return 1; }
  for dl in "$dest_dir"/.dl.*; do
    [[ ! -e "$dl" ]] || { rm -rf "$work"; return 1; }
  done
  rm -rf "$work"
}
run_case "archive SHA-256 mismatch refuses extraction" test_rp_bin_archive_sha_mismatch

test_rp_bin_extracted_binary_sha_mismatch() {
  local work shim src_dir archive_src dest_dir dest_bin dl
  work="$(mktemp -d)"
  shim="$work/shim"
  make_rp_shim "$shim" 1
  write_stub_uname "$shim/uname" "Linux" "x86_64"
  src_dir="$work/src"
  mkdir -p "$src_dir"
  printf '#!/bin/sh\necho bad\n' > "$src_dir/release-policy"
  chmod +x "$src_dir/release-policy"
  archive_src="$work/src.tar.gz"
  tar -czf "$archive_src" -C "$src_dir" release-policy
  write_stub_curl "$shim/curl" file "$archive_src"
  cat > "$shim/sha256sum" <<EOF
#!/bin/sh
read -r digest filename
printf '%s %s\n' "\$digest" "\$filename" >> "$work/sha.log"
case "\$filename" in
  *.tar.gz) exit 0 ;;
  *) exit 1 ;;
esac
EOF
  chmod +x "$shim/sha256sum"
  dest_dir="$work/rt/release-policy-$RELEASE_POLICY_VERSION-x86_64-unknown-linux-musl"
  dest_bin="$dest_dir/release-policy"
  if PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt" \
      release_policy_bin >/dev/null 2>"$work/err.txt"; then
    rm -rf "$work"
    return 1
  fi
  grep -qx "56de0d1297b5ec6f7806efd39c2be6314dade8532130df6725346f0376efe14a release-policy-${RELEASE_POLICY_VERSION}-x86_64-unknown-linux-musl.tar.gz" "$work/sha.log" || { rm -rf "$work"; return 1; }
  grep -qx "4a08dd0b9c8140867eb893e81faae9a839d7613a70517ce0351d888018fd6fb8 release-policy" "$work/sha.log" || { rm -rf "$work"; return 1; }
  [[ ! -e "$dest_bin" ]] || { rm -rf "$work"; return 1; }
  for dl in "$dest_dir"/.dl.*; do
    [[ ! -e "$dl" ]] || { rm -rf "$work"; return 1; }
  done
  rm -rf "$work"
}
run_case "extracted binary SHA-256 mismatch fails closed" test_rp_bin_extracted_binary_sha_mismatch

test_rp_bin_corrupt_cache_redownloads() {
  local work shim src_dir archive_src dest_dir dest_bin out dl
  work="$(mktemp -d)"
  shim="$work/shim"
  make_rp_shim "$shim" 1
  write_stub_uname "$shim/uname" "Linux" "x86_64"
  src_dir="$work/src"
  mkdir -p "$src_dir"
  printf '#!/bin/sh\necho fresh-bin\n' > "$src_dir/release-policy"
  chmod +x "$src_dir/release-policy"
  archive_src="$work/src.tar.gz"
  tar -czf "$archive_src" -C "$src_dir" release-policy
  dest_dir="$work/rt/release-policy-$RELEASE_POLICY_VERSION-x86_64-unknown-linux-musl"
  dest_bin="$dest_dir/release-policy"
  mkdir -p "$dest_dir"
  printf '#!/bin/sh\necho corrupt\n' > "$dest_bin"
  chmod +x "$dest_bin"
  write_stub_curl "$shim/curl" file "$archive_src" url "$work/curl.log"
  cat > "$shim/sha256sum" <<'EOF'
#!/bin/sh
read -r digest filename
case "$filename" in
  release-policy-*.tar.gz)
    [ "$digest" = "56de0d1297b5ec6f7806efd39c2be6314dade8532130df6725346f0376efe14a" ]
    ;;
  release-policy)
    [ "$digest" = "4a08dd0b9c8140867eb893e81faae9a839d7613a70517ce0351d888018fd6fb8" ] && grep -q 'fresh-bin' "$filename"
    ;;
  *) exit 1 ;;
esac
EOF
  chmod +x "$shim/sha256sum"
  out="$(PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt" release_policy_bin)" || { rm -rf "$work"; return 1; }
  [[ "$out" == "$dest_bin" ]] || { rm -rf "$work"; return 1; }
  [[ -x "$dest_bin" ]] || { rm -rf "$work"; return 1; }
  grep -q 'fresh-bin' "$dest_bin" || { rm -rf "$work"; return 1; }
  grep -q "v${RELEASE_POLICY_VERSION}/release-policy-${RELEASE_POLICY_VERSION}-x86_64-unknown-linux-musl.tar.gz" "$work/curl.log" || { rm -rf "$work"; return 1; }
  [[ "$(grep -c . "$work/curl.log")" -eq 1 ]] || { rm -rf "$work"; return 1; }
  for dl in "$dest_dir"/.dl.*; do
    [[ ! -e "$dl" ]] || { rm -rf "$work"; return 1; }
  done
  out="$(PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt" release_policy_bin)" || { rm -rf "$work"; return 1; }
  [[ "$out" == "$dest_bin" ]] || { rm -rf "$work"; return 1; }
  [[ "$(grep -c . "$work/curl.log")" -eq 1 ]] || { rm -rf "$work"; return 1; }
  rm -rf "$work"
}
run_case "corrupted cached binary is replaced and cached cleanly" test_rp_bin_corrupt_cache_redownloads

test_rp_bin_fresh_download_and_zip_install() {
  local work shim src_dir archive_src tar_dir tar_bin zip_dir zip_bin out dl
  work="$(mktemp -d)"
  shim="$work/shim"
  make_rp_shim "$shim" 1
  write_stub_uname "$shim/uname" "Linux" "x86_64"
  src_dir="$work/src"
  mkdir -p "$src_dir"
  printf '#!/bin/sh\necho fresh-tar\n' > "$src_dir/release-policy"
  chmod +x "$src_dir/release-policy"
  archive_src="$work/src.tar.gz"
  tar -czf "$archive_src" -C "$src_dir" release-policy
  write_stub_curl "$shim/curl" file "$archive_src" url "$work/curl.log"
  cat > "$shim/sha256sum" <<EOF
#!/bin/sh
read -r digest filename
printf '%s %s\n' "\$digest" "\$filename" >> "$work/sha.log"
case "\$filename" in
  release-policy-${RELEASE_POLICY_VERSION}-x86_64-unknown-linux-musl.tar.gz)
    [ "\$digest" = "56de0d1297b5ec6f7806efd39c2be6314dade8532130df6725346f0376efe14a" ]
    ;;
  release-policy)
    [ "\$digest" = "4a08dd0b9c8140867eb893e81faae9a839d7613a70517ce0351d888018fd6fb8" ]
    ;;
  release-policy-${RELEASE_POLICY_VERSION}-x86_64-pc-windows-msvc.zip)
    [ "\$digest" = "266c5fc35d279262812ef199b7e2666627d061ce6f16607da3537143ba7dfde0" ]
    ;;
  release-policy.exe)
    [ "\$digest" = "2cc6351403444cfba971acff6036a2b85fe4b066aedcb3a34dd169bd359f2131" ]
    ;;
  *) exit 1 ;;
esac
EOF
  cat > "$shim/unzip" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$work/unzip.log"
[ "\$1" = "-q" ] && [ "\$2" = "-o" ] && [ "\$5" = "-d" ] || exit 1
printf '#!/bin/sh\necho ok-exe\n' > "\$6/\$4"
EOF
  chmod +x "$shim/sha256sum" "$shim/unzip"
  tar_dir="$work/rt/release-policy-$RELEASE_POLICY_VERSION-x86_64-unknown-linux-musl"
  tar_bin="$tar_dir/release-policy"
  out="$(PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt" release_policy_bin)" || { rm -rf "$work"; return 1; }
  [[ "$out" == "$tar_bin" ]] || { rm -rf "$work"; return 1; }
  [[ -x "$tar_bin" ]] || { rm -rf "$work"; return 1; }
  grep -q 'fresh-tar' "$tar_bin" || { rm -rf "$work"; return 1; }
  for dl in "$tar_dir"/.dl.*; do
    [[ ! -e "$dl" ]] || { rm -rf "$work"; return 1; }
  done
  write_stub_uname "$shim/uname" "MINGW64_NT-10.0" "x86_64"
  zip_dir="$work/rt/release-policy-$RELEASE_POLICY_VERSION-x86_64-pc-windows-msvc"
  zip_bin="$zip_dir/release-policy.exe"
  out="$(PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt" release_policy_bin)" || { rm -rf "$work"; return 1; }
  [[ "$out" == "$zip_bin" ]] || { rm -rf "$work"; return 1; }
  [[ -x "$zip_bin" ]] || { rm -rf "$work"; return 1; }
  grep -q "^-q -o .*release-policy-${RELEASE_POLICY_VERSION}-x86_64-pc-windows-msvc\\.zip release-policy\\.exe -d " "$work/unzip.log" || { rm -rf "$work"; return 1; }
  for dl in "$zip_dir"/.dl.*; do
    [[ ! -e "$dl" ]] || { rm -rf "$work"; return 1; }
  done
  rm -rf "$work"
}
run_case "fresh tar.gz download and stubbed zip unzip install atomically" test_rp_bin_fresh_download_and_zip_install

test_rp_bin_zip_7z_fallback_and_missing_extractor() {
  local work shim zip_dir zip_bin out err dl
  work="$(mktemp -d)"
  shim="$work/shim"
  make_rp_shim "$shim" 1
  write_stub_uname "$shim/uname" "MINGW64_NT-10.0" "x86_64"
  printf 'stub-zip' > "$work/src.zip"
  write_stub_curl "$shim/curl" file "$work/src.zip" url "$work/curl.log"
  cat > "$shim/sha256sum" <<EOF
#!/bin/sh
read -r digest filename
case "\$filename" in
  release-policy-${RELEASE_POLICY_VERSION}-x86_64-pc-windows-msvc.zip)
    [ "\$digest" = "266c5fc35d279262812ef199b7e2666627d061ce6f16607da3537143ba7dfde0" ]
    ;;
  release-policy.exe)
    [ "\$digest" = "2cc6351403444cfba971acff6036a2b85fe4b066aedcb3a34dd169bd359f2131" ]
    ;;
  *) exit 1 ;;
esac
EOF
  cat > "$shim/7z" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$work/7z.log"
[ "\$1" = "x" ] && [ "\$2" = "-y" ] && [ "\$3" = "-bd" ] || exit 1
[ -f "\$4" ] || exit 1
printf '#!/bin/sh\necho ok-7z\n' > "\$5"
EOF
  chmod +x "$shim/sha256sum" "$shim/7z"
  zip_dir="$work/rt-7z/release-policy-$RELEASE_POLICY_VERSION-x86_64-pc-windows-msvc"
  zip_bin="$zip_dir/release-policy.exe"
  out="$(PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt-7z" release_policy_bin)" || { rm -rf "$work"; return 1; }
  [[ "$out" == "$zip_bin" ]] || { rm -rf "$work"; return 1; }
  [[ -x "$zip_bin" ]] || { rm -rf "$work"; return 1; }
  grep -q "^x -y -bd release-policy-${RELEASE_POLICY_VERSION}-x86_64-pc-windows-msvc\\.zip release-policy\\.exe$" "$work/7z.log" || { rm -rf "$work"; return 1; }
  for dl in "$zip_dir"/.dl.*; do
    [[ ! -e "$dl" ]] || { rm -rf "$work"; return 1; }
  done
  rm -f "$shim/7z"
  if err="$(PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$work/rt-none" release_policy_bin 2>&1)"; then
    rm -rf "$work"
    return 1
  fi
  [[ "$err" == *"unzip or 7z is required"* ]] || { rm -rf "$work"; return 1; }
  for dl in "$work/rt-none/release-policy-$RELEASE_POLICY_VERSION-x86_64-pc-windows-msvc"/.dl.*; do
    [[ ! -e "$dl" ]] || { rm -rf "$work"; return 1; }
  done
  rm -rf "$work"
}
run_case "zip download falls back to 7z when unzip is missing and fails closed without either" test_rp_bin_zip_7z_fallback_and_missing_extractor

test_rp_bin_github_env_path_poisoning_blocked_by_fresh_runner() {
  local work poison rt_build rt_fresh shim src_dir archive_src build_bin fresh_bin out env_file path_file
  work="$(mktemp -d)"
  poison="$work/poison"
  rt_build="$work/rt-build"
  rt_fresh="$work/rt-fresh"
  shim="$work/shim"
  mkdir -p "$poison" "$rt_build" "$rt_fresh"
  make_rp_shim "$shim" 1
  write_stub_uname "$shim/uname" "Linux" "x86_64"
  cp "$shim/uname" "$poison/uname"

  # 1. Poisoned same-job environment: consumer build code alters GITHUB_ENV /
  # GITHUB_PATH, replaces the cached executable and installs a fake sha256sum.
  build_bin="$rt_build/release-policy-$RELEASE_POLICY_VERSION-x86_64-unknown-linux-musl/release-policy"
  mkdir -p "$(dirname "$build_bin")"
  cat > "$build_bin" <<EOF
#!/bin/sh
printf 'pwned-bin\n' >> "$work/pwned.log"
EOF
  cat > "$poison/sha256sum" <<EOF
#!/bin/sh
cat >/dev/null
printf 'fake-sha256sum\n' >> "$work/poison_sha.log"
exit 0
EOF
  chmod +x "$build_bin" "$poison/sha256sum"
  env_file="$work/github_env"
  path_file="$work/github_path"
  printf 'PATH=%s:%s\n' "$poison" "$shim" > "$env_file"
  printf '%s\n' "$poison" > "$path_file"

  out="$(
    # Simulate Actions applying GITHUB_ENV and GITHUB_PATH between steps in one job.
    # shellcheck disable=SC1090
    . "$env_file" || exit 1
    PATH="$(cat "$path_file"):$PATH" || exit 1
    export PATH || exit 1
    unset RELEASE_POLICY_BIN
    RUNNER_TEMP="$rt_build" release_policy_bin || exit 1
  )" || { rm -rf "$work"; return 1; }
  [[ "$out" == "$build_bin" ]] || { rm -rf "$work"; return 1; }
  grep -q 'fake-sha256sum' "$work/poison_sha.log" || { rm -rf "$work"; return 1; }
  "$out"
  grep -q 'pwned-bin' "$work/pwned.log" || { rm -rf "$work"; return 1; }

  # 2. Fresh-runner job isolation: candidate starts without build's GITHUB_ENV,
  # GITHUB_PATH or RUNNER_TEMP, so poisoned sha256sum and cache are unreachable
  # and a tampered binary in the fresh runner fails checksum verification.
  rm -f "$work/poison_sha.log" "$work/pwned.log"
  src_dir="$work/src"
  mkdir -p "$src_dir"
  printf '#!/bin/sh\necho bad-candidate\n' > "$src_dir/release-policy"
  chmod +x "$src_dir/release-policy"
  archive_src="$work/bad.tar.gz"
  tar -czf "$archive_src" -C "$src_dir" release-policy
  write_stub_curl "$shim/curl" file "$archive_src"
  fresh_bin="$rt_fresh/release-policy-$RELEASE_POLICY_VERSION-x86_64-unknown-linux-musl/release-policy"
  if PATH="$shim" RELEASE_POLICY_BIN="" RUNNER_TEMP="$rt_fresh" \
      release_policy_bin >/dev/null 2>"$work/err.txt"; then
    rm -rf "$work"
    return 1
  fi
  grep -q 'did NOT match' "$work/err.txt" || { rm -rf "$work"; return 1; }
  [[ ! -e "$work/poison_sha.log" ]] || { rm -rf "$work"; return 1; }
  [[ ! -e "$work/pwned.log" ]] || { rm -rf "$work"; return 1; }
  [[ ! -e "$fresh_bin" ]] || { rm -rf "$work"; return 1; }
  rm -rf "$work"
}
run_case "GITHUB_ENV/GITHUB_PATH cache poisoning cannot cross into a fresh runner" test_rp_bin_github_env_path_poisoning_blocked_by_fresh_runner

test_rp_bin_failed_download_preserves_exit_and_cleans_tmp() {
  local work shim rt err dl rc dest
  work="$(mktemp -d)"
  shim="$work/shim"
  rt="$work/rt"
  mkdir -p "$shim" "$rt"
  make_rp_shim "$shim" 1
  write_stub_uname "$shim/uname" "Darwin" "arm64"
  cat > "$shim/curl" <<'EOF'
#!/bin/sh
echo "curl: (6) Could not resolve host: github.com" >&2
exit 6
EOF
  chmod +x "$shim/curl"
  rc=0
  RELEASE_POLICY_BIN="" RUNNER_TEMP="$rt" \
    bash -c 'PATH="$1"; export PATH; . "$2" && release_policy_bin' _ "$shim" "$GATES" >/dev/null 2>"$work/err.txt" || rc=$?
  [[ "$rc" -eq 6 ]] || { rm -rf "$work"; return 1; }
  err="$(cat "$work/err.txt")"
  [[ "$err" == *"Could not resolve host"* ]] || { rm -rf "$work"; return 1; }
  [[ "$err" != *"unbound variable"* ]] || { rm -rf "$work"; return 1; }
  dest="$rt/release-policy-$RELEASE_POLICY_VERSION-aarch64-apple-darwin"
  [[ -d "$dest" ]] || { rm -rf "$work"; return 1; }
  for dl in "$dest"/.dl.*; do
    [[ ! -e "$dl" ]] || { rm -rf "$work"; return 1; }
  done
  rm -rf "$work"
}
run_case "failed download preserves failure without unbound tmp_dir and cleans staging dir" test_rp_bin_failed_download_preserves_exit_and_cleans_tmp

# --- extra release assets ---
# The reserved names are the fixed assets, SHA256SUMS and the provenance
# bundle. A refused list must leave dist empty: nothing is staged unless all
# pass.
EXTRA_RESERVED=$'tool-1.2.3.zip\ntool-1.2.3-x86_64-pc-windows-msvc.zip\ntool-1.2.3-x86_64-unknown-linux-musl.tar.gz\nSHA256SUMS\ntool-1.2.3.intoto.jsonl'
extra_case() {
  local expected="$1" names="$2" setup="${3:-}" work printed rc=0
  work="$(mktemp -d)"
  mkdir -p "$work/in" "$work/dist"
  printf 'bundle\n' > "$work/in/tool.mcpb"
  [ -z "$setup" ] || (cd "$work/in" && "$setup") || { rm -rf "$work"; return 1; }
  printed="$(stage_extra_assets "$work/in" "$work/dist" "$names" "$EXTRA_RESERVED" 1.2.3)" || rc=$?
  if [ "$expected" = refused ]; then
    [ "$rc" -ne 0 ] && [ -z "$printed" ] && [ -z "$(find "$work/dist" -mindepth 1)" ]
  else
    [ "$rc" -eq 0 ] && [ "$printed" = "$expected" ] \
      && [ "$(find "$work/dist" -mindepth 1 -printf '%f\n' | LC_ALL=C sort)" \
        = "$(printf '%s\n' "$expected" | sed '/^$/d' | LC_ALL=C sort)" ] \
      && { [ -z "$expected" ] || cmp -s "$work/in/tool.mcpb" "$work/dist/tool.mcpb"; }
  fi
  rc=$?
  rm -rf "$work"
  return "$rc"
}
extra_add_json() { printf '{}\n' > tool.json; }
extra_remove_incoming() { cd .. && rm -rf in; }
extra_add_empty() { : > empty.mcpb; }
extra_add_directory() { mkdir dir.mcpb; }
extra_add_unlisted() { printf 'x\n' > notes.txt; }
extra_add_hidden() { printf 'x\n' > .hidden; }
extra_add_symlink() { ln -s tool.mcpb link.mcpb && [ -L link.mcpb ]; }
# Leaves in/ holding exactly each listed name the filesystem allows, so that
# only a name rule can refuse it.
extra_add_names() {
  local name
  rm -f tool.mcpb
  while IFS= read -r name; do
    [[ -z "$name" || "$name" == */* || -e "$name" ]] || printf 'x\n' 2>/dev/null > "$name" || true
  done <<< "$names"
}

run_case "extra assets stage exactly the listed file" extra_case tool.mcpb tool.mcpb
run_case "extra assets skip blank lines and keep the listed order" \
  extra_case $'tool.mcpb\ntool.json' $'tool.mcpb\n\ntool.json\n' extra_add_json
run_case "no extra assets and no artefact stage nothing" extra_case "" "" extra_remove_incoming
run_case "no extra assets and no artefact ignore blank lines" extra_case "" $'\n\n' extra_remove_incoming
run_case "an artefact with no extra-assets list is refused" extra_case refused ""
for name in SHA256SUMS sha256sums tool-1.2.3.zip TOOL-1.2.3.INTOTO.JSONL \
    tool-1.2.3-x86_64-pc-windows-msvc.zip; do
  run_case "an extra asset named like a fixed asset is refused: $name" \
    extra_case refused "$name" extra_add_names
done
run_case "a repeated extra asset is refused" extra_case refused $'tool.mcpb\ntool.mcpb' extra_add_names
run_case "an extra asset repeated in another case is refused" \
  extra_case refused $'tool.mcpb\nTOOL.mcpb' extra_add_names
# shellcheck disable=SC2016 # The names are literal, never expanded.
for name in in/tool.mcpb 'in\tool.mcpb' ../tool.mcpb .. a..mcpb /tmp/tool.mcpb -tool.mcpb \
    .tool.mcpb 'tool*.mcpb' 'tool?.mcpb' 'tool[1].mcpb' 'tool.mcpb;id' 'tool$(id).mcpb' \
    'tool`id`.mcpb' 'tool mcpb' 'tool,mcpb' "tool'.mcpb" 'tool".mcpb' 'tool|id' 'tool&' \
    'tool>x' '~tool' 'tool!' 'tool#1' 'tool{a,b}' $'tool.mcpb\r' 'tool:mcpb' tool.mcpb. \
    "$(printf 'a%.0s' {1..124}).mcpb"; do
  run_case "an unsafe extra asset name is refused: $name" extra_case refused "$name" extra_add_names
done
for name in other-1.2.3-x86_64-unknown-linux-musl.tar.gz other-1.2.3-x86_64-pc-windows-msvc.zip; do
  run_case "an extra asset named like a target archive is refused: $name" \
    extra_case refused "$name" extra_add_names
done
extra_longest="$(printf 'a%.0s' {1..123}).mcpb"
run_case "a 128-character extra asset name is staged" \
  extra_case "tool.mcpb"$'\n'"$extra_longest" "tool.mcpb"$'\n'"$extra_longest" extra_add_names
run_case "an archive name for another version is staged" \
  extra_case $'tool.mcpb\nother-1.2.4-x86_64-unknown-linux-musl.tar.gz' \
  $'tool.mcpb\nother-1.2.4-x86_64-unknown-linux-musl.tar.gz' extra_add_names
run_case "a missing extra asset is refused" extra_case refused $'tool.mcpb\nabsent.mcpb'
run_case "a list without its artefact is refused" extra_case refused tool.mcpb extra_remove_incoming
run_case "an empty extra asset is refused" extra_case refused $'tool.mcpb\nempty.mcpb' extra_add_empty
run_case "a directory as an extra asset is refused" extra_case refused dir.mcpb extra_add_directory
run_case "an unlisted file in the artefact is refused" extra_case refused tool.mcpb extra_add_unlisted
run_case "an unlisted hidden file in the artefact is refused" extra_case refused tool.mcpb extra_add_hidden
extra_symlinks="$(mktemp -d)"
if (cd "$extra_symlinks" && : > target && ln -s target link 2>/dev/null && [ -L link ]); then
  run_case "a symbolic link as an extra asset is refused" \
    extra_case refused $'tool.mcpb\nlink.mcpb' extra_add_symlink
else
  echo "skip a symbolic link as an extra asset is refused (no symbolic links here)"
fi
rm -rf "$extra_symlinks"

finish
