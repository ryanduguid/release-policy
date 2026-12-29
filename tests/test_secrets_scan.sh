#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

# Runs .github/actions/secrets-scan/scan.sh over a scratch repository of pull
# requests, pushes and scheduled runs, and fails unless every case ends as
# expected. Needs the betterleaks release install.sh pins on PATH, on Linux.
# usage: test_secrets_scan.sh [a caller's .gitleaks.toml]
# Without an argument the base's .gitleaks.toml only extends the shared rules.
#
# Every identifier is fabricated and assembled from fragments at runtime so no
# scan of this file reports it. The canary ABN fails the ABN checksum, and no
# caller may allowlist it.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
action="$HERE/../.github/actions/secrets-scan"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
if [ -n "${1:-}" ]; then
  cp "$1" "$scratch/caller.toml"
else
  printf '[extend]\npath = ".github/secrets-rules.toml"\n' > "$scratch/caller.toml"
fi
mkdir "$scratch/repo"
cd "$scratch/repo"

git init -q -b main .
git config user.name t
git config user.email t@example.invalid
git config commit.gpgsign false
git config advice.detachedHead false
git config core.autocrlf false
cp "$scratch/caller.toml" .gitleaks.toml
mkdir .github
cp "$action/rules.toml" .github/secrets-rules.toml
printf 'line 1\nline 2\nline 3\n' > notes.txt
printf 'top\nmid\nbottom\n' > h1.txt
git add -A
git commit -q -m base
base=$(git rev-parse HEAD)

canary_abn="$(printf '%s %s %s %s' 98 765 432 100)"
canary_abn_compact="${canary_abn// /}"
canary_tfn="$(printf '%s %s %s' 123 456 782)"
canary_tfn_compact="${canary_tfn// /}"
canary_acct="$(printf '%s%s' 4829 1736)"
canary_aws="AKIA$(printf 'QWERTYUIOP%s' ASDFGH)"
# Keys of the 3 rules betterleaks 2 dropped that only rules.toml still holds.
canary_dvc_client="dvc_client_$(printf 'Q7mX2pL9%s' vR4tKw8Zn3Bc)"
canary_dvc_mobile="dvc_mobile_$(printf 'Hs5Jd8Wq%s' 1Lp6Ty3Xv9Ng)"
canary_posthog="phc_$(printf 'aZ3kQ9mW2xR7tY5uP8%s' sD4fG6hJ1kL0zX-cV_bN3mQ7wE)"
# The first line of a PuTTY key file, which carries no PEM armour.
canary_ppk="PuTTY-User-Key-File-$(printf '%s' 3): ssh-ed25519"

commit_file() { # <file> <content> <message>
  printf '%s\n' "$2" > "$1"
  git add -A
  git commit -q -m "$3"
}

# A betterleaks ignore entry: the SHA-256 of the secret value, here the ABN.
canary_fingerprint="$(printf '%s' "$canary_abn" | sha256sum | cut -d' ' -f1)"

# Writes <file> as the caller's configuration with a top-level expression
# first, where TOML reads it as the file's own rather than [extend]'s.
with_expression() { # <file> <expression line>
  { printf '%s\n' "$2"; cat "$scratch/caller.toml"; } > "$1"
}

# A prefilter that skips <path regex>.
skip_path() { # <path regex>
  printf "prefilter = '''attributes[\"path\"] matches \"%s\"'''" "$1"
}

# (a) a commit holding a fabricated ABN reaches the branch through a merge.
git checkout -q -b side
commit_file supplier.txt "Supplier ABN: $canary_abn" 'side: supplier'
git checkout -q -b pr-a "$base"
commit_file pr.txt 'pr work' 'pr: work'
git merge -q --no-ff -m 'merge side' side
head_a=$(git rev-parse HEAD)

# (b) both sides edit line 2 and the merge's resolution adds a TFN.
git checkout -q -b other "$base"
printf 'line 1\nline 2 other\nline 3\n' > notes.txt
git commit -q -am 'other: edit'
git checkout -q -b pr-b "$base"
printf 'line 1\nline 2 pr\nline 3\n' > notes.txt
git commit -q -am 'pr-b: edit'
git merge -q --no-ff other > /dev/null 2>&1 || true
printf 'line 1\nline 2 both, TFN %s\nline 3\n' "$canary_tfn" > notes.txt
git commit -q -am 'merge other (resolved)'
head_b=$(git rev-parse HEAD)

# (c) a clean merge of main, which holds a finding of its own, into the branch.
git checkout -q main
commit_file ato.txt "Supplier ABN: $canary_abn" 'main: supplier'
git checkout -q -b pr-c "$base"
commit_file c.txt 'c' 'pr-c: work'
git merge -q --no-ff -m 'merge main' main
head_c=$(git rev-parse HEAD)

# (d) 31 commits; the 31st holds the ABN.
git checkout -q -b pr-d "$base"
for n in $(seq 1 30); do commit_file "d$n.txt" "d $n" "pr-d: $n"; done
clean_d=$(git rev-parse HEAD)
commit_file d31.txt "Supplier ABN: $canary_abn" 'pr-d: 31'
head_d=$(git rev-parse HEAD)

# (e) a merge of three parents that itself adds the ABN.
git checkout -q -b e1 "$base"
commit_file e1.txt 'e1' 'e1'
git checkout -q -b e2 "$base"
commit_file e2.txt 'e2' 'e2'
git checkout -q -b pr-e "$base"
commit_file e.txt 'e' 'pr-e: work'
git merge -q --no-ff --no-commit e1 e2
printf 'Supplier ABN: %s\n' "$canary_abn" > octopus.txt
git add -A
git commit -q -m 'merge e1 and e2, adding a file'
head_e=$(git rev-parse HEAD)

# (h) the branch adds the ABN in a commit; a later conflict on the same line is
# resolved by keeping that line unchanged.
git checkout -q -b other-h "$base"
printf 'top\nmid other\nbottom\n' > h1.txt
git commit -q -am 'other-h: edit'
git checkout -q -b pr-h "$base"
printf 'top\nSupplier ABN: %s\nbottom\n' "$canary_abn" > h1.txt
git commit -q -am 'pr-h: supplier'
git merge -q --no-ff other-h > /dev/null 2>&1 || true
printf 'top\nSupplier ABN: %s\nbottom\n' "$canary_abn" > h1.txt
git commit -q -am 'merge other-h (kept ours)'
head_h=$(git rev-parse HEAD)

# Whose .gitleaks.toml, .gitleaksignore, inline allow comments and
# .gitattributes the gate honours. The base has no .gitleaksignore.
# (i) the pull request adds the ABN and allowlists its file in .gitleaks.toml.
git checkout -q -b pr-i "$base"
printf 'Supplier ABN: %s\n' "$canary_abn" > pr-i.txt
with_expression .gitleaks.toml "$(skip_path '^pr-i[.]txt$')"
git add -A
git commit -q -m 'pr-i: supplier, allowlisted in .gitleaks.toml'
head_i=$(git rev-parse HEAD)

# (j) the pull request adds the ABN, then its fingerprint in .gitleaksignore.
git checkout -q -b pr-j "$base"
commit_file pr-j.txt "Supplier ABN: $canary_abn" 'pr-j: supplier'
commit_file .gitleaksignore "$canary_fingerprint" 'pr-j: ignore it'
head_j=$(git rev-parse HEAD)

# (k) the pull request adds the ABN with an inline gitleaks:allow comment.
git checkout -q -b pr-k "$base"
commit_file pr-k.txt "Supplier ABN: $canary_abn # gitleaks:allow" 'pr-k: supplier, inline allow'
head_k=$(git rev-parse HEAD)

# (l) a base without .gitleaksignore and a clean pull request.
git checkout -q -b pr-l "$base"
commit_file pr-l.txt 'nothing to find' 'pr-l: work'
head_l=$(git rev-parse HEAD)

# (m) the pull request adds the ABN; its fingerprint reached the base first, in
# its own commit, and the branch then merged the base.
git checkout -q -b pr-m "$base"
commit_file pr-m.txt "Supplier ABN: $canary_abn" 'pr-m: supplier'
git checkout -q -b base-m "$base"
commit_file .gitleaksignore "$canary_fingerprint" 'base-m: ignore pr-m'
base_m=$(git rev-parse HEAD)
git checkout -q pr-m
git merge -q --no-ff -m 'merge base-m' base-m
head_m=$(git rev-parse HEAD)

# (n) a base without .gitleaks.toml; the pull request adds one, the mirror and
# a clean file.
git checkout -q --orphan base-n
git rm -q -r --cached . > /dev/null
git clean -q -fdx
commit_file readme.txt 'no config here' 'base-n: no configuration'
base_n=$(git rev-parse HEAD)
git checkout -q -b pr-n
cp "$scratch/caller.toml" .gitleaks.toml
mkdir .github
cp "$action/rules.toml" .github/secrets-rules.toml
git add -A
git commit -q -m 'pr-n: configuration'
head_n=$(git rev-parse HEAD)

# (o) the pull request edits .gitleaks.toml and adds nothing to find.
git checkout -q -b pr-o "$base"
printf '\n# A comment the pull request adds.\n' >> .gitleaks.toml
commit_file pr-o.txt 'nothing to find' 'pr-o: comment in the config'
head_o=$(git rev-parse HEAD)

# (p) an allowlist already in the base's .gitleaks.toml covers the ABN the pull
# request adds.
git checkout -q -b base-p "$base"
with_expression .gitleaks.toml "$(skip_path '^pr-p[.]txt$')"
git add -A
git commit -q -m 'base-p: allowlist pr-p.txt'
base_p=$(git rev-parse HEAD)
git checkout -q -b pr-p
commit_file pr-p.txt "Supplier ABN: $canary_abn" 'pr-p: supplier'
head_p=$(git rev-parse HEAD)

# (q) the pull request adds a .gitattributes that marks every file -diff, so a
# git log run in its checkout shows no text, and the ABN.
git checkout -q -b pr-q "$base"
printf '%s\n' '* -diff' > .gitattributes
commit_file pr-q.txt "Supplier ABN: $canary_abn" 'pr-q: supplier, diff turned off'
head_q=$(git rev-parse HEAD)

# (s) the branch adds the ABN with an inline betterleaks:allow comment.
git checkout -q -b pr-s "$base"
commit_file pr-s.txt "Supplier ABN: $canary_abn # betterleaks:allow" 'pr-s: supplier, inline allow'
head_s=$(git rev-parse HEAD)

# (t) the branch adds the ABN, then its fingerprint in .betterleaksignore.
git checkout -q -b pr-t "$base"
commit_file pr-t.txt "Supplier ABN: $canary_abn" 'pr-t: supplier'
commit_file .betterleaksignore "$canary_fingerprint" 'pr-t: ignore it'
head_t=$(git rev-parse HEAD)

# (u) the branch adds the ABN and a .betterleaks.toml that allowlists its file.
git checkout -q -b pr-u "$base"
printf 'Supplier ABN: %s\n' "$canary_abn" > pr-u.txt
with_expression .betterleaks.toml "$(skip_path '^pr-u[.]txt$')"
git add -A
git commit -q -m 'pr-u: supplier, allowlisted in .betterleaks.toml'
head_u=$(git rev-parse HEAD)

# The shared rules. (v) the pull request empties its mirror of them and adds
# the ABN: the scan runs the action's copy, and the mirror must equal it.
git checkout -q -b pr-v "$base"
printf '[extend]\nuseDefault = true\n' > .github/secrets-rules.toml
commit_file pr-v.txt "Supplier ABN: $canary_abn" 'pr-v: supplier, mirror emptied'
head_v=$(git rev-parse HEAD)

# (w) the pull request edits only a comment in its mirror.
git checkout -q -b pr-w "$base"
printf '\n# A comment the pull request adds.\n' >> .github/secrets-rules.toml
git commit -q -am 'pr-w: comment in the mirror'
head_w=$(git rev-parse HEAD)

# (x) the pull request's .gitleaks.toml stops extending the shared rules.
git checkout -q -b pr-x "$base"
printf '[extend]\nuseDefault = true\n' > .gitleaks.toml
git commit -q -am 'pr-x: default rules only'
head_x=$(git rev-parse HEAD)

# (y) the base's .gitleaks.toml does not extend the shared rules.
git checkout -q -b base-y "$base"
printf '[extend]\nuseDefault = true\n' > .gitleaks.toml
git commit -q -am 'base-y: default rules only'
base_y=$(git rev-parse HEAD)
git checkout -q -b pr-y
git checkout -q "$base" -- .gitleaks.toml
commit_file pr-y.txt 'nothing to find' 'pr-y: extend the shared rules again'
head_y=$(git rev-parse HEAD)

# (z) the pull request's .gitleaks.toml drops every ABN finding, the canary's
# included, by rule ID rather than by value.
git checkout -q -b pr-z "$base"
with_expression .gitleaks.toml "filter = 'finding.rule_id == \"au-business-number\"'"
git commit -q -am 'pr-z: allowlist the canary'
head_z=$(git rev-parse HEAD)

# A file Git takes for binary: one NUL byte after the ABN.
git checkout -q -b pr-nul "$base"
printf 'Supplier ABN: %s\n\0\n' "$canary_abn" > pr-nul.txt
git add -A
git commit -q -m 'pr-nul: supplier, then a NUL byte'
head_nul=$(git rev-parse HEAD)

# A lone AWS access key ID, assembled here so no scan of this file reports it.
# betterleaks' default rule wants a secret key beside it; rules.toml clears
# that, so the key alone is a finding.
git checkout -q -b pr-aws "$base"
commit_file pr-aws.txt "aws_access_key_id = $canary_aws" 'pr-aws: a key ID alone'
head_aws=$(git rev-parse HEAD)

# One key of each rule rules.toml copies back from betterleaks 1.10.1 for
# DevCycle and PostHog, each alone in its pull request.
git checkout -q -b pr-dvc-client "$base"
commit_file pr-dvc.txt "DVC_CLIENT_KEY=$canary_dvc_client" 'pr-dvc-client: a client SDK key'
head_dvc_client=$(git rev-parse HEAD)
git checkout -q -b pr-dvc-mobile "$base"
commit_file pr-dvc.txt "DVC_MOBILE_KEY=$canary_dvc_mobile" 'pr-dvc-mobile: a mobile SDK key'
head_dvc_mobile=$(git rev-parse HEAD)
git checkout -q -b pr-posthog "$base"
commit_file pr-posthog.txt "POSTHOG_KEY=$canary_posthog" 'pr-posthog: a project API key'
head_posthog=$(git rev-parse HEAD)
git checkout -q -b pr-ppk "$base"
commit_file id.ppk "$(printf '%s\n' "$canary_ppk" 'Encryption: none')" 'pr-ppk: a PuTTY key file'
head_ppk=$(git rev-parse HEAD)
# Expanded Australian client-identifier rules: camelCase/snake_case TFN field,
# CSV TFN header row, dotted A.B.N., abbreviated Acct no and dot-boundary negatives.
git checkout -q -b pr-tfn-camel "$base"
commit_file client.json "{\"clientTfn\": \"$canary_tfn\"}" 'pr-tfn-camel: camelCase TFN field'
head_tfn_camel=$(git rev-parse HEAD)
git checkout -q -b pr-tfn-snake-no "$base"
commit_file client.py "my_clientTfnNo = '$canary_tfn'" 'pr-tfn-snake-no: underscore-prefixed TfnNo field'
head_tfn_snake_no=$(git rev-parse HEAD)
git checkout -q -b pr-tfn-csv "$base"
commit_file clients.csv "$(printf 'Name,TFN\nAlex,%s' "$canary_tfn")" 'pr-tfn-csv: CSV TFN header row'
head_tfn_csv=$(git rev-parse HEAD)
git checkout -q -b pr-abn-dotted "$base"
commit_file supplier.txt "Supplier A.B.N. $canary_abn" 'pr-abn-dotted: dotted A.B.N.'
head_abn_dotted=$(git rev-parse HEAD)
git checkout -q -b pr-acct-no "$base"
commit_file bank.txt "Acct. no. $canary_acct" 'pr-acct-no: abbreviated Acct no'
head_acct_no=$(git rev-parse HEAD)
git checkout -q -b pr-dot-boundary-clean "$base"
commit_file notes.txt "A.B.N.x $canary_abn and Tax file no.x $canary_tfn" 'pr-dot-boundary-clean: dot followed by letter does not false-positive'
head_dot_clean=$(git rev-parse HEAD)

# Default-allowlisted paths (lockfiles, PDFs, images): the second pass runs
# identifier-rules.toml without betterleaks' default path allowlist.
git checkout -q -b pr-abn-bun-lock "$base"
commit_file bun.lock "Supplier ABN: $canary_abn" 'pr-abn-bun-lock: ABN in bun.lock'
head_abn_bun_lock=$(git rev-parse HEAD)
git checkout -q -b pr-ppk-bun-lock "$base"
commit_file bun.lock "$canary_ppk" 'pr-ppk-bun-lock: PuTTY key in bun.lock'
head_ppk_bun_lock=$(git rev-parse HEAD)
git checkout -q -b pr-abn-go-sum "$base"
commit_file go.sum "Supplier ABN: $canary_abn" 'pr-abn-go-sum: ABN in go.sum'
head_abn_go_sum=$(git rev-parse HEAD)
git checkout -q -b pr-abn-pdf "$base"
printf '%%PDF-1.7\nSupplier ABN: %s\n\0\n' "$canary_abn" > doc.pdf
git add -A
git commit -q -m 'pr-abn-pdf: ABN in PDF bytes'
head_abn_pdf=$(git rev-parse HEAD)
git checkout -q -b pr-abn-png "$base"
printf '\x89PNG\r\n\x1a\n\0Supplier ABN: %s\n' "$canary_abn" > img.png
git add -A
git commit -q -m 'pr-abn-png: ABN in PNG bytes'
head_abn_png=$(git rev-parse HEAD)
git checkout -q -b pr-abn-bun-lock-allow "$base"
printf 'Supplier ABN: %s\n' "$canary_abn" > bun.lock
with_expression .gitleaks.toml "$(skip_path '^bun[.]lock$')"
git add -A
git commit -q -m 'pr-abn-bun-lock-allow: PR tries to allowlist bun.lock'
head_abn_bun_lock_allow=$(git rev-parse HEAD)
git checkout -q -b pr-clean-lockfiles "$base"
printf '{"lockfileVersion": 1, "packages": {"foo": ["foo@1.0.0", "", {}, "sha512-abc12345678901234567890=="]}}\n' > bun.lock
printf 'example.com/mod v1.0.0 h1:abc12345678901234567890=\n' > go.sum
git add -A
git commit -q -m 'pr-clean-lockfiles: ordinary lockfile hashes'
head_clean_lockfiles=$(git rev-parse HEAD)
git checkout -q -b base-bun-ignore "$base"
commit_file .gitleaksignore "$canary_fingerprint" 'base-bun-ignore: ignore fabricated ABN'
base_bun_ignore=$(git rev-parse HEAD)
git checkout -q -b pr-abn-bun-lock-ignored
commit_file bun.lock "Supplier ABN: $canary_abn" 'pr-abn-bun-lock-ignored: base fingerprint applies'
head_abn_bun_lock_ignored=$(git rev-parse HEAD)
git checkout -q -b base-gosum-prefilter "$base"
with_expression .gitleaks.toml "$(skip_path '^go[.]sum$')"
git add -A
git commit -q -m 'base-gosum-prefilter: base prefilters go.sum'
base_gosum_prefilter=$(git rev-parse HEAD)
git checkout -q -b pr-abn-go-sum-prefiltered
commit_file go.sum "Supplier ABN: $canary_abn" 'pr-abn-go-sum-prefiltered: base prefilter applies'
head_abn_go_sum_prefiltered=$(git rev-parse HEAD)
# Non-canonical [extend] forms that betterleaks 2.0.3 accepts must work with the
# identifier-rules rewriter, while [extend] with extra keys must fail closed.
git checkout -q -b pr-extend-comment "$base"
printf '[extend] # inline comment\npath = "./.github/secrets-rules.toml"\n\n[[rules]]\nid = "dummy-multiline"\ndescription = """\npath = ".github/secrets-rules.toml"\n"""\nregex = "NOMATCH_[X]YZ_123"\n' > .gitleaks.toml
git add -A
git commit -q -m 'pr-extend-comment: commented extend, ./ prefix, multiline string'
head_extend_comment=$(git rev-parse HEAD)
git checkout -q -b pr-extend-dotted "$base"
printf 'extend.path = ".github/secrets-rules.toml"\n' > .gitleaks.toml
git add -A
git commit -q -m 'pr-extend-dotted: dotted extend.path'
head_extend_dotted=$(git rev-parse HEAD)
git checkout -q -b pr-extend-inline "$base"
printf 'extend = { path = ".github/secrets-rules.toml" }\n' > .gitleaks.toml
git add -A
git commit -q -m 'pr-extend-inline: inline extend table'
head_extend_inline=$(git rev-parse HEAD)
git checkout -q -b pr-extend-quoted "$base"
printf '["extend"]\n"path" = ".github/secrets-rules.toml"\n' > .gitleaks.toml
git add -A
git commit -q -m 'pr-extend-quoted: quoted extend and path keys'
head_extend_quoted=$(git rev-parse HEAD)
git checkout -q -b pr-extend-extra "$base"
printf '[extend]\npath = ".github/secrets-rules.toml"\nuseDefault = true\n' > .gitleaks.toml
git add -A
git commit -q -m 'pr-extend-extra: extra key under extend'
head_extend_extra=$(git rev-parse HEAD)

# The merge commit GitHub builds for pr-l once the base has moved to base-p,
# whose .gitleaks.toml the pull request's own head does not hold.
git checkout -q -b merge-l "$base_p"
git merge -q --no-ff -m 'merge pr-l' pr-l
merge_l=$(git rev-parse HEAD)

# (r) and (r2) put a git first on PATH that fails one subcommand: (r) the git
# log that writes the patches betterleaks reads, (r2) the ls-tree that looks
# for the commit's .gitleaksignore.
real_git=$(command -v git)
fake_git() { # <folder> <subcommand>
  mkdir "$1"
  cat > "$1/git" <<EOF
#!/usr/bin/env bash
for a in "\$@"; do [ "\$a" = $2 ] && { echo 'injected: git $2 failed' >&2; exit 1; }; done
exec "$real_git" "\$@"
EOF
  chmod +x "$1/git"
}
fakebin="$scratch/fakebin"
fake_git "$fakebin" log
fakebin_tree="$scratch/fakebin-tree"
fake_git "$fakebin_tree" ls-tree

# Each case runs with the head checked out, as actions/checkout leaves a pull
# request, so a scan that read the work tree would read the head's files.
# The event scan's configuration comes from the head unless CONFIG names the
# merge commit.
# <expect> is leak (fails with a finding), clean-fail (fails with no finding)
# or pass.
has_unredacted_canary() { # <output file>
  local scrubbed="$scratch/scrubbed.bin"
  LC_ALL=C sed "s/no allowlist for the fabricated ABN ${canary_abn}\.//g" "$1" > "$scrubbed"
  grep -aFq \
    -e "$canary_abn" -e "$canary_abn_compact" \
    -e "$canary_tfn" -e "$canary_tfn_compact" -e "$canary_acct" \
    -e "$canary_aws" -e "$canary_dvc_client" -e "$canary_dvc_mobile" \
    -e "$canary_posthog" -e "$canary_ppk" "$scrubbed"
}

mismatches=0
run() { # <label> <base> <head> <expect> [event] [path prefix]
  local code tmp findings verdict matched=0 out="$scratch/out-$1.txt"
  git checkout -q -f --detach "$3" 2> /dev/null || true
  tmp=$(mktemp -d)
  set +e
  PATH="${6:+$6:}$PATH" EVENT_NAME=${5:-pull_request} BASE_SHA=$2 HEAD_SHA=$3 CONFIG_SHA=${CONFIG:-$3} \
    RUNNER_TEMP=$tmp bash "$action/scan.sh" > "$out" 2>&1
  code=$?
  set -e
  rm -rf "$tmp"
  findings=$(grep -c 'git\.sha \.' "$out" || true)
  local unredacted=0
  case "$4" in
    leak) [ "$code" -ne 0 ] && [ "$findings" -gt 0 ] && matched=1 ;;
    clean-fail) [ "$code" -ne 0 ] && [ "$findings" -eq 0 ] && matched=1 ;;
    pass) [ "$code" -eq 0 ] && matched=1 ;;
  esac
  # Check every outcome (leak, clean-fail, pass) for formatted and normalised
  # canary values, removing only scan.sh's exact fixed guidance substring and
  # using binary-safe matching without SIGPIPE under pipefail.
  if has_unredacted_canary "$out"; then
    unredacted=1
  fi
  if [ "$unredacted" -eq 1 ]; then
    verdict="MISMATCH(unredacted canary)"
    mismatches=$((mismatches + 1))
  elif [ "$matched" -eq 1 ]; then
    verdict="ok($4)"
  else
    verdict="MISMATCH(expected $4)"
    mismatches=$((mismatches + 1))
  fi
  printf '%-38s exit=%s findings=%s %s %s\n' "$1" "$code" "$findings" "$verdict" \
    "$(sed 's/\x1b\[[0-9;]*m//g' "$out" | grep -E '^::error::|fatal' | cut -c1-110 | tr '\n' '|' || true)"
}

echo "git $(git --version | awk '{print $3}'), betterleaks $(betterleaks version)"
# Confirm identifier-rules.toml matches the 7 custom rules in rules.toml
# verbatim (no drift between the full and allowlist-free configs).
if ! python3 - "$action/rules.toml" "$action/identifier-rules.toml" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    full = tomllib.load(f)
with open(sys.argv[2], "rb") as f:
    ident = tomllib.load(f)
assert set(ident) == {"minVersion", "rules"}, f"unexpected top-level keys: {sorted(ident)}"
assert ident["minVersion"] == full["minVersion"], "minVersion drifted from rules.toml"
full_ids = [r["id"] for r in full["rules"]]
assert len(full_ids) == len(set(full_ids)), "duplicate rule id in rules.toml"
by_id = {r["id"]: r for r in full["rules"]}
expected_ids = {r["id"] for r in full["rules"] if set(r.get("tags", ())) & {"client-data", "key"}}
ident_ids = [r["id"] for r in ident["rules"]]
assert len(ident_ids) == len(set(ident_ids)), "duplicate rule id in identifier-rules.toml"
assert set(ident_ids) == expected_ids, f"unexpected rule ids: {sorted(ident_ids)} != {sorted(expected_ids)}"
for r in ident["rules"]:
    assert by_id.get(r["id"]) == r, f"rule drifted from rules.toml: {r['id']}"
PY
then
  echo "FAIL: identifier-rules.toml drifted from rules.toml" >&2
  exit 1
fi
# Verify the redaction check catches an early canary followed by NUL bytes and
# >1 MiB of output without failing from SIGPIPE under pipefail.
probe="$scratch/sigpipe-probe.bin"
{ printf 'early leak %s\n\0\n' "$canary_aws"; dd if=/dev/zero bs=65536 count=20 2>/dev/null | tr '\0' 'x'; } > "$probe"
if ! has_unredacted_canary "$probe"; then
  echo "FAIL: has_unredacted_canary missed early canary with >1 MiB tail" >&2
  exit 1
fi
run a-merged-in-commit "$base" "$head_a" leak
run b-merge-resolution "$base" "$head_b" leak
# With the base main had when the branch was cut, main's own commit is in range;
# with main's tip as the base, only the branch's commits and the merge are.
run c-clean-merge-stale-base "$base" "$head_c" leak
run c-clean-merge-fresh-base "$(git rev-parse main)" "$head_c" pass
run d-31-commits "$base" "$head_d" leak
# An inherited BETTERLEAKS_IGNORE_FILE naming the ABN's fingerprint, and the
# other variables betterleaks reads, change nothing.
printf '%s\n' "$canary_fingerprint" > "$scratch/env-ignore"
BETTERLEAKS_IGNORE_FILE="$scratch/env-ignore" BETTERLEAKS_CONFIG_TOML='[extend]' \
  BETTERLEAKS_FINGERPRINT_HMAC_KEY=k BETTERLEAKS_VALIDATE=true BETTERLEAKS_ANALYZE=true \
  run d-inherited-betterleaks-env "$base" "$head_d" leak
run e-three-parent-merge "$base" "$head_e" clean-fail
run f-same-sha "$head_a" "$head_a" clean-fail
run f-head-behind-base "$head_a" "$base" clean-fail
run g-unknown-base 0123456789012345678901234567890123456789 "$head_a" clean-fail
run g-empty-sha '' "$head_a" clean-fail
run h-kept-line-no-ignore "$base" "$head_h" leak
# The fingerprint sits only in the work tree, as if the pull request had
# added it.
git checkout -q -f --detach "$head_h"
printf '%s\n' "$canary_fingerprint" > .gitleaksignore
run h-kept-line-fingerprint-ignored "$base" "$head_h" leak
rm -f .gitleaksignore
run i-pr-toml-allowlists-its-abn "$base" "$head_i" leak
run j-pr-ignore-fingerprints-abn "$base" "$head_j" leak
run k-pr-inline-gitleaks-allow "$base" "$head_k" leak
run l-base-no-ignore-clean-pr "$base" "$head_l" pass
run m-base-ignore-fingerprints-pr "$base_m" "$head_m" pass
run n-base-no-toml "$base_n" "$head_n" clean-fail
run o-pr-edits-toml-clean "$base" "$head_o" pass
run p-base-toml-allowlists-pr "$base_p" "$head_p" pass
run q-pr-gitattributes-no-diff "$base" "$head_q" leak
run r-injected-scan-git-failure "$base" "$head_l" clean-fail pull_request "$fakebin"
run r2-injected-ls-tree-failure "$base" "$head_l" clean-fail pull_request "$fakebin_tree"
run s-pr-inline-betterleaks-allow "$base" "$head_s" leak
run t-pr-betterleaksignore-fingerprint "$base" "$head_t" leak
run u-pr-betterleaks-toml-allowlists "$base" "$head_u" leak
run v-pr-empties-mirror "$base" "$head_v" leak
run w-pr-mirror-differs "$base" "$head_w" clean-fail
run x-pr-toml-drops-shared-rules "$base" "$head_x" clean-fail
run y-base-toml-lacks-shared-rules "$base_y" "$head_y" clean-fail
run z-pr-toml-allowlists-canary "$base" "$head_z" clean-fail
run nul-byte-after-abn "$base" "$head_nul" leak
run lone-aws-key-id "$base" "$head_aws" leak
run devcycle-client-sdk-key "$base" "$head_dvc_client" leak
run devcycle-mobile-sdk-key "$base" "$head_dvc_mobile" leak
run posthog-project-api-key "$base" "$head_posthog" leak
run putty-private-key "$base" "$head_ppk" leak
run au-tfn-camel-field "$base" "$head_tfn_camel" leak
run au-tfn-snake-no "$base" "$head_tfn_snake_no" leak
run au-tfn-csv-header "$base" "$head_tfn_csv" leak
run au-abn-dotted "$base" "$head_abn_dotted" leak
run au-acct-no-abbrev "$base" "$head_acct_no" leak
run au-dot-boundary-clean "$base" "$head_dot_clean" pass
run au-abn-bun-lock "$base" "$head_abn_bun_lock" leak
run putty-bun-lock "$base" "$head_ppk_bun_lock" leak
run au-abn-go-sum "$base" "$head_abn_go_sum" leak
run au-abn-pdf "$base" "$head_abn_pdf" leak
run au-abn-png "$base" "$head_abn_png" leak
run au-abn-bun-lock-pr-allowlist "$base" "$head_abn_bun_lock_allow" leak
run au-clean-lockfiles "$base" "$head_clean_lockfiles" pass
run au-abn-bun-lock-base-ignore "$base_bun_ignore" "$head_abn_bun_lock_ignored" pass
run au-abn-go-sum-base-prefilter "$base_gosum_prefilter" "$head_abn_go_sum_prefiltered" pass
run extend-comment-and-multiline "$base" "$head_extend_comment" pass
run extend-dotted "$base" "$head_extend_dotted" pass
run extend-inline "$base" "$head_extend_inline" pass
run extend-quoted "$base" "$head_extend_quoted" pass
run extend-extra-key-rejected "$base" "$head_extend_extra" clean-fail
CONFIG=$merge_l run merge-commit-config "$base_p" "$head_l" pass
run push-adds-abn "$clean_d" "$head_d" leak push
run push-nul-byte-after-abn "$base" "$head_nul" leak push
run push-clean "$base" "$clean_d" pass push
run push-three-parent-merge "$base" "$head_e" clean-fail push
run push-mirror-differs "$base" "$head_w" clean-fail push
run schedule-full-history '' "$head_l" leak schedule
run dispatch-full-history '' "$head_l" leak workflow_dispatch
run target-event-gate "$base" "$head_i" leak pull_request_target
run target-event-clean "$base" "$head_l" pass pull_request_target
run unsupported-event "$base" "$head_l" clean-fail issue_comment
echo "mismatches=$mismatches"
[ "$mismatches" -eq 0 ]
