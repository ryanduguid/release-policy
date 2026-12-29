# Secrets scan

The composite action `.github/actions/secrets-scan` is the whole body of a repository's
secrets job. It checks out the full history, installs a pinned
[betterleaks](https://github.com/betterleaks/betterleaks) release and scans commits for
credentials and for client identifiers: a tax file number, ABN, bank detail or Medicare
number beside its label.

## What a caller commits

1. A job whose only step is the action, pinned to the commit of a release tag here:

   ```yaml
   on:
     workflow_dispatch:
     pull_request_target:
     schedule:
       - cron: "29 5 * * 2"
     push:
       branches:
         - main

   permissions:
     contents: read

   jobs:
     secrets:
       name: secrets
       timeout-minutes: 10
       runs-on: ubuntu-latest
       steps:
         - uses: ryanduguid/release-policy/.github/actions/secrets-scan@<commit> # vX.Y.Z
   ```

   The action takes no inputs and needs a Linux x64 runner. It supports the 4 events
   above and `pull_request`, and fails on any other. Use `pull_request_target`, so a pull
   request cannot remove its own gate, unless the repository is private; Limits explains
   both.

2. `.github/secrets-rules.toml`, a byte-for-byte copy of
   [`rules.toml`](../.github/actions/secrets-scan/rules.toml) at the pinned commit.

3. `.gitleaks.toml`, in betterleaks 2 syntax, which extends that copy and holds only
   the repository's own exceptions, as `prefilter` and `filter` expressions placed
   before `[extend]`:

   ```toml
   title = "my-repository"
   prefilter = '''attributes["path"] matches "^docs/examples/"'''

   [extend]
   path = ".github/secrets-rules.toml"
   ```

   A `prefilter` skips whole files by path; a `filter` discards a finding, for
   example by `finding.rule_id`. Keep both to paths and rule IDs, and never write a
   secret value in them: the scan skips `.gitleaks.toml`, so the value would be
   committed unchecked. To exempt a value the repository made up for examples or
   tests, prefer its fingerprint in `.gitleaksignore`. One exception: to drop such a
   value, or a government agency's own identifier such as the Australian Taxation
   Office's ABN `51 824 753 556`, a `filter` may compare one rule's finding with that
   exact value: `finding.rule_id == "au-business-number" && finding.secret ==
   "51 824 753 556"`. Use `==`, never `matches`, `startsWith` or `contains`, write each
   spelling as its own clause and join clauses only with `||`. A client's or
   supplier's ABN never qualifies, even though the ABN register publishes it.
   betterleaks 2 rejects the 1.x `[[allowlists]]` tables and rule `entropy` fields.

4. Optionally, `.gitleaksignore`, the only place to exempt a secret value: one SHA-256
   fingerprint of an exact value per line, as
   `printf '%s' "$SECRET" | betterleaks fingerprint` prints it. The 1.x
   `commit:file:rule:line` entries no longer match anything.

The copy exists for local use: a pre-commit hook or a scan of a checkout runs
`betterleaks git . --config .gitleaks.toml`, adding `--ignore-file .gitleaksignore` when
the file exists, from the repository root, and betterleaks reads `extend.path` relative to
the working directory. betterleaks 2 loads neither file unless it is named. The action
never reads the copy.
It scans with its own `rules.toml` and fails when the copy in the scanned commit differs,
so the main rule set cannot drift apart. Local `betterleaks git . --config .gitleaks.toml`
runs only that main rule set and omits the action's second allowlist-free
`identifier-rules.toml` pass, so it skips default-allowlisted paths such as lockfiles
and images.

## What it scans

| Event | Commits | Configuration read from |
| --- | --- | --- |
| `push` | `before..after` | the pushed commit |
| `pull_request` | `base..head`, twice | the merge commit, then the base commit |
| `pull_request_target` | `base..head`, twice | the head commit, then the base commit |
| `schedule`, `workflow_dispatch` | the full history | the scanned commit |

Every scan reads `.gitleaks.toml` and `.gitleaksignore` from the named commit's git
objects and runs in an empty folder, so the work tree, `.gitattributes`,
`.betterleaks.toml` and `.betterleaksignore` are never read. Git writes the commits'
patches (`git log -p`) and betterleaks reads them from stdin (`stdin --git-diff`).

On a pull request the second scan is the gate. It uses the base commit's `.gitleaks.toml`
and `.gitleaksignore` and ignores `gitleaks:allow` and `betterleaks:allow` comments, so a
pull request cannot allowlist what it adds: a new allowlist entry or fingerprint must
reach the base first, in its own pull request. The first scan uses the merge commit's
configuration, which proves a changed `.gitleaks.toml` still loads before it becomes the
base that every later gate reads.

Every scan passes `--text` to Git, so a file Git would take for binary, such as text with
a NUL byte in it, is still read line by line. Text in another encoding, such as UTF-16, and
compressed files are not.

A range that holds a merge of 3 or more parents fails, because Git shows nothing for what
such a merge adds. So does a pull request whose range holds no commit, and one whose base
has no `.gitleaks.toml`: add the configuration in a first pull request and the workflow in
a second.

Before each scan the action pipes a fabricated ABN, `98 765 432 100`, through the composed
configuration and fails unless it is reported. It then parses `.gitleaks.toml` (requiring
`extend` to contain only `path = ".github/secrets-rules.toml"`, with an optional `./`
prefix), rewrites that path to `.github/identifier-rules.toml`, and runs the same canary
through a synthetic `bun.lock` diff. A configuration that stops extending the shared rules,
adds extra keys under `[extend]`, prefilters or allowlists `bun.lock`, or allowlists that
canary value therefore fails instead of passing quietly.

## Limits

- On `pull_request` a pull request runs the workflow file it carries, so one that removes
  the step removes the gate. On `pull_request_target` the workflow file and the action pin
  come from the base branch: the action then fetches the pull request's commits as git
  objects, checks out none of its files and runs none of its code. That fetch is
  unauthenticated, so it needs a public repository.
- betterleaks skips its default paths (lockfiles, images, fonts and the like) for its
  built-in credential rules. The 6 Australian client-identifier rules and
  `putty-private-key` run in a second pass through `identifier-rules.toml` without
  that default path allowlist, so those paths are still checked for client identifiers
  and PuTTY private keys. Both passes stream the same diff bytes, so a finding from
  those 7 rules on a non-allowlisted path is reported once by each pass.
- No rule reports a bare base64 DER key or an OpenSSH key body without its `-----BEGIN`
  line: neither carries a marker that sets it apart from other base64 text. A PuTTY key
  file is reported by its first line, encrypted or not.
- The scan covers what Git shows as added lines. It does not scan release assets, issue
  text or pull request descriptions.

## Updating

The betterleaks version and the SHA-256 of its Linux x64 archive are the first 2
assignments in [`install.sh`](../.github/actions/secrets-scan/install.sh). The
`Betterleaks release` workflow compares that version with the latest release each week and
files an issue when they differ. A bump is one pull request here that changes both values
and passes `tests/test_secrets_scan.sh`.

`rules.toml` copies 6 of betterleaks' default rules with their companion values made
optional. From 1.10.1's defaults it copies 6 rules betterleaks 2 dropped (`adobe-client-id`,
`devcycle-client-sdk-key`, `devcycle-mobile-sdk-key`, `flutterwave-public-key`,
`lob-pub-api-key` and `posthog-project-api-key`), and the 1.10.1 versions of 5 rules
betterleaks 2 narrowed, under a `-v1` id beside the new rule (`cohere-api-token`,
`dropbox-api-token`, `mailchimp-api-key`, `mapbox-api-token` and `plaid-client-id`). Recopy
or drop them in the pull request that changes the version.

A change reaches a caller when its pin moves. Callers pin the commit of a release tag,
with the version in a trailing comment. They tell Dependabot to ignore the action, so a
person moves the pin and its comment. When the new release changed `rules.toml`, a
`pull_request` caller copies the new file to `.github/secrets-rules.toml` in the same pull
request. On `pull_request_target` the base's pin checks that pull request and fails a new
copy, so merge the pin first and copy the file in a second pull request; the push that
merges the first fails the mirror check until the second lands. So do scheduled runs and
every other pull request; land the second straight after the first, then update open
branches from the base.

### Moving from betterleaks 1 to 2

betterleaks 1.10.1 and 2.0.3 both load a `.gitleaks.toml` that holds only `title`,
`prefilter`, `filter` and `[extend]`, although 1.10.1 only warns about a `filter` it cannot
compile, where 2.0.3 stops. 2.0.3 skips 1.x lines in `.gitleaksignore`. So a caller moves
in 2 pull requests. Which one first runs betterleaks 2 depends on the event.

On `pull_request_target` a pull request runs the base's pin, so the old action checks the
one that moves the pin:

1. Rewrite `.gitleaks.toml` in that form, add each ignored secret's fingerprint to
   `.gitleaksignore` beside its 1.x entry and move the pin. The old action's checks pass
   a `filter` that betterleaks 2 cannot compile, and once merged it would fail every later
   pull request, its fix included. So before merging, load the new `.gitleaks.toml` with
   betterleaks 2.0.3. In a scratch copy with the new `rules.toml` at
   `.github/secrets-rules.toml`, this must exit 42:

   ```bash
   printf 'Supplier ABN: 98 765 432 100\n' | betterleaks stdin --config .gitleaks.toml --exit-code 42
   ```

   The push that merges this step runs the new action and fails the mirror check until
   step 2 lands, and so do scheduled runs and every other pull request; land step 2
   straight after step 1, then update open branches from the base. That push is the
   first scan to load the configuration with betterleaks 2: check its log for a load
   error as well as the mirror error before opening step 2.
2. Copy the new `rules.toml` to `.github/secrets-rules.toml` and remove the 1.x entries
   from `.gitleaksignore`.

On `pull_request` the pull request that moves the pin runs the new action, whose gate reads
the base's `.gitleaks.toml` and `.gitleaksignore` with betterleaks 2, so prepare the base
first:

1. With the old pin, rewrite `.gitleaks.toml` in that form and add each ignored secret's
   fingerprint to `.gitleaksignore` beside its 1.x entry.
2. Move the pin, copy the new `rules.toml` to `.github/secrets-rules.toml` and remove the
   1.x entries from `.gitleaksignore`.
