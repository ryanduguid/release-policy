# Documentation policy checks

`docs-policy.yml` enforces repository documentation structure, folder indexes, local links, required sections, ownership coverage and change-impact rules from one versioned JSON file (`docs-standard.json`). It supports legacy baselines so an existing repository can ratchet compliance without blocking on pre-existing debt.

## Caller workflow

Pin `.github/workflows/docs-policy.yml` to a full 40-character commit SHA of `ryanduguid/release-policy`:

```yaml
name: Docs policy

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  docs:
    uses: ryanduguid/release-policy/.github/workflows/docs-policy.yml@<40-hex-commit-sha>
    with:
      config: docs-standard.json
      changed-from: ${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || '' }}
```

### Inputs

| Input | Default | Purpose |
| --- | --- | --- |
| `config` | `docs-standard.json` | Repository-relative path to the documentation policy configuration JSON. |
| `changed-from` | `""` | Optional Git base revision for `change_rules`. The check compares the merge base of that commit and `HEAD` with `HEAD`. |
| `json-output` | `false` | Emit machine-readable JSON (`release-policy.documentation-check.v1`) instead of human-readable lines. |

## Configuration format

Use repository-relative paths without `..` components. The checker rejects symbolic links in configured paths and whilst walking documentation. Relative Markdown links can use `..` within the repository. Unknown fields and duplicate JSON keys are rejected.

Require independent review for changes to the caller workflow, policy configuration and baseline. The reusable workflow verifies its own commit pin. A pull request that changes consumer rules can still change what gets checked.

```json
{
  "version": 1,
  "profile": "core",
  "docs_root": "docs",
  "root_index": "docs/INDEX.md",
  "folder_index": "INDEX.md",
  "required_paths": ["README.md", "docs/INDEX.md"],
  "index_exempt_directories": ["stubs"],
  "section_exemptions": ["docs/adr/**"],
  "required_sections": ["Purpose", "Overview", "Related docs", "Notes"],
  "baseline": "docs-baseline.json",
  "coverage": [
    {
      "paths": ["src/**"],
      "docs": ["docs/architecture.md", "docs/reference/**"]
    }
  ],
  "change_rules": [
    {
      "paths": ["src/cli/**"],
      "docs": ["docs/cli.md"]
    }
  ]
}
```

Glob patterns use POSIX `/` segment semantics (`*` within a segment, `?` for one character, `**` for zero or more segments).

## Local CLI usage

Both the Python script (`scripts/check_docs_policy.py`) and the Rust subcommand (`release-policy check-docs-policy`) accept the same flags and produce identical output and exit codes:

```bash
release-policy check-docs-policy --repo . --config docs-standard.json
release-policy check-docs-policy --repo . --working-tree
release-policy check-docs-policy --repo . --changed-from origin/main --json
release-policy check-docs-policy --repo . --write-baseline docs-baseline.json
```

`--changed-from` and `--working-tree` are mutually exclusive.

Both modes check the old and new paths of a rename. A change to a watched path needs a matching document that was added or updated and still exists. Deleting the guide does not count. Working tree checks include untracked files that Git has not ignored.

Baselines cover existing documentation findings only. The checker omits change-impact findings when writing a baseline and ignores them in older baselines.

Finding paths normally use repository-relative names with forward slashes. If a name cannot be represented as Unicode, the report and baseline use a reversible key. The prefix `//bytes/` introduces the hexadecimal bytes of the relative path on Unix. On Windows, `//utf16/` introduces its hexadecimal UTF-16LE bytes. A literal replacement character in a different filename cannot suppress that finding.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All rules passed (or `--write-baseline` wrote the baseline). |
| `1` | One or more non-baselined findings were reported. |
| `2` | Invalid arguments, configuration, baseline, Git revision or I/O error. |
