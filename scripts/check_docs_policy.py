# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Check repository documentation policy compliance."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess  # nosec B404
import sys
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import unquote

SCHEMA = "release-policy.documentation-check.v1"
DEFAULT_EXEMPT_DIRS = ("stubs",)
DEFAULT_REQUIRED_SECTIONS = ("Purpose", "Overview", "Related docs", "Notes")
IGNORED_WALK_DIRS = frozenset({
    ".git", ".worktrees", ".workingtrees", "node_modules", "__pycache__", "target", ".venv", "venv", "dist", "build",
})
CONFIG_KEYS = frozenset({
    "version", "profile", "docs_root", "root_index", "folder_index", "required_paths",
    "index_exempt_directories", "section_exemptions", "required_sections", "baseline", "coverage", "change_rules",
})
MAPPING_RULE_KEYS = frozenset({"paths", "docs"})
BASELINE_KEYS = frozenset({"version", "findings"})
FINDING_KEYS = frozenset({"code", "path", "message"})

FENCE_OPEN_RE = re.compile(r"^ {0,3}([`~])\1{2,}")
HEADING_RE = re.compile(r"^#{1,6}[ \t](.+)$")
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
REVISION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@~^+:-]*$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")


@dataclass(frozen=True)
class MappingRule:
    paths: tuple[str, ...]
    docs: tuple[str, ...]


@dataclass(frozen=True)
class Config:
    version: int
    profile: str
    docs_root: str
    root_index: str
    folder_index: str
    required_paths: tuple[str, ...] = ()
    index_exempt_directories: tuple[str, ...] = DEFAULT_EXEMPT_DIRS
    section_exemptions: tuple[str, ...] = ()
    required_sections: tuple[str, ...] = DEFAULT_REQUIRED_SECTIONS
    baseline: str | None = None
    coverage: tuple[MappingRule, ...] = ()
    change_rules: tuple[MappingRule, ...] = ()


@dataclass(frozen=True, order=True)
class Finding:
    code: str
    path: str
    message: str


FindingKey = tuple[str, str, str]


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _load_json_strict(path: Path, missing_msg: str, invalid_msg: str) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise ValueError(missing_msg) from error
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as error:
        raise ValueError(f"{invalid_msg}: {error}") from error


def _reject_unknown_keys(raw: dict[str, Any], allowed: frozenset[str], label: str) -> None:
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ValueError(f"unknown field(s) in {label}: {', '.join(unknown)}")


def _reject_link(path: Path) -> None:
    if path.is_symlink() or path.is_junction():
        raise ValueError("documentation paths must not traverse symbolic links")


def _resolve_within_repo(repo_root: Path, rel_path: str, label: str) -> Path:
    if not rel_path or "\x00" in rel_path:
        raise ValueError(f"{label} must be a non-empty relative path")
    relative = Path(rel_path)
    if rel_path.startswith(("/", "\\")) or relative.drive or ".." in relative.parts:
        raise ValueError(f"{label} must stay within repository: {rel_path}")
    candidate = repo_root
    for part in relative.parts:
        candidate /= part
        _reject_link(candidate)
    candidate = candidate.resolve()
    candidate.relative_to(repo_root)
    return candidate


def _validate_folder_index(value: str) -> None:
    if "/" in value or "\\" in value or ":" in value or value in {".", ".."}:
        raise ValueError(f"folder_index must be a single file name: {value}")


def _strings(raw: Any, field_name: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    if raw is None:
        return default
    if not isinstance(raw, list) or not all(isinstance(v, str) and v for v in raw):
        raise ValueError(f"{field_name} must contain non-empty strings")
    return tuple(raw)


def _mapping_rules(raw: Any, field_name: str) -> tuple[MappingRule, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError(f"{field_name} must be an array")
    rules: list[MappingRule] = []
    for index, item in enumerate(raw, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"{field_name}[{index}] must be an object")
        _reject_unknown_keys(item, MAPPING_RULE_KEYS, f"{field_name}[{index}]")
        paths = _strings(item.get("paths"), f"{field_name}[{index}].paths")
        docs = _strings(item.get("docs"), f"{field_name}[{index}].docs")
        if not paths or not docs:
            raise ValueError(f"{field_name}[{index}] requires paths and docs")
        rules.append(MappingRule(paths, docs))
    return tuple(rules)


def load_config(repo_root: Path, config_path: str) -> Config:
    resolved = _resolve_within_repo(repo_root, config_path, "config")
    raw = _load_json_strict(
        resolved, f"missing configuration: {config_path}", f"invalid JSON in {config_path}"
    )
    if not isinstance(raw, dict):
        raise ValueError("configuration root must be an object")
    _reject_unknown_keys(raw, CONFIG_KEYS, "configuration")
    version = raw.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise ValueError(f"unsupported configuration version: {version!r}")
    for key in ("profile", "docs_root", "root_index", "folder_index"):
        val = raw.get(key)
        if not isinstance(val, str) or not val:
            raise ValueError(f"{key} must be a non-empty string")
    _resolve_within_repo(repo_root, raw["docs_root"], "docs_root")
    _resolve_within_repo(repo_root, raw["root_index"], "root_index")
    _validate_folder_index(raw["folder_index"])
    baseline = raw.get("baseline")
    if baseline is not None:
        if not isinstance(baseline, str) or not baseline:
            raise ValueError("baseline must be a non-empty string when set")
        _resolve_within_repo(repo_root, baseline, "baseline")
    required_paths = _strings(raw.get("required_paths"), "required_paths")
    for req in required_paths:
        _resolve_within_repo(repo_root, req, "required_paths")
    coverage = _mapping_rules(raw.get("coverage"), "coverage")
    for owner in (doc for rule in coverage for doc in rule.docs):
        if "*" not in owner and "?" not in owner:
            _resolve_within_repo(repo_root, owner, "coverage")
    return Config(
        version=version, profile=raw["profile"], docs_root=raw["docs_root"],
        root_index=raw["root_index"], folder_index=raw["folder_index"], required_paths=required_paths,
        index_exempt_directories=_strings(raw.get("index_exempt_directories"), "index_exempt_directories", DEFAULT_EXEMPT_DIRS),
        section_exemptions=_strings(raw.get("section_exemptions"), "section_exemptions"),
        required_sections=_strings(raw.get("required_sections"), "required_sections", DEFAULT_REQUIRED_SECTIONS),
        baseline=baseline, coverage=coverage,
        change_rules=_mapping_rules(raw.get("change_rules"), "change_rules"),
    )


def glob_match(path: str, pattern: str) -> bool:
    # Only * and ? are special within a segment. Escape fnmatch's character classes.
    path_segs, pat_segs = path.split("/"), pattern.replace("[", "[[]").split("/")

    @lru_cache(maxsize=None)
    def _match(pi: int, qi: int) -> bool:
        if qi == len(pat_segs):
            return pi == len(path_segs)
        if pat_segs[qi] == "**":
            return _match(pi, qi + 1) or (pi < len(path_segs) and _match(pi + 1, qi))
        return pi < len(path_segs) and fnmatchcase(path_segs[pi], pat_segs[qi]) and _match(pi + 1, qi + 1)

    return _match(0, 0)


def matches_any(path: str, patterns: tuple[str, ...]) -> bool:
    return any(glob_match(path, pattern) for pattern in patterns)


def _strip_inline_code(line: str) -> str:
    out: list[str] = []
    i, n = 0, len(line)
    while i < n:
        if line[i] != "`":
            out.append(line[i])
            i += 1
            continue
        ticks = 1
        while i + ticks < n and line[i + ticks] == "`":
            ticks += 1
        close = line.find("`" * ticks, i + ticks)
        while close != -1 and (
            (close + ticks < n and line[close + ticks] == "`")
            or (close > i + ticks and line[close - 1] == "`")
        ):
            close = line.find("`" * ticks, close + 1)
        if close != -1:
            i = close + ticks
        else:
            out.append(line[i : i + ticks])
            i += ticks
    return "".join(out)


def normalize_heading(value: str) -> str:
    # Python also treats the four ASCII information separators as whitespace.
    cleaned = re.sub(r"[`*_~]", "", value).lower()
    return " ".join(re.findall(r"[\S\x1c-\x1f]+", cleaned))


def parse_markdown(text: str) -> tuple[set[str], list[str]]:
    found_headings: set[str] = set()
    found_targets: list[str] = []
    fence_char: str | None = None
    fence_length = 0
    for line in re.split(r"[\r\n]", text):
        if fence_char is None:
            open_match = FENCE_OPEN_RE.match(line)
            if open_match:
                marker = open_match.group(0).lstrip(" ")
                fence_char, fence_length = marker[0], len(marker)
                continue
        else:
            stripped = line.lstrip(" ")
            if (
                len(line) - len(stripped) <= 3
                and stripped.startswith(fence_char * fence_length)
                and not stripped.lstrip(fence_char).strip()
            ):
                fence_char, fence_length = None, 0
            continue
        heading_match = HEADING_RE.match(line)
        if heading_match:
            found_headings.add(normalize_heading(heading_match.group(1).rstrip(" \t").rstrip("#").rstrip(" \t")))
        for link_match in LINK_RE.finditer(_strip_inline_code(line)):
            target = link_match.group(1).strip()
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1]
            elif ' "' in target or " '" in target:
                target = target.split(maxsplit=1)[0]
            found_targets.append(target)
    return found_headings, found_targets


def local_target(source: Path, target: str, repo_root: Path) -> tuple[Path | None, bool]:
    if not target or target.startswith(("#", "//")) or SCHEME_RE.match(target):
        return None, False
    cleaned = unquote(target.split("#", 1)[0].split("?", 1)[0])
    if not cleaned:
        return None, False
    if cleaned.startswith(("/", "\\")) or Path(cleaned).is_absolute():
        return None, True
    candidate = (source.parent / cleaned).resolve()
    return (candidate, not candidate.is_relative_to(repo_root))


def _walk_error(error: OSError) -> None:
    raise error


def all_repo_paths(repo_root: Path) -> list[str]:
    result: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root, onerror=_walk_error):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_WALK_DIRS]
        base = Path(dirpath).relative_to(repo_root)
        result.extend((base / name).as_posix() for name in dirnames + filenames)
    return sorted(result)


def audit_required_paths(repo_root: Path, config: Config) -> list[Finding]:
    return [Finding("missing-required-path", p, "required documentation surface is missing") for p in config.required_paths if not (repo_root / p).exists()]


def _expected_index(repo_root: Path, directory: Path, config: Config) -> Path:
    docs_root = (repo_root / config.docs_root).resolve()
    return (repo_root / config.root_index).resolve() if directory.resolve() == docs_root else directory / config.folder_index


def _get_parsed(
    repo_root: Path, path: Path, cache: dict[Path, tuple[set[str], list[str]]]
) -> tuple[set[str], list[str]]:
    resolved = _resolve_within_repo(repo_root, path.relative_to(repo_root).as_posix(), "document")
    if not resolved.is_file():
        raise ValueError("documentation path must be a regular file")
    cached = cache.get(resolved)
    if cached is None:
        cached = parse_markdown(resolved.read_text(encoding="utf-8"))
        cache[resolved] = cached
    return cached


def _finding_path(relative: str) -> str:
    """Match the CLI's reversible keys for names that cannot be written as UTF-8."""
    if not re.search(r"[\ud800-\udfff]", relative):
        return relative
    if os.name == "nt":
        return "//utf16/" + relative.encode("utf-16-le", "surrogatepass").hex()
    return "//bytes/" + os.fsencode(relative).hex()


def _audit_one_index(
    repo_root: Path, directory: Path, config: Config, parsed_cache: dict[Path, tuple[set[str], list[str]]]
) -> list[Finding]:
    index = _expected_index(repo_root, directory, config)
    index_rel = _finding_path(index.relative_to(repo_root).as_posix())
    if not index.is_file():
        return [Finding("missing-index", index_rel, "documentation folder lacks its configured index")]
    _, targets = _get_parsed(repo_root, index, parsed_cache)
    linked = {
        c.relative_to(repo_root).as_posix()
        for t in targets
        for c, esc in (local_target(index, t, repo_root),)
        if c is not None and not esc
    }
    exempt = set(config.index_exempt_directories)
    findings: list[Finding] = []
    for child in sorted(directory.iterdir()):
        if child.name.startswith("."):
            continue
        child_rel = child.relative_to(repo_root).as_posix()
        if child.is_file() and child.suffix.lower() == ".md" and child.resolve() != index.resolve():
            if child_rel not in linked:
                findings.append(Finding("unindexed-document", _finding_path(child_rel), f"not linked from {index_rel}"))
        elif child.is_dir() and child.name not in exempt:
            child_index_rel = _expected_index(repo_root, child, config).relative_to(repo_root).as_posix()
            if child_index_rel not in linked:
                findings.append(Finding("unindexed-folder", _finding_path(child_rel), f"folder index not linked from {index_rel}"))
    return findings


def _walk_docs(docs_root: Path) -> Iterator[tuple[Path, list[str], list[str]]]:
    for dirpath, dirnames, filenames in os.walk(docs_root, onerror=_walk_error):
        base = Path(dirpath)
        for name in sorted(dirnames + filenames):
            _reject_link(base / name)
        yield base, dirnames, filenames


def _walk_docs_markdown(docs_root: Path) -> list[Path]:
    files: list[Path] = []
    for base, dirnames, filenames in _walk_docs(docs_root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in IGNORED_WALK_DIRS)
        files.extend(base / name for name in sorted(filenames) if name.lower().endswith(".md"))
    return sorted(files)


def audit_indexes(
    repo_root: Path, config: Config, parsed_cache: dict[Path, tuple[set[str], list[str]]]
) -> list[Finding]:
    docs_root = (repo_root / config.docs_root).resolve()
    if not docs_root.is_dir():
        return [Finding("missing-docs-root", config.docs_root, "configured docs root does not exist")]
    exempt = set(config.index_exempt_directories)
    findings: list[Finding] = []
    for directory, dirnames, _ in _walk_docs(docs_root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in exempt)
        findings.extend(_audit_one_index(repo_root, directory, config, parsed_cache))
    return findings


def audit_links_and_sections(
    repo_root: Path, config: Config, parsed_cache: dict[Path, tuple[set[str], list[str]]]
) -> list[Finding]:
    docs_root = (repo_root / config.docs_root).resolve()
    if not docs_root.is_dir():
        return []
    findings: list[Finding] = []
    required = {normalize_heading(section): section for section in config.required_sections}
    for source in _walk_docs_markdown(docs_root):
        name = source.relative_to(repo_root).as_posix()
        relative = _finding_path(name)
        present_headings, targets = _get_parsed(repo_root, source, parsed_cache)
        for target in targets:
            candidate, escaped = local_target(source, target, repo_root)
            if escaped:
                findings.append(Finding("broken-link", relative, f"target escapes repository: {target}"))
            elif candidate is not None and not candidate.exists():
                findings.append(Finding("broken-link", relative, f"target does not exist: {target}"))
        if name == config.root_index or source.name == config.folder_index or matches_any(name, config.section_exemptions):
            continue
        for normalized, display in required.items():
            if normalized not in present_headings:
                findings.append(Finding("missing-section", relative, f"missing section: {display}"))
    return findings


def audit_coverage(config: Config, paths: list[str]) -> list[Finding]:
    return [
        Finding("missing-coverage-owner", f"coverage[{index}]", f"no documentation matches configured owners: {', '.join(rule.docs)}")
        for index, rule in enumerate(config.coverage, start=1)
        if any(matches_any(p, rule.paths) for p in paths) and not any(matches_any(p, rule.docs) for p in paths)
    ]


def _run_git_bytes(repo_root: Path, args: list[str]) -> bytes:
    result = subprocess.run(["git", *args], cwd=repo_root, capture_output=True, check=False)  # nosec B603 B607
    if result.returncode != 0:
        err = result.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(err or f"git {' '.join(args)} failed")
    return result.stdout


def resolve_commit(repo_root: Path, revision: str) -> str:
    if not REVISION_RE.match(revision):
        raise ValueError(f"revision is not a commit in this checkout: {revision}")
    result = subprocess.run(  # NOSONAR  # nosec B603 B607
        ["git", "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}"],
        cwd=repo_root, capture_output=True, check=False,
    )
    sha = result.stdout.decode("utf-8", errors="replace").strip()
    if result.returncode != 0 or not COMMIT_SHA_RE.match(sha):
        raise ValueError(f"revision is not a commit in this checkout: {revision}")
    return sha


def _split_nul_paths(raw: bytes) -> list[str]:
    return [entry.decode("utf-8") for entry in raw.split(b"\x00") if entry]


def audit_change_impact(
    repo_root: Path, base: str | None, rules: tuple[MappingRule, ...]
) -> list[Finding]:
    revision = "HEAD" if base is None else f"{resolve_commit(repo_root, base)}...HEAD"
    # Report moves as a deletion and an addition so both paths trigger rules.
    fields = _split_nul_paths(_run_git_bytes(
        repo_root, ["diff", "--no-renames", "--raw", "-z", revision, "--"]
    ))
    # The destination mode describes the selected tree even if the checkout differs.
    changes = {
        path: header.split()[1] in {"100644", "100755"}
        for header, path in zip(fields[::2], fields[1::2], strict=True)
    }
    if base is None:
        untracked = _run_git_bytes(repo_root, ["ls-files", "--others", "--exclude-standard", "-z"])
        for path in _split_nul_paths(untracked):
            changes[path] = stat.S_ISREG((repo_root / path).lstat().st_mode)
    updated = [path for path, regular in changes.items() if regular]
    findings: list[Finding] = []
    for index, rule in enumerate(rules, start=1):
        code_changes = sorted(path for path in changes if matches_any(path, rule.paths))
        if code_changes and not any(matches_any(path, rule.docs) for path in updated):
            findings.append(
                Finding("missing-documentation-impact", f"change_rules[{index}]", f"changes to {', '.join(code_changes[:5])} require one of: {', '.join(rule.docs)}")
            )
    return findings


def audit(repo_root: Path, config: Config, changed_from: str | None = None, working_tree: bool = False) -> list[Finding]:
    parsed_cache: dict[Path, tuple[set[str], list[str]]] = {}
    findings = audit_required_paths(repo_root, config)
    findings.extend(audit_indexes(repo_root, config, parsed_cache))
    findings.extend(audit_links_and_sections(repo_root, config, parsed_cache))
    if config.coverage:
        findings.extend(audit_coverage(config, all_repo_paths(repo_root)))
    if changed_from is not None or working_tree:
        findings.extend(audit_change_impact(repo_root, changed_from, config.change_rules))
    return sorted(set(findings))


def finding_key(finding: Finding) -> FindingKey:
    return finding.code, finding.path, finding.message


def load_baseline(repo_root: Path, relative_path: str) -> set[FindingKey]:
    resolved = _resolve_within_repo(repo_root, relative_path, "baseline")
    raw = _load_json_strict(
        resolved, f"missing documentation baseline: {relative_path}", f"invalid JSON in documentation baseline {relative_path}"
    )
    if not isinstance(raw, dict):
        raise ValueError(f"unsupported documentation baseline: {relative_path}")
    _reject_unknown_keys(raw, BASELINE_KEYS, "documentation baseline")
    version = raw.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise ValueError(f"unsupported documentation baseline: {relative_path}")
    items = raw.get("findings")
    if not isinstance(items, list):
        raise ValueError(f"documentation baseline findings must be an array: {relative_path}")
    result: set[FindingKey] = set()
    for index, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"documentation baseline finding {index} must be an object")
        _reject_unknown_keys(item, FINDING_KEYS, f"documentation baseline finding {index}")
        code, path, message = item.get("code"), item.get("path"), item.get("message")
        if not all(isinstance(v, str) and v for v in (code, path, message)):
            raise ValueError(f"documentation baseline finding {index} is incomplete")
        if code != "missing-documentation-impact":
            result.add((str(code), str(path), str(message)))
    return result


def write_baseline(path: Path, findings: list[Finding]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        {"version": 1, "findings": [{"code": f.code, "message": f.message, "path": f.path} for f in sorted(findings)]},
        indent=2, sort_keys=True,
    ) + "\n"
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=".docs-baseline-", suffix=".tmp", delete=False, newline="\n"
        ) as handle:
            tmp_path = handle.name
            handle.write(payload)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None and os.path.exists(tmp_path):
            os.unlink(tmp_path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check repository documentation compliance", allow_abbrev=False)
    parser.add_argument("--repo", default=".", help="repository root")
    parser.add_argument("--config", default="docs-standard.json", help="repository-relative configuration path")
    parser.add_argument("--changed-from", help="git base revision for change-impact checks")
    parser.add_argument("--working-tree", action="store_true", help="check change-impact rules against working tree")
    parser.add_argument("--write-baseline", help="write current findings to this repository-relative baseline path")
    parser.add_argument("--json", action="store_true", dest="as_json", help="emit machine-readable output")
    return parser


def _render_output(
    as_json: bool, repo_root: Path, profile: str, findings: list[Finding], suppressed: int, stale_baseline: int
) -> None:
    if as_json:
        print(json.dumps({
            "schema": SCHEMA, "repository": str(repo_root), "profile": profile, "passed": not findings,
            "baselined_findings": suppressed, "stale_baseline_entries": stale_baseline,
            "findings": [{"code": f.code, "message": f.message, "path": f.path} for f in findings],
        }, indent=2, sort_keys=True))
    elif findings:
        for finding in findings:
            print(f"{finding.code}: {finding.path}: {finding.message}")
        suffix = f", {suppressed} baselined" if suppressed else ""
        print(f"documentation check: {len(findings)} new finding(s){suffix}")
    else:
        details = [f"{suppressed} baselined legacy finding(s)"] if suppressed else []
        if stale_baseline:
            details.append(f"{stale_baseline} stale baseline {'entry' if stale_baseline == 1 else 'entries'}")
        suffix = f"; {', '.join(details)}" if details else ""
        print(f"documentation check: passed ({profile}{suffix})")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.changed_from is not None and args.working_tree:
        print("documentation check failed: --changed-from and --working-tree cannot be used together", file=sys.stderr)
        return 2
    try:
        repo = Path(args.repo)
        if not repo.is_dir():
            raise ValueError("--repo must name an existing directory")
        repo_root = repo.resolve()
        config = load_config(repo_root, args.config)
        all_findings = audit(repo_root, config, changed_from=args.changed_from, working_tree=args.working_tree)
        if args.write_baseline is not None:
            legacy = [f for f in all_findings if f.code != "missing-documentation-impact"]
            output = _resolve_within_repo(repo_root, args.write_baseline, "write-baseline")
            output.parent.resolve().relative_to(repo_root)
            write_baseline(output, legacy)
            print(f"documentation baseline: wrote {len(legacy)} finding(s) to {args.write_baseline}")
            return 0
        baseline_keys = load_baseline(repo_root, config.baseline) if config.baseline else set()
        findings = [f for f in all_findings if finding_key(f) not in baseline_keys]
        suppressed = len(all_findings) - len(findings)
        stale_baseline = len(baseline_keys - {finding_key(f) for f in all_findings})
    except (OSError, ValueError) as error:
        print(f"documentation check failed: {error}", file=sys.stderr)
        return 2
    _render_output(args.as_json, repo_root, config.profile, findings, suppressed, stale_baseline)
    return 1 if findings else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
