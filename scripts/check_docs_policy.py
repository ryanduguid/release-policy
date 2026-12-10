# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Check repository documentation policy compliance."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import unquote

SCHEMA = "release-policy.documentation-check.v1"
DEFAULT_EXEMPT_DIRS = ("stubs",)
DEFAULT_REQUIRED_SECTIONS = ("Purpose", "Overview", "Related docs", "Notes")
IGNORED_WALK_DIRS = frozenset(
    {
        ".git",
        ".worktrees",
        ".workingtrees",
        "node_modules",
        "__pycache__",
        "target",
        ".venv",
        "venv",
        "dist",
        "build",
    }
)
CONFIG_KEYS = frozenset(
    {
        "version",
        "profile",
        "docs_root",
        "root_index",
        "folder_index",
        "required_paths",
        "index_exempt_directories",
        "section_exemptions",
        "required_sections",
        "baseline",
        "coverage",
        "change_rules",
    }
)
MAPPING_RULE_KEYS = frozenset({"paths", "docs"})
BASELINE_KEYS = frozenset({"version", "findings"})
FINDING_KEYS = frozenset({"code", "path", "message"})

FENCE_OPEN_RE = re.compile(r"^ {0,3}([`~])\1{2,}")
HEADING_RE = re.compile(r"^#{1,6}[ \t]+(.+)$")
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


def _resolve_within_repo(repo_root: Path, rel_path: str, label: str) -> Path:
    if not rel_path or "\x00" in rel_path:
        raise ValueError(f"{label} must be a non-empty relative path")
    if rel_path.startswith(("/", "\\")) or Path(rel_path).is_absolute():
        raise ValueError(f"{label} must stay within repository: {rel_path}")
    candidate = (repo_root / rel_path).resolve()
    if not candidate.is_relative_to(repo_root):
        raise ValueError(f"{label} must stay within repository: {rel_path}")
    return candidate


def _validate_folder_index(value: str) -> None:
    if "/" in value or "\\" in value or value in {".", ".."}:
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
        resolved,
        f"missing configuration: {config_path}",
        f"invalid JSON in {config_path}",
    )
    if not isinstance(raw, dict):
        raise ValueError("configuration root must be an object")
    _reject_unknown_keys(raw, CONFIG_KEYS, "configuration")

    version = raw.get("version")
    if type(version) is not int or version != 1:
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

    return Config(
        version=version,
        profile=raw["profile"],
        docs_root=raw["docs_root"],
        root_index=raw["root_index"],
        folder_index=raw["folder_index"],
        required_paths=required_paths,
        index_exempt_directories=_strings(
            raw.get("index_exempt_directories"),
            "index_exempt_directories",
            DEFAULT_EXEMPT_DIRS,
        ),
        section_exemptions=_strings(raw.get("section_exemptions"), "section_exemptions"),
        required_sections=_strings(
            raw.get("required_sections"),
            "required_sections",
            DEFAULT_REQUIRED_SECTIONS,
        ),
        baseline=baseline,
        coverage=_mapping_rules(raw.get("coverage"), "coverage"),
        change_rules=_mapping_rules(raw.get("change_rules"), "change_rules"),
    )


def _segment_match(text: str, pattern: str) -> bool:
    ti = pi = 0
    star_pi = -1
    star_ti = 0
    tlen, plen = len(text), len(pattern)
    while ti < tlen:
        if pi < plen and (pattern[pi] == "?" or pattern[pi] == text[ti]):
            ti += 1
            pi += 1
        elif pi < plen and pattern[pi] == "*":
            star_pi = pi
            star_ti = ti
            pi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            star_ti += 1
            ti = star_ti
        else:
            return False
    while pi < plen and pattern[pi] == "*":
        pi += 1
    return pi == plen


def glob_match(path: str, pattern: str) -> bool:
    path_segs = tuple(path.split("/"))
    pat_segs = tuple(pattern.split("/"))

    @lru_cache(maxsize=None)
    def _match(pi: int, qi: int) -> bool:
        if qi == len(pat_segs):
            return pi == len(path_segs)
        if pat_segs[qi] == "**":
            return _match(pi, qi + 1) or (pi < len(path_segs) and _match(pi + 1, qi))
        return (
            pi < len(path_segs)
            and _segment_match(path_segs[pi], pat_segs[qi])
            and _match(pi + 1, qi + 1)
        )

    return _match(0, 0)


def matches_any(path: str, patterns: tuple[str, ...]) -> bool:
    return any(glob_match(path, pattern) for pattern in patterns)


def _strip_inline_code(line: str) -> str:
    out: list[str] = []
    i = 0
    n = len(line)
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
    cleaned = re.sub(r"[`*_~]", "", value)
    return " ".join(cleaned.strip().lower().split())


def parse_markdown(text: str) -> tuple[set[str], list[str]]:
    found_headings: set[str] = set()
    found_targets: list[str] = []
    fence_char: str | None = None
    fence_length = 0

    for line in text.splitlines():
        if fence_char is None:
            open_match = FENCE_OPEN_RE.match(line)
            if open_match:
                marker = open_match.group(0).lstrip(" ")
                fence_char = marker[0]
                fence_length = len(marker)
                continue
        else:
            stripped = line.lstrip(" ")
            if (
                len(line) - len(stripped) <= 3
                and stripped.startswith(fence_char * fence_length)
                and not stripped.lstrip(fence_char).strip()
            ):
                fence_char = None
                fence_length = 0
            continue

        heading_match = HEADING_RE.match(line)
        if heading_match:
            raw_heading = heading_match.group(1).rstrip(" \t").rstrip("#").rstrip(" \t")
            found_headings.add(normalize_heading(raw_heading))
        prose = _strip_inline_code(line)
        for link_match in LINK_RE.finditer(prose):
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
    if not candidate.is_relative_to(repo_root):
        return candidate, True
    return candidate, False


def all_repo_paths(repo_root: Path) -> list[str]:
    result: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_WALK_DIRS)
        base = Path(dirpath)
        for name in sorted(dirnames):
            result.append((base / name).relative_to(repo_root).as_posix())
        for name in sorted(filenames):
            result.append((base / name).relative_to(repo_root).as_posix())
    return sorted(result)


def audit_required_paths(repo_root: Path, config: Config) -> list[Finding]:
    return [
        Finding("missing-required-path", path, "required documentation surface is missing")
        for path in config.required_paths
        if not (repo_root / path).exists()
    ]


def _expected_index(repo_root: Path, directory: Path, config: Config) -> Path:
    docs_root = (repo_root / config.docs_root).resolve()
    if directory.resolve() == docs_root:
        return (repo_root / config.root_index).resolve()
    return directory / config.folder_index


def _audit_one_index(
    repo_root: Path,
    directory: Path,
    config: Config,
    parsed_cache: dict[Path, tuple[set[str], list[str]]],
) -> list[Finding]:
    index = _expected_index(repo_root, directory, config)
    index_rel = index.relative_to(repo_root).as_posix()
    if not index.is_file():
        return [Finding("missing-index", index_rel, "documentation folder lacks its configured index")]

    _, targets = _get_parsed(index, parsed_cache)
    linked: set[str] = set()
    for target in targets:
        candidate, escaped = local_target(index, target, repo_root)
        if candidate is not None and not escaped:
            linked.add(candidate.relative_to(repo_root).as_posix())

    exempt = set(config.index_exempt_directories)
    findings: list[Finding] = []
    for child in sorted(directory.iterdir()):
        if child.name.startswith("."):
            continue
        child_rel = child.relative_to(repo_root).as_posix()
        if child.is_file() and child.suffix.lower() == ".md" and child.resolve() != index.resolve():
            if child_rel not in linked:
                findings.append(Finding("unindexed-document", child_rel, f"not linked from {index_rel}"))
        elif child.is_dir() and child.name not in exempt:
            child_index = _expected_index(repo_root, child, config)
            child_index_rel = child_index.relative_to(repo_root).as_posix()
            if child_index_rel not in linked:
                findings.append(
                    Finding("unindexed-folder", child_rel, f"folder index not linked from {index_rel}")
                )
    return findings


def _get_parsed(
    path: Path, cache: dict[Path, tuple[set[str], list[str]]]
) -> tuple[set[str], list[str]]:
    resolved = path.resolve()
    cached = cache.get(resolved)
    if cached is None:
        cached = parse_markdown(resolved.read_text(encoding="utf-8"))
        cache[resolved] = cached
    return cached


def _walk_docs_markdown(docs_root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(docs_root):
        dirnames[:] = sorted(
            d for d in dirnames if not d.startswith(".") and d not in IGNORED_WALK_DIRS
        )
        base = Path(dirpath)
        for name in sorted(filenames):
            if name.lower().endswith(".md"):
                files.append(base / name)
    return sorted(files)


def audit_indexes(
    repo_root: Path,
    config: Config,
    parsed_cache: dict[Path, tuple[set[str], list[str]]],
) -> list[Finding]:
    docs_root = (repo_root / config.docs_root).resolve()
    if not docs_root.is_dir():
        return [Finding("missing-docs-root", config.docs_root, "configured docs root does not exist")]

    exempt = set(config.index_exempt_directories)
    findings: list[Finding] = []
    directories: list[Path] = []
    for dirpath, dirnames, _ in os.walk(docs_root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in exempt)
        base = Path(dirpath)
        if base != docs_root:
            directories.append(base)
    for directory in sorted(directories):
        findings.extend(_audit_one_index(repo_root, directory, config, parsed_cache))
    findings.extend(_audit_one_index(repo_root, docs_root, config, parsed_cache))
    return findings


def audit_links_and_sections(
    repo_root: Path,
    config: Config,
    parsed_cache: dict[Path, tuple[set[str], list[str]]],
) -> list[Finding]:
    docs_root = (repo_root / config.docs_root).resolve()
    if not docs_root.is_dir():
        return []

    findings: list[Finding] = []
    required = {normalize_heading(section): section for section in config.required_sections}
    for source in _walk_docs_markdown(docs_root):
        relative = source.relative_to(repo_root).as_posix()
        present_headings, targets = _get_parsed(source, parsed_cache)
        for target in targets:
            candidate, escaped = local_target(source, target, repo_root)
            if escaped:
                findings.append(Finding("broken-link", relative, f"target escapes repository: {target}"))
            elif candidate is not None and not candidate.exists():
                findings.append(Finding("broken-link", relative, f"target does not exist: {target}"))

        if (
            relative == config.root_index
            or source.name == config.folder_index
            or matches_any(relative, config.section_exemptions)
        ):
            continue
        for normalized, display in required.items():
            if normalized not in present_headings:
                findings.append(Finding("missing-section", relative, f"missing section: {display}"))
    return findings


def audit_coverage(config: Config, paths: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for index, rule in enumerate(config.coverage, start=1):
        if not any(matches_any(p, rule.paths) for p in paths):
            continue
        if not any(matches_any(p, rule.docs) for p in paths):
            findings.append(
                Finding(
                    "missing-coverage-owner",
                    f"coverage[{index}]",
                    f"no documentation matches configured owners: {', '.join(rule.docs)}",
                )
            )
    return findings


def _run_git_bytes(repo_root: Path, args: list[str]) -> bytes:
    result = subprocess.run(
        ["git", *args],
        cwd=repo_root,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        err = result.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(err or f"git {' '.join(args)} failed")
    return result.stdout


def resolve_commit(repo_root: Path, revision: str) -> str:
    if not REVISION_RE.match(revision):
        raise ValueError(f"revision is not a commit in this checkout: {revision}")
    result = subprocess.run(  # NOSONAR: argument list with --end-of-options and allowlisted revision
        ["git", "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}"],
        cwd=repo_root,
        capture_output=True,
        check=False,
    )
    sha = result.stdout.decode("utf-8", errors="replace").strip()
    if result.returncode != 0 or not COMMIT_SHA_RE.match(sha):
        raise ValueError(f"revision is not a commit in this checkout: {revision}")
    return sha


def _split_nul_paths(raw: bytes) -> list[str]:
    return [entry.decode("utf-8") for entry in raw.split(b"\x00") if entry]


def changed_paths(repo_root: Path, base: str) -> list[str]:
    resolved = resolve_commit(repo_root, base)
    raw = _run_git_bytes(repo_root, ["diff", "--name-only", "-z", f"{resolved}...HEAD"])
    return sorted(set(_split_nul_paths(raw)))


def working_tree_paths(repo_root: Path) -> list[str]:
    tracked = _run_git_bytes(repo_root, ["diff", "--name-only", "-z", "HEAD"])
    untracked = _run_git_bytes(repo_root, ["ls-files", "--others", "--exclude-standard", "-z"])
    return sorted(set(_split_nul_paths(tracked)) | set(_split_nul_paths(untracked)))


def audit_change_impact(changed: list[str], rules: tuple[MappingRule, ...]) -> list[Finding]:
    findings: list[Finding] = []
    for index, rule in enumerate(rules, start=1):
        code_changes = [path for path in changed if matches_any(path, rule.paths)]
        if not code_changes or any(matches_any(path, rule.docs) for path in changed):
            continue
        findings.append(
            Finding(
                "missing-documentation-impact",
                f"change_rules[{index}]",
                f"changes to {', '.join(code_changes[:5])} require one of: {', '.join(rule.docs)}",
            )
        )
    return findings


def audit(
    repo_root: Path,
    config: Config,
    changed_from: str | None = None,
    working_tree: bool = False,
) -> list[Finding]:
    parsed_cache: dict[Path, tuple[set[str], list[str]]] = {}
    findings: list[Finding] = []
    findings.extend(audit_required_paths(repo_root, config))
    findings.extend(audit_indexes(repo_root, config, parsed_cache))
    findings.extend(audit_links_and_sections(repo_root, config, parsed_cache))
    if config.coverage:
        findings.extend(audit_coverage(config, all_repo_paths(repo_root)))
    if changed_from is not None:
        findings.extend(audit_change_impact(changed_paths(repo_root, changed_from), config.change_rules))
    elif working_tree:
        findings.extend(audit_change_impact(working_tree_paths(repo_root), config.change_rules))
    return sorted(set(findings))


def finding_key(finding: Finding) -> FindingKey:
    return finding.code, finding.path, finding.message


def load_baseline(repo_root: Path, relative_path: str) -> set[FindingKey]:
    resolved = _resolve_within_repo(repo_root, relative_path, "baseline")
    raw = _load_json_strict(
        resolved,
        f"missing documentation baseline: {relative_path}",
        f"invalid JSON in documentation baseline {relative_path}",
    )
    if not isinstance(raw, dict):
        raise ValueError(f"unsupported documentation baseline: {relative_path}")
    _reject_unknown_keys(raw, BASELINE_KEYS, "documentation baseline")
    version = raw.get("version")
    if type(version) is not int or version != 1:
        raise ValueError(f"unsupported documentation baseline: {relative_path}")
    items = raw.get("findings")
    if not isinstance(items, list):
        raise ValueError(f"documentation baseline findings must be an array: {relative_path}")
    result: set[FindingKey] = set()
    for index, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"documentation baseline finding {index} must be an object")
        _reject_unknown_keys(item, FINDING_KEYS, f"documentation baseline finding {index}")
        code = item.get("code")
        path = item.get("path")
        message = item.get("message")
        if (
            not isinstance(code, str)
            or not code
            or not isinstance(path, str)
            or not path
            or not isinstance(message, str)
            or not message
        ):
            raise ValueError(f"documentation baseline finding {index} is incomplete")
        result.add((code, path, message))
    return result


def write_baseline(path: Path, findings: list[Finding]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (
        json.dumps(
            {
                "version": 1,
                "findings": [
                    {"code": f.code, "message": f.message, "path": f.path}
                    for f in sorted(findings)
                ],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".docs-baseline-",
            suffix=".tmp",
            delete=False,
            newline="\n",
        ) as handle:
            tmp_path = handle.name
            handle.write(payload)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None and os.path.exists(tmp_path):
            os.unlink(tmp_path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check repository documentation compliance",
        allow_abbrev=False,
    )
    parser.add_argument("--repo", default=".", help="repository root")
    parser.add_argument(
        "--config",
        default="docs-standard.json",
        help="repository-relative configuration path",
    )
    parser.add_argument("--changed-from", help="git base revision for change-impact checks")
    parser.add_argument(
        "--working-tree",
        action="store_true",
        help="check change-impact rules against uncommitted working-tree changes",
    )
    parser.add_argument(
        "--write-baseline",
        help="write current findings to this repository-relative baseline path",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="emit machine-readable output",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.changed_from is not None and args.working_tree:
        print(
            "documentation check failed: --changed-from and --working-tree cannot be used together",
            file=sys.stderr,
        )
        return 2

    repo_root = Path(args.repo).resolve()
    try:
        config = load_config(repo_root, args.config)
        all_findings = audit(
            repo_root,
            config,
            changed_from=args.changed_from,
            working_tree=args.working_tree,
        )
        if args.write_baseline is not None:
            baseline_path = _resolve_within_repo(repo_root, args.write_baseline, "write-baseline")
            write_baseline(baseline_path, all_findings)
            print(
                f"documentation baseline: wrote {len(all_findings)} finding(s) to {args.write_baseline}"
            )
            return 0

        baseline_keys = load_baseline(repo_root, config.baseline) if config.baseline else set()
        findings = [f for f in all_findings if finding_key(f) not in baseline_keys]
        suppressed = len(all_findings) - len(findings)
        stale_baseline = len(baseline_keys - {finding_key(f) for f in all_findings})
    except (OSError, ValueError) as error:
        print(f"documentation check failed: {error}", file=sys.stderr)
        return 2

    if args.as_json:
        print(
            json.dumps(
                {
                    "schema": SCHEMA,
                    "repository": str(repo_root),
                    "profile": config.profile,
                    "passed": not findings,
                    "baselined_findings": suppressed,
                    "stale_baseline_entries": stale_baseline,
                    "findings": [
                        {"code": f.code, "message": f.message, "path": f.path} for f in findings
                    ],
                },
                indent=2,
                sort_keys=True,
            )
        )
    elif findings:
        for finding in findings:
            print(f"{finding.code}: {finding.path}: {finding.message}")
        suffix = f", {suppressed} baselined" if suppressed else ""
        print(f"documentation check: {len(findings)} new finding(s){suffix}")
    else:
        details: list[str] = []
        if suppressed:
            details.append(f"{suppressed} baselined legacy finding(s)")
        if stale_baseline:
            noun = "entry" if stale_baseline == 1 else "entries"
            details.append(f"{stale_baseline} stale baseline {noun}")
        suffix = f"; {', '.join(details)}" if details else ""
        print(f"documentation check: passed ({config.profile}{suffix})")
    return 1 if findings else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
