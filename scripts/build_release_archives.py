# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Build deterministic source-release archives from tracked Git content."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
from pathlib import Path, PurePosixPath
from typing import Sequence

from git_revision import resolve_commit

_SOURCE_PART = re.compile(r"[A-Za-z0-9._-]+\Z")


def validate_source_syntax(supplied: str) -> str:
    """Return supplied, a relative POSIX directory of safe parts, or '.'."""

    if supplied == ".":
        return "."
    if (
        not supplied
        or "\\" in supplied
        or re.match(r"^[A-Za-z]:/", supplied)
        or any(ord(character) < 32 or ord(character) == 127 for character in supplied)
    ):
        raise ValueError("source-directory must be a relative POSIX directory")
    relative = PurePosixPath(supplied)
    parts = supplied.split("/")
    if relative.is_absolute() or any(
        part in {"", ".", ".."} or _SOURCE_PART.fullmatch(part) is None
        for part in parts
    ):
        raise ValueError("source-directory must be a relative POSIX directory")
    return relative.as_posix()

_ARCHIVE_FORMATS = (("zip", ".zip"), ("tar.gz", ".tar.gz"))
_GIT_CONFIG = (
    "-c",
    "core.autocrlf=false",
    "-c",
    "core.eol=lf",
)
_SAFE_PREFIX = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*/\Z")


def _validate_prefix(prefix: str) -> None:
    parts = prefix[:-1].split("/") if prefix.endswith("/") else []
    if (
        not _SAFE_PREFIX.fullmatch(prefix)
        or not parts
        or any(part in {"", ".", ".."} for part in parts)
    ):
        raise ValueError(
            "prefix must be a safe relative POSIX path ending in '/'"
        )


def _preflight_outputs(output_base: Path, repository: Path, *, relative: bool) -> tuple[Path, ...]:
    # The caller owns the filesystem. These checks prevent validation side effects;
    # they do not provide atomic protection against concurrent directory replacement.
    if ".." in output_base.parts:
        raise ValueError("output directory must not contain parent traversal")
    parent = output_base.parent
    for component in (parent, *parent.parents):
        if component.is_symlink():
            raise ValueError("output directory must not traverse symbolic links")
    resolved_parent = parent.resolve()
    if resolved_parent != parent:
        raise ValueError("output directory must not traverse symbolic links")
    if relative and resolved_parent != repository and repository not in resolved_parent.parents:
        raise ValueError("relative output directory must remain inside the repository")
    outputs = tuple(Path(f"{output_base}{suffix}") for _, suffix in _ARCHIVE_FORMATS)
    for output in outputs:
        if output.is_symlink() or output.exists():
            raise FileExistsError(f"refusing to overwrite existing archive: {output}")
    return outputs


def _validate_source_tree(repository: Path, commit: str, source_directory: str) -> str:
    """Return a component that is a tree at commit, reached only through trees.

    The archive is read from the commit, so the checkout, which may have moved
    or removed the component since, is not consulted.
    """

    source_directory = validate_source_syntax(source_directory)
    if source_directory == ".":
        return "."
    parts = source_directory.split("/")
    for depth in range(1, len(parts) + 1):
        component = "/".join(parts[:depth])
        listed = subprocess.run(
            ["git", "ls-tree", "--full-tree", "-z", commit, "--", component],
            cwd=repository, check=True, capture_output=True,
        ).stdout
        entries = [record.partition(b"\t") for record in listed.split(b"\0") if record]
        modes = [meta.split(b" ")[:2] for meta, _, path in entries if path == os.fsencode(component)]
        if not modes:
            raise ValueError(
                f"source-directory is missing at the selected commit: {source_directory}"
            )
        mode, kind = modes[0]
        if mode in {b"120000", b"160000"}:
            raise ValueError(
                f"source-directory must not traverse a symbolic link or gitlink: {source_directory}"
            )
        if kind != b"tree":
            raise ValueError("source-directory must be a tree at the selected commit")
    tracked = subprocess.run(
        ["git", "ls-tree", "-r", "-z", "--name-only", "--full-tree", commit, "--",
         f"{source_directory}/"],
        cwd=repository, check=True, capture_output=True,
    ).stdout
    if not tracked:
        raise ValueError(f"source-directory must contain tracked Git files: {source_directory}")
    return source_directory


def build_release_archives(
    *,
    commit: str,
    prefix: str,
    output_base: Path,
    source_directory: str = ".",
    cwd: Path | None = None,
) -> tuple[Path, ...]:
    """Build ZIP and tar.gz archives with stable text and time metadata."""

    _validate_prefix(prefix)
    repository = (Path.cwd() if cwd is None else Path(cwd)).resolve()
    commit = resolve_commit(repository, commit)
    source_directory = _validate_source_tree(repository, commit, source_directory)
    treeish = commit if source_directory == "." else f"{commit}:{source_directory}"
    supplied_output_base = Path(output_base)
    output_base = (
        supplied_output_base
        if supplied_output_base.is_absolute()
        else repository / supplied_output_base
    )
    output_base = output_base.absolute()
    relative = not supplied_output_base.is_absolute()
    outputs = _preflight_outputs(output_base, repository, relative=relative)

    environment = os.environ.copy()
    environment["TZ"] = "UTC"
    timestamp_result = subprocess.run(
        ("git", "show", "-s", "--format=%ct", commit),
        cwd=repository,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )
    commit_timestamp = timestamp_result.stdout.strip()
    if re.fullmatch(r"[0-9]+", commit_timestamp) is None:
        raise ValueError("commit timestamp must be a non-negative integer")

    output_base.parent.mkdir(parents=True, exist_ok=True)
    _preflight_outputs(output_base, repository, relative=relative)
    try:
        for (archive_format, _), output in zip(
            _ARCHIVE_FORMATS,
            outputs,
            strict=True,
        ):
            subprocess.run(
                (
                    "git",
                    *_GIT_CONFIG,
                    "archive",
                    f"--format={archive_format}",
                    f"--prefix={prefix}",
                    f"--mtime=@{commit_timestamp}",
                    f"--output={output.resolve()}",
                    treeish,
                ),
                cwd=repository,
                env=environment,
                check=True,
            )
    except BaseException:
        for output in outputs:
            output.unlink(missing_ok=True)
        raise

    return outputs


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build reproducible Git source archives.",
    )
    parser.add_argument("--commit", required=True)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--source-directory", default=".")
    parser.add_argument("--output-base", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    build_release_archives(
        commit=args.commit,
        prefix=args.prefix,
        source_directory=args.source_directory,
        output_base=args.output_base,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
