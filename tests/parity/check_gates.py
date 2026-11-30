# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Differential parity harness: .github/ci/check_gates.py vs `release-policy check-gates`.

tests/rust/data/check_gates.json holds the consumers' gate test cases as data.
Each reader case runs through the Python checker's functions and must give the
recorded answer (tests/rust/check_gates.rs holds the Rust library to the same
answers); each CLI case builds its Git fixture and runs both the script and the
binary, which must exit and print exactly as recorded.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess  # nosec B404: the harness runs git, the script and the binary with fixed argument lists
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/ci/check_gates.py"
CORPUS = ROOT / "tests/rust/data/check_gates.json"
IDENTITY = ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false")

SPEC = importlib.util.spec_from_file_location("check_gates", SCRIPT)
assert SPEC is not None and SPEC.loader is not None  # nosec B101: import guard for the module under test
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


def listed(names):
    return None if names is None else sorted(names)


def fake_git(base, head):
    """Answer the checker's git calls from in-memory HEAD^1 and HEAD trees."""
    def git(*args):
        if args[0] == "ls-tree":
            tree = base if args[2] == "HEAD^1" else head
            return args[-1] if args[-1] in tree else ""
        revision, path = args[1].split(":", 1)
        return (base if revision == "HEAD^1" else head)[path]
    return git


def exits(function, *args):
    """Return ("ok", value) or ("error", message) for a call that may sys.exit."""
    try:
        return "ok", function(*args)
    except SystemExit as error:
        return "error", str(error.code)


def reader(case):
    """The Python checker's answer to one reader case."""
    kind = case["kind"]
    if kind == "names":
        parsed = checker.parse_jobs(case["text"])
        return None if parsed is None else {
            "jobs": {job: listed(names) for job, names in parsed[0].items()}, "unreadable": parsed[1]}
    if kind == "possible":
        names = (checker.parse_jobs(case["text"])[0][case["job"]] if "text" in case
                 else None if case["names"] is None else set(case["names"]))
        return checker.possible_context(names, case["context"])
    if kind == "literal":
        return checker.literal_name(case["text"])
    if kind == "job_key":
        return checker.job_key(case["text"])
    if kind == "matrix":
        return listed(checker.matrix_values(case["text"].splitlines(), case["key"]))
    if kind == "modes":
        return listed(checker.workflow_modes(case["text"]))
    if kind == "job_ids":
        status, value = exits(checker.job_ids, case["text"])
        return {status: sorted(value) if status == "ok" else value}
    if kind == "base":
        git = fake_git(case["base"], case.get("head_tree", {}))
        with patch.object(checker, "git", side_effect=git), \
                patch.object(checker, "base_workflow_paths", return_value=[*case["base"], ""]):
            status, value = exits(checker.base_jobs, case["workflow"], case["gate"], case["head"])
        return {status: sorted(value) if status == "ok" else value}
    raise ValueError(f"unknown case kind {kind}")


def run_git(repo, env, *args):
    subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True, timeout=30)  # nosec B603 B607


def write_tree(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))


def fixture(directory, case):
    """Build a case's checkout: no Git, or a merge commit whose first parent holds `base`."""
    root = Path(directory) / "repo"
    root.mkdir()
    env = {key: os.environ[key] for key in ("PATH", "SystemRoot", "TEMP", "TMP") if key in os.environ}
    env.update(HOME=directory, USERPROFILE=directory, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CEILING_DIRECTORIES=directory)
    if case["base"] is None:
        write_tree(root, case["head"])
        return root, env
    run_git(root, env, "init", "--quiet", "--initial-branch=main")
    run_git(root, env, "config", "core.autocrlf", "false")
    write_tree(root, case["base"])
    run_git(root, env, "add", "--all")
    run_git(root, env, *IDENTITY, "commit", "--quiet", "--allow-empty", "-m", "Base fixture")
    run_git(root, env, "checkout", "--quiet", "-b", "change")
    for name in case["base"]:
        (root / name).unlink()
    write_tree(root, case["head"])
    run_git(root, env, "add", "--all")
    run_git(root, env, *IDENTITY, "commit", "--quiet", "--allow-empty", "-m", "Head fixture")
    run_git(root, env, "checkout", "--quiet", "main")
    run_git(root, env, *IDENTITY, "commit", "--quiet", "--allow-empty", "-m", "Advance fixture")
    run_git(root, env, *IDENTITY, "merge", "--quiet", "--no-ff", "change", "-m", "Merge fixture")
    return root, env


def cli(case, command):
    """Run one CLI case with `command` (the script or the binary) and return what it did."""
    with tempfile.TemporaryDirectory() as directory:
        root, env = fixture(directory, case)
        env.update(case["env"])
        result = subprocess.run([*command, *case["args"]], cwd=root, env=env,  # nosec B603
                                capture_output=True, text=True, timeout=30)
    stderr = result.stderr
    # Python 3.15 words CalledProcessError differently, so such cases record a prefix.
    if case.get("stderr_prefix") and stderr.startswith(case["stderr_prefix"]):
        stderr = case["stderr_prefix"]
    return {"code": result.returncode, "stdout": result.stdout, "stderr": stderr}


def runs_here(case):
    return case["kind"] != "cli" or not case.get("posix") or os.name != "nt"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path, help="the built release-policy binary")
    args = parser.parse_args(argv)
    script = [sys.executable, "-I", str(SCRIPT)]
    binary = [str(args.binary.resolve()), "check-gates"]
    cases = json.loads(CORPUS.read_text(encoding="utf-8"))
    differences = compared = 0
    for case in filter(runs_here, cases):
        compared += 1
        answers = {"python": cli(case, script), "rust": cli(case, binary)} if case["kind"] == "cli" else {
            "python": reader(case)}
        for source, answer in answers.items():
            if answer != case["expected"]:
                differences += 1
                print(f"{case['name']} ({source}): expected {case['expected']!r}, got {answer!r}")
    print(f"check_gates: {compared} inputs compared, {differences} unexplained differences")
    return 1 if differences else 0


if __name__ == "__main__":
    sys.exit(main())
