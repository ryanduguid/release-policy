# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Each release gate in the workflows is a direct call to the verified binary."""

from __future__ import annotations

import re
import shlex
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = [*sorted((ROOT / ".github" / "workflows").glob("*.yml")),
           *sorted((ROOT / "scripts").glob("*.sh"))]

# Every gate call, as GATE ARG..., in file order. A call added, dropped,
# moved, renamed, given other arguments or made unable to fail its step
# changes this list.
SOURCE_DIRECTORY_INPUTS = 'release-inputs "$SOURCE_DIRECTORY" "$TAG_PREFIX"'
PYTHON_RELEASE = (
    'release "$GITHUB_REF_NAME" "$GITHUB_SHA" "$GITHUB_REPOSITORY"'
    ' "$VERSION_PARSER" "$VERSION_FILE" "$SOURCE_DIRECTORY" "$TAG_PREFIX"'
)
CALLS = {
    ".github/workflows/publish-archives.yml": [
        f"{SOURCE_DIRECTORY_INPUTS} consumer",
        'archive-release "$GITHUB_REF_NAME" "$GITHUB_SHA" "$GITHUB_REPOSITORY"'
        ' "$ARTIFACT_STEM" "$VERSION_FILE" "$SOURCE_DIRECTORY" "$TAG_PREFIX"',
        'skill-archives "$commit" "${{ steps.inputs.outputs.source-directory }}"'
        ' "$SKILL_ARCHIVES"',
        'main-contains "$expected_commit" "$GITHUB_REPOSITORY"'
        ' "${{ steps.release.outputs.source-directory }}"',
        'no-existing-release "$tag" "$GITHUB_REPOSITORY"',
    ],
    ".github/workflows/release-archive.yml": [
        'main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY"',
        f"{SOURCE_DIRECTORY_INPUTS} consumer",
    ],
    ".github/workflows/release-binary.yml": [
        'main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY"',
        f"{SOURCE_DIRECTORY_INPUTS} consumer",
        'archive-metadata "$ARTIFACT_STEM" VERSION "$SOURCE_DIRECTORY"',
        f"{SOURCE_DIRECTORY_INPUTS} consumer",
        'archive-metadata "$ARTIFACT_STEM" VERSION "$SOURCE_DIRECTORY"',
        f"{SOURCE_DIRECTORY_INPUTS} consumer",
        'archive-release "$GITHUB_REF_NAME" "$GITHUB_SHA" "$GITHUB_REPOSITORY"'
        ' "$ARTIFACT_STEM" VERSION "$SOURCE_DIRECTORY" "$TAG_PREFIX"',
        'main-contains "$EXPECTED_COMMIT" "$GITHUB_REPOSITORY" "$SOURCE_DIRECTORY"',
        'no-existing-release "$TAG" "$GITHUB_REPOSITORY"',
        f"{SOURCE_DIRECTORY_INPUTS} consumer",
        'main-contains "$GITHUB_SHA" "$GITHUB_REPOSITORY" "$source_directory"',
        "clean-tree",
        'archive-metadata "$ARTIFACT_STEM" VERSION "$source_directory"',
        'notes-header "v$version" "$source_directory"',
        'component-identity "$source_directory" "$tag_prefix" "$stem" "artifact-stem"',
    ],
    ".github/workflows/release-python.yml": [
        'main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY"',
        f"{SOURCE_DIRECTORY_INPUTS} source",
        PYTHON_RELEASE,
        f"{SOURCE_DIRECTORY_INPUTS} source",
        PYTHON_RELEASE,
        f"{SOURCE_DIRECTORY_INPUTS} source",
        PYTHON_RELEASE,
        f"{SOURCE_DIRECTORY_INPUTS} source",
        'main-contains "$expected_commit" "$GITHUB_REPOSITORY"'
        ' "${{ needs.candidate.outputs.source-directory }}"',
        'no-existing-release "$tag" "$GITHUB_REPOSITORY"',
    ],
    ".github/workflows/release-skills.yml": [
        'main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY"',
    ],
    "scripts/publish_common.sh": [
        'main-contains "$expected_commit" "$GITHUB_REPOSITORY" "$source_directory"',
    ],
}
GATE_WORD = re.compile(r"\bgates [a-z]")
# The only forms a gate runs in: a plain command, the value of an assignment
# (whose status fails the step) and a pipe into tr, under pipefail.
FORM = re.compile(r'(skills="\$\()?"\$rp" gates (.*?)(\)"| \| tr -d \'\\r\')?')
SHELL_OPERATOR = re.compile(r"[|&;()<>]+")
# The gate functions scripts/gates.sh no longer defines.
REMOVED = re.compile(
    r"\b(?:gate_(?:tag_format|component_identity|annotated_tag|tag_commit_matches"
    r"|notes_header|clean_tree|main_matches|main_contains|no_existing_release)"
    r"|write_release_input_outputs|run_release_gates|run_archive_release_gates"
    r"|derive_archive_metadata|derive_name_version|derive_release_tag"
    r"|validate_skill_archives|expand_skill_archives|is_safe_skill_path"
    r"|_release_policy_gates)\b"
)
BOUNDARY = re.compile(r"(?m)^[ \t]*- name:|^[a-z_]+\(\) \{$")


def steps(text: str) -> list[str]:
    """Each workflow step, or each shell function, as its own block."""
    starts = [m.start() for m in BOUNDARY.finditer(text)] + [len(text)]
    return [text[a:b] for a, b in zip(starts, starts[1:])]


def commands(text: str) -> list[str]:
    """Each line that is not a comment, with its continuation lines joined."""
    found, pending = [], ""
    for raw in text.splitlines():
        line = raw.strip()
        if not pending and line.startswith("#"):
            continue
        if line.endswith("\\"):
            pending += line[:-1]
            continue
        found.append(pending + line)
        pending = ""
    return found


def gate_calls(text: str) -> list[str]:
    """Each gate call in TEXT as GATE ARG..., or as 'not gating: LINE' when
    the shell could carry on past its failure."""
    found = []
    for line in commands(text):
        if not GATE_WORD.search(line):
            continue
        form = FORM.fullmatch(line)
        words = []
        if form and bool(form[1]) == (form[3] == ')"'):
            lexer = shlex.shlex(form[2], posix=False, punctuation_chars=True)
            lexer.whitespace_split = True
            words = list(lexer)
        if not words or any(SHELL_OPERATOR.fullmatch(word) for word in words):
            found.append(f"not gating: {line}")
        else:
            found.append(" ".join(words))
    return found


class GateCallTests(unittest.TestCase):
    def test_every_gate_call_is_pinned_and_exists(self) -> None:
        source = (ROOT / "src" / "cli_gates.rs").read_text(encoding="utf-8")
        table = source.split("const GATES", 1)[1].split("];", 1)[0]
        known = set(re.findall(r'\("([a-z-]+)", \d+, \d+\)', table))
        for path in SOURCES:
            name = path.relative_to(ROOT).as_posix()
            with self.subTest(path=name):
                found = gate_calls(path.read_text(encoding="utf-8"))
                self.assertEqual(found, CALLS.get(name, []))
                self.assertLessEqual({call.split()[0] for call in found}, known)

    def test_a_hidden_swallowed_or_changed_call_does_not_count(self) -> None:
        call = '"$rp" gates main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY"'
        pinned = ['main-matches "$GITHUB_SHA" "$GITHUB_REPOSITORY"']
        self.assertEqual(gate_calls(f"  run: |\n    {call}\n"), pinned)
        self.assertEqual(gate_calls(f"{call} # the main gate\n"), pinned)
        for text in (
            f"# {call}\n",
            f"{call} || true\n",
            f"{call} ||\n  true\n",
            f"{call} \\\n  || true\n",
            f"{call} && echo passed\n",
            f"{call}; echo done\n",
            f"{call} | cat\n",
            f"{call} &\n",
            f"if {call}; then :; fi\n",
            f"! {call}\n",
            f"{call} \"$GITHUB_REF\"\n",
            call.replace("$GITHUB_SHA", "$GITHUB_REF") + "\n",
            call.replace('"$rp"', "release-policy") + "\n",
        ):
            with self.subTest(text=text):
                self.assertNotEqual(gate_calls(text), pinned)

    def test_each_call_runs_the_verified_binary(self) -> None:
        # RELEASE_POLICY_BIN would run a binary nobody checked.
        order = (
            "unset RELEASE_POLICY_BIN",
            "policy/scripts/gates.sh",
            'rp="$(release_policy_bin)"',
            '"$rp" gates ',
        )
        for path in CALLS:
            for block in steps((ROOT / path).read_text(encoding="utf-8")):
                if '"$rp" gates ' not in block:
                    continue
                with self.subTest(path=path, step=block.splitlines()[0].strip()):
                    positions = [block.find(marker) for marker in order]
                    self.assertNotIn(-1, positions)
                    self.assertEqual(positions, sorted(positions))

    def test_printed_metadata_drops_windows_carriage_returns(self) -> None:
        text = (ROOT / ".github/workflows/release-binary.yml").read_text(encoding="utf-8")
        calls = [line for line in commands(text) if "gates archive-metadata " in line]
        self.assertEqual(len(calls), 3)
        for call in calls:
            self.assertTrue(call.endswith(" | tr -d '\\r'"), call)

    def test_no_caller_uses_a_removed_gate_function(self) -> None:
        for path in SOURCES:
            with self.subTest(path=path.name):
                self.assertIsNone(REMOVED.search(path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
