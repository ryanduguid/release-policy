# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Each release gate in the workflows is a direct call to the verified binary."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Every gate call, in file order. A call added, dropped, moved or renamed
# changes this list.
CALLS = {
    ".github/workflows/publish-archives.yml": [
        "release-inputs", "archive-release", "skill-archives", "main-contains",
        "no-existing-release",
    ],
    ".github/workflows/release-archive.yml": ["main-matches", "release-inputs"],
    ".github/workflows/release-binary.yml": [
        "main-matches", "release-inputs", "archive-metadata", "release-inputs",
        "archive-metadata", "release-inputs", "archive-release", "main-contains",
        "no-existing-release", "release-inputs", "main-contains", "clean-tree",
        "archive-metadata", "notes-header", "component-identity",
    ],
    ".github/workflows/release-python.yml": [
        "main-matches", "release-inputs", "release", "release-inputs", "release",
        "release-inputs", "release", "release-inputs", "main-contains",
        "no-existing-release",
    ],
    ".github/workflows/release-skills.yml": ["main-matches"],
    "scripts/publish_common.sh": ["main-contains"],
}
CALL = re.compile(r'"\$rp" gates ([a-z-]+)')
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


class GateCallTests(unittest.TestCase):
    def test_every_gate_call_is_pinned_and_exists(self) -> None:
        source = (ROOT / "src" / "cli_gates.rs").read_text(encoding="utf-8")
        table = source.split("const GATES", 1)[1].split("];", 1)[0]
        known = set(re.findall(r'\("([a-z-]+)", \d+, \d+\)', table))
        for path, expected in CALLS.items():
            with self.subTest(path=path):
                found = CALL.findall((ROOT / path).read_text(encoding="utf-8"))
                self.assertEqual(found, expected)
                self.assertLessEqual(set(found), known)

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
        calls = re.findall(r'"\$rp" gates archive-metadata [^\n]*', text)
        self.assertEqual(len(calls), 3)
        for call in calls:
            self.assertTrue(call.endswith(" | tr -d '\\r'"), call)

    def test_no_caller_uses_a_removed_gate_function(self) -> None:
        paths = [*sorted((ROOT / ".github" / "workflows").glob("*.yml")),
                 *sorted((ROOT / "scripts").glob("*.sh"))]
        for path in paths:
            with self.subTest(path=path.name):
                self.assertIsNone(REMOVED.search(path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
