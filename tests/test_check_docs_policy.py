# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_docs_policy as dp  # noqa: E402


def _write(base: Path, rel: str, text: str) -> Path:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        text=True,
        capture_output=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git(repo: Path) -> None:
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "commit.gpgsign", "false")


def _valid_doc(title: str = "Guide", extra: str = "") -> str:
    return (
        f"# {title}\n\n"
        "## Purpose\nText.\n\n"
        "## **Overview**\nText.\n\n"
        "## `Related` _docs_\nText.\n\n"
        "## ~Notes~\nText.\n"
        f"{extra}"
    )


def _base_config(**overrides: object) -> dict[str, object]:
    cfg: dict[str, object] = {
        "version": 1,
        "profile": "core",
        "docs_root": "docs",
        "root_index": "docs/INDEX.md",
        "folder_index": "INDEX.md",
        "required_paths": ["README.md", "docs/INDEX.md"],
        "index_exempt_directories": ["stubs"],
        "section_exemptions": ["docs/adr/**"],
        "required_sections": ["Purpose", "Overview", "Related docs", "Notes"],
        "coverage": [{"paths": ["src/**"], "docs": ["docs/guide.md"]}],
        "change_rules": [{"paths": ["src/**"], "docs": ["docs/guide.md"]}],
    }
    cfg.update(overrides)
    return cfg


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = dp.main(argv)
    return code, out.getvalue(), err.getvalue()


class CheckDocsPolicyTests(unittest.TestCase):
    def _make_clean_repo(self, tmp: Path) -> Path:
        _write(tmp, "README.md", "# Repo\n")
        _write(tmp, "src/app.py", "x = 1\n")
        _write(
            tmp,
            "docs/INDEX.md",
            "# Docs\n- [Guide](guide.md)\n- [Sub](sub/INDEX.md)\n- [ADR](adr/INDEX.md)\n",
        )
        _write(
            tmp,
            "docs/guide.md",
            _valid_doc(
                "Guide",
                "[README](../README.md) [ext](https://example.com) [frag](#purpose) [q](?v=1)\n",
            ),
        )
        _write(tmp, "docs/sub/INDEX.md", "# Sub\n- [Topic](topic.md)\n")
        _write(tmp, "docs/sub/topic.md", _valid_doc("Topic"))
        _write(tmp, "docs/adr/INDEX.md", "# ADRs\n- [0001](0001.md)\n")
        _write(tmp, "docs/adr/0001.md", "# ADR 1\nNo required sections.\n")
        _write(tmp, "docs/stubs/draft.md", _valid_doc("Draft"))
        _write(tmp, "docs/.hidden/note.md", "# Hidden\n")
        _write(tmp, "docs-standard.json", json.dumps(_base_config(), indent=2) + "\n")
        return tmp

    def test_clean_repo_passes_text_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._make_clean_repo(Path(td))
            code, out, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertEqual(out, "documentation check: passed (core)\n")

            code, out, err = _run_cli(["--repo", str(repo), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            payload = json.loads(out)
            self.assertEqual(payload["schema"], dp.SCHEMA)
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["findings"], [])
            self.assertEqual(payload["baselined_findings"], 0)
            self.assertEqual(payload["stale_baseline_entries"], 0)

            for owner in ("docs/*.md", "docs/gu?de.md"):
                coverage = [{"paths": ["src/**"], "docs": [owner]}]
                _write(repo, "docs-standard.json", json.dumps(_base_config(coverage=coverage)))
                self.assertEqual(_run_cli(["--repo", str(repo)])[0], 0)

            # Minimal config omitting optional keys exercises defaults
            minimal = {
                "version": 1,
                "profile": "minimal",
                "docs_root": "docs",
                "root_index": "docs/INDEX.md",
                "folder_index": "INDEX.md",
            }
            _write(repo, "minimal.json", json.dumps(minimal))
            code, out, err = _run_cli(["--repo", str(repo), "--config", "minimal.json"])
            self.assertEqual(code, 1)  # adr/0001.md lacks sections without section_exemptions
            self.assertEqual(err, "")

    def test_glob_match(self) -> None:
        self.assertTrue(dp.glob_match("[abc]*.md", "[abc]*"))
        self.assertFalse(dp.glob_match("a.md", "[abc]*"))
        self.assertTrue(dp.glob_match("a/b/c.md", "a/**/c.md"))
        self.assertTrue(dp.glob_match("a/c.md", "a/**/c.md"))
        self.assertTrue(dp.glob_match("a/x/y/z/c.md", "a/**/**/c.md"))
        self.assertTrue(dp.glob_match("foo.md", "f?o.*"))
        self.assertTrue(dp.glob_match("abcd", "a*d*"))
        self.assertTrue(dp.glob_match("abcbd", "a*b*d"))
        self.assertFalse(dp.glob_match("a/b.md", "*.md"))
        self.assertFalse(dp.glob_match("abc", "a*x"))
        self.assertFalse(dp.glob_match("abc", "ab"))

    def test_markdown_parsing_fences_inline_code_and_links(self) -> None:
        self.assertEqual(dp.parse_markdown("text\u2028## Purpose")[0], set())
        md = (
            "# \t  Real Heading ###\n"
            "```markdown\n"
            "## Fake In Fence\n"
            "[broken](nope.md)\n"
            "```\n"
            "   ~~~\n"
            "## Fake Tilde\n"
            "   ~~~~  \n"
            "Inline `## Fake` and ``[nope](x.md)`` and ``a`b`` and unclosed ``tick\n"
            "Links: [angle](<a%20b.md>) [title](b.md \"Title\") [sq](c.md 'T') "
            "[hash](#sec) [proto](//ex.com/a) [http](https://ex.com) [q](?x=1) "
            "[empty]( ) [esc](../../outside.md) [abs](/etc/passwd)\n"
        )
        hs, links = dp.parse_markdown(md)
        self.assertEqual(hs, {"real heading"})
        self.assertEqual(
            links,
            [
                "a%20b.md",
                "b.md",
                "c.md",
                "#sec",
                "//ex.com/a",
                "https://ex.com",
                "?x=1",
                "",
                "../../outside.md",
                "/etc/passwd",
            ],
        )

    def test_inline_code_edge_backtick_runs(self) -> None:
        # Triggers the while-loop where a closer has adjacent backticks
        self.assertEqual(dp._strip_inline_code("`a```b` ok"), " ok")
        self.assertEqual(dp._strip_inline_code("``a```b`` ok"), " ok")

    def test_all_audit_findings_and_missing_docs_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "src/a.py", "1\n")
            _write(repo, "docs/INDEX.md", "# Index\n[esc](../../outside.md)\n")
            _write(repo, "docs/orphan.md", "# Orphan\n[missing](missing.md)\n[abs](/abs.md)\n")
            _write(repo, "docs/no_index/child.md", "# Child\n")
            _write(repo, "docs/unlinked_dir/INDEX.md", "# Dir\n")
            _write(repo, "docs/notes.txt", "ignored non-md\n")
            _write(repo, "node_modules/skip.md", "# Skipped\n")
            _write(repo, "docs/target/skip.md", "# Skipped\n")
            cfg = _base_config(
                coverage=[
                    {"paths": ["missing/**"], "docs": ["docs/none.md"]},
                    {"paths": ["src/**"], "docs": ["docs/missing_owner.md"]},
                ]
            )
            _write(repo, "docs-standard.json", json.dumps(cfg))
            code, out, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 1)
            self.assertEqual(err, "")
            for expected in [
                "missing-required-path: README.md",
                "missing-index: docs/no_index/INDEX.md",
                "unindexed-document: docs/orphan.md",
                "unindexed-folder: docs/unlinked_dir",
                "broken-link: docs/INDEX.md: target escapes repository: ../../outside.md",
                "broken-link: docs/orphan.md: target does not exist: missing.md",
                "broken-link: docs/orphan.md: target escapes repository: /abs.md",
                "missing-section: docs/orphan.md: missing section: Purpose",
                "missing-coverage-owner: coverage[2]",
            ]:
                self.assertIn(expected, out)

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write(repo, "docs-standard.json", json.dumps(_base_config(coverage=[])))
            code, out, _ = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 1)
            self.assertIn("missing-docs-root: docs", out)

    def test_baseline_write_suppress_stale_and_atomic_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._make_clean_repo(Path(td))
            _write(repo, "docs/orphan.md", "# Orphan\n")
            cfg = _base_config(baseline="baselines/docs-baseline.json")
            _write(repo, "docs-standard.json", json.dumps(cfg))

            # Write baseline into non-existent parent dir
            code, out, err = _run_cli(
                ["--repo", str(repo), "--write-baseline", "baselines/docs-baseline.json"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertIn("wrote 5 finding(s) to baselines/docs-baseline.json", out)

            # Now passes with baselined legacy findings
            code, out, _ = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 0)
            self.assertIn("5 baselined legacy finding(s)", out)

            # Add one new finding -> fails with both new + baselined count
            _write(repo, "docs/extra.md", _valid_doc("Extra"))
            code, out, _ = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 1)
            self.assertIn("1 new finding(s), 5 baselined", out)

            # Fix all findings -> passes with stale baseline entries (plural)
            (repo / "docs/extra.md").unlink()
            (repo / "docs/orphan.md").unlink()
            code, out, _ = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 0)
            self.assertIn("5 stale baseline entries", out)

            # Single stale baseline entry (singular)
            _write(
                repo,
                "baselines/docs-baseline.json",
                json.dumps(
                    {
                        "version": 1,
                        "findings": [{"code": "c", "path": "p", "message": "m"}],
                    }
                ),
            )
            code, out, _ = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 0)
            self.assertIn("1 stale baseline entry", out)

            # Atomic temp cleanup when os.replace raises
            with mock.patch("os.replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    dp.write_baseline(repo / "baselines/fail.json", [])
            self.assertEqual(list((repo / "baselines").glob(".docs-baseline-*")), [])

    def test_changed_from_and_working_tree_and_mutual_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._make_clean_repo(Path(td))
            _init_git(repo)
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            base = _git(repo, "rev-parse", "HEAD")

            # Mutually exclusive flags
            code, _, err = _run_cli(
                ["--repo", str(repo), "--changed-from", base, "--working-tree"]
            )
            self.assertEqual(code, 2)
            self.assertIn("cannot be used together", err)

            # Commit code change without doc change -> fails --changed-from
            _write(repo, "src/app.py", "x = 2\n")
            _git(repo, "add", "src/app.py")
            _git(repo, "commit", "-m", "code only")
            code, out, _ = _run_cli(["--repo", str(repo), "--changed-from", base])
            self.assertEqual(code, 1)
            self.assertIn("missing-documentation-impact: change_rules[1]", out)

            # Commit doc change -> passes --changed-from
            _write(repo, "docs/guide.md", _valid_doc("Guide", "Updated.\n"))
            _git(repo, "add", "docs/guide.md")
            _git(repo, "commit", "-m", "doc update")
            code, out, _ = _run_cli(["--repo", str(repo), "--changed-from", base])
            self.assertEqual(code, 0)

            # Uncommitted untracked code file -> fails --working-tree
            _write(repo, "src/new_mod.py", "y = 1\n")
            code, out, _ = _run_cli(["--repo", str(repo), "--working-tree"])
            self.assertEqual(code, 1)
            self.assertIn("src/new_mod.py", out)

            # Invalid revisions
            for bad in ["", "-bad", "deadbeef" * 5]:
                code, _, err = _run_cli(["--repo", str(repo), f"--changed-from={bad}"])
                self.assertEqual(code, 2)
                self.assertIn("revision is not a commit", err)

            # Git command failure error handling
            with mock.patch("subprocess.run") as mrun:
                mrun.return_value = subprocess.CompletedProcess([], 1, b"", b"")
                with self.assertRaisesRegex(ValueError, "git diff failed"):
                    dp._run_git_bytes(repo, ["diff"])
                mrun.return_value = subprocess.CompletedProcess([], 1, b"", b"boom")
                with self.assertRaisesRegex(ValueError, "boom"):
                    dp._run_git_bytes(repo, ["diff"])

    def test_missing_repository_is_rejected_before_baseline_creation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing"
            code, _, err = _run_cli(["--repo", str(missing), "--write-baseline", "probe.json"])
            self.assertEqual(code, 2)
            self.assertIn("--repo must name an existing directory", err)
            self.assertFalse(missing.exists())

    def test_empty_repository_never_selects_the_working_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._make_clean_repo(Path(td))
            probe = repo / "probe.json"
            probe.write_bytes(b"keep")
            with contextlib.chdir(repo):
                code, _, err = _run_cli(["--repo", "", "--write-baseline", "probe.json"])
            self.assertEqual(probe.read_bytes(), b"keep")
            self.assertEqual(code, 2)
            self.assertIn("--repo must name an existing directory", err)

    @unittest.skipIf(os.name == "nt", "requires POSIX symlinks")
    def test_broken_parent_traversal_cannot_supply_an_index_entry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._make_clean_repo(Path(td))
            (repo / "bad").symlink_to("README.md/x/..")
            (repo / "bad-guide").symlink_to("docs/guide.md/x/..")
            _write(repo, "docs/guide.md", _valid_doc("Guide", "[broken](../bad)"))
            index = repo / "docs/INDEX.md"
            _write(repo, "docs/INDEX.md", index.read_text(encoding="utf-8").replace("(guide.md)", "(../bad-guide)"))
            code, out, _ = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 1)
            self.assertIn("broken-link: docs/guide.md: target does not exist: ../bad", out)
            self.assertIn("broken-link: docs/INDEX.md: target does not exist: ../bad-guide", out)
            self.assertIn("unindexed-document: docs/guide.md:", out)
            (repo / "cycle").symlink_to("cycle")
            (repo / "self").symlink_to("missing/../self")
            _write(repo, "docs/guide.md", _valid_doc("Guide", "[broken](../bad/../cycle)"))
            code, out, _ = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 1)
            self.assertIn("broken-link: docs/guide.md: target does not exist: ../bad/../cycle", out)
            _write(repo, "docs/guide.md", _valid_doc("Guide", "[broken](../self)"))
            code, out, _ = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 1)
            self.assertIn("broken-link: docs/guide.md: target does not exist: ../self", out)
            sentinel = _write(repo, "probe.json", "keep")
            for link in ("../cycle", "../cycle/../.."):
                _write(repo, "docs/guide.md", _valid_doc("Guide", f"[loop]({link})"))
                self.assertEqual(_run_cli(["--repo", str(repo), "--write-baseline", "probe.json"])[0], 2)
                self.assertEqual(sentinel.read_bytes(), b"keep")

    def test_encoded_nul_in_a_link_is_a_finding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._make_clean_repo(Path(td))
            _write(repo, "docs/guide.md", _valid_doc("Guide", "[bad](bad%00.md)"))
            code, out, _ = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 1)
            self.assertIn("broken-link: docs/guide.md: target does not exist: bad%00.md", out)

    def test_non_unicode_finding_keys_preserve_native_units(self) -> None:
        self.assertEqual(dp._finding_path("docs/\ufffd.md"), "docs/\ufffd.md")
        with mock.patch.object(os, "name", "nt"):
            self.assertEqual(dp._finding_path("a/\ud800"), "//utf16/61002f0000d8")
        if os.name != "nt":
            self.assertEqual(dp._finding_path("a/\udce2\udc82"), "//bytes/612fe282")

    def test_unreadable_directories_do_not_pass_silently(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._make_clean_repo(Path(td).resolve())
            scandir = os.scandir

            def scan(path):
                if Path(path) == blocked:
                    raise PermissionError("unreadable")
                return scandir(path)

            for blocked in (repo / "docs", repo / "src"):
                with self.subTest(blocked=blocked), mock.patch("os.scandir", side_effect=scan):
                    code, _, err = _run_cli(["--repo", str(repo)])
                    self.assertEqual(code, 2)
                    self.assertIn("unreadable", err)

    @unittest.skipIf(os.name == "nt", "requires POSIX links and FIFOs")
    def test_only_read_regular_documents_in_the_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._make_clean_repo(Path(td))
            args = ["--repo", str(repo)]
            for link in ("docs/.note.md", "docs/sub/INDEX.md", "docs/archive", "docs-standard.json"):
                with self.subTest(link=link):
                    path = repo / link
                    path.unlink(missing_ok=True)
                    path.symlink_to(repo / "docs")
                    code, _, err = _run_cli(args)
                    self.assertEqual(code, 2)
                    self.assertIn("symbolic links", err)
                    path.unlink()
                    self._make_clean_repo(repo)
            (repo / "owner.md").symlink_to("missing")
            coverage = [{"paths": ["src/**"], "docs": ["owner.md"]}]
            _write(repo, "docs-standard.json", json.dumps(_base_config(coverage=coverage)))
            self.assertEqual(_run_cli(args)[0], 2)
            self._make_clean_repo(repo)
            os.mkfifo(repo / "docs/pipe.md")
            code, _, err = _run_cli(args)
            self.assertEqual(code, 2)
            self.assertIn("regular file", err)

    def test_impact_survives_rename_deletion_and_legacy_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._make_clean_repo(Path(td))
            args = ["--repo", str(repo)]
            for newline in ("\r", "\r\n"):
                guide = _valid_doc("Jericho").replace("## Purpose", "## Purpose ###")
                _write(repo, "docs/guide.md", guide.replace("\n", newline))
                self.assertEqual(_run_cli(args)[0], 0)
            _init_git(repo)
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "initial")
            base = _git(repo, "rev-parse", "HEAD")
            _git(repo, "mv", "src/app.py", "app.py")
            _git(repo, "rm", "docs/guide.md")
            working = [*args, "--working-tree"]
            self.assertIn("changes to src/app.py", _run_cli(working)[1])
            _git(repo, "commit", "-m", "move source and remove guide")
            committed = [*args, "--changed-from", base]
            self.assertIn("changes to src/app.py", _run_cli(committed)[1])
            code, _, _ = _run_cli([*committed, "--write-baseline", "legacy.json"])
            self.assertEqual(code, 0)
            baseline = json.loads((repo / "legacy.json").read_text(encoding="utf-8"))
            self.assertTrue(baseline["findings"])
            self.assertNotIn("missing-documentation-impact", str(baseline))
            baseline["findings"].append({
                "code": "missing-documentation-impact", "path": "change_rules[1]",
                "message": "changes to src/app.py require one of: docs/guide.md",
            })
            _write(repo, "legacy.json", json.dumps(baseline))
            _write(repo, "docs-standard.json", json.dumps(_base_config(baseline="legacy.json")))
            code, out, _ = _run_cli(committed)
            self.assertEqual(code, 1)
            self.assertIn("missing-documentation-impact", out)
            _write(repo, "src/new.py", "pass\n")
            _write(repo, "docs/guide.md", _valid_doc())
            self.assertEqual(_run_cli(working)[0], 0)
            self.assertIn("missing-documentation-impact", _run_cli(committed)[1])
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "update guide")
            (repo / "docs/guide.md").unlink()
            code, out, _ = _run_cli(committed)
            self.assertEqual(code, 0)
            self.assertNotIn("missing-documentation-impact", out)
            _git(repo, "mv", "app.py", "src/back.py")
            self.assertIn("changes to src/back.py", _run_cli(working)[1])

    @unittest.skipUnless(sys.platform == "linux", "the reusable workflow runs on Ubuntu")
    def test_workflow_wraps_checker_output_and_preserves_status(self) -> None:
        workflow = (ROOT / ".github/workflows/docs-policy.yml").read_text(encoding="utf-8")
        step = textwrap.dedent(workflow.rsplit("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as td:
            repo = self._make_clean_repo(Path(td) / "consumer")
            scripts = Path(td) / "policy/scripts"
            scripts.mkdir(parents=True)
            shutil.copy(ROOT / "scripts/check_docs_policy.py", scripts)
            _write(repo, "docs-standard.json", json.dumps(_base_config(profile="first\n::notice::profile")))
            _write(repo, "finding.json", json.dumps(_base_config(required_paths=["missing.md"])))
            for config, expected in [("docs-standard.json", 0), ("finding.json", 1), ("missing.json", 2)]:
                result = subprocess.run(
                    ["bash", "-c", step], cwd=repo, text=True, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, check=False,
                    env=dict(os.environ, DOCS_CONFIG=config, DOCS_CHANGED_FROM="", DOCS_JSON="false"),
                )
                self.assertEqual(result.returncode, expected, result.stdout)
                lines = result.stdout.splitlines()
                self.assertRegex(lines[0], r"^::stop-commands::[a-f0-9-]{36}$")
                self.assertEqual(lines[-1], f"::{lines[0].split('::')[-1]}::")
                message = ("::notice::profile", "missing-required-path", "missing configuration")[expected]
                self.assertIn(message, "\n".join(lines[1:-1]))

    def test_config_and_baseline_validation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td).resolve()

            # Missing config
            code, _, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("missing configuration", err)

            # Escaping/empty config path
            for bad_path in ["", "../escape.json", "/abs.json"]:
                code, _, err = _run_cli(["--repo", str(repo), "--config", bad_path])
                self.assertEqual(code, 2)

            # Duplicate JSON key
            _write(repo, "docs-standard.json", '{"version": 1, "version": 1}')
            code, _, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("duplicate JSON key: version", err)

            # Non-object root
            _write(repo, "docs-standard.json", "[]")
            code, _, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("configuration root must be an object", err)

            # Unknown field
            _write(repo, "docs-standard.json", json.dumps(_base_config(extra_key=1)))
            code, _, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("unknown field(s)", err)

            # Boolean version (True == 1 in Python!)
            _write(repo, "docs-standard.json", json.dumps(_base_config(version=True)))
            code, _, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("unsupported configuration version", err)

            # Missing required string
            _write(repo, "docs-standard.json", json.dumps(_base_config(profile="")))
            code, _, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("profile must be a non-empty string", err)

            # Bad folder_index
            _write(repo, "docs-standard.json", json.dumps(_base_config(folder_index="a/b.md")))
            code, _, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("folder_index must be a single file name", err)

            # Bad baseline field
            _write(repo, "docs-standard.json", json.dumps(_base_config(baseline="")))
            code, _, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("baseline must be a non-empty string", err)

            # Bad strings list
            _write(repo, "docs-standard.json", json.dumps(_base_config(required_paths="x")))
            code, _, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("required_paths must contain non-empty strings", err)

            # Bad mapping rules
            for bad_cov, msg in [
                ("nope", "coverage must be an array"),
                ([1], "coverage[1] must be an object"),
                ([{"paths": ["a"], "docs": []}], "coverage[1] requires paths and docs"),
            ]:
                _write(repo, "docs-standard.json", json.dumps(_base_config(coverage=bad_cov)))
                code, _, err = _run_cli(["--repo", str(repo)])
                self.assertEqual(code, 2)
                self.assertIn(msg, err)

            # Baseline file validation errors
            _write(repo, "docs-standard.json", json.dumps(_base_config(baseline="b.json")))
            code, _, err = _run_cli(["--repo", str(repo)])
            self.assertEqual(code, 2)
            self.assertIn("missing documentation baseline", err)

            for content, msg in [
                ("[]", "unsupported documentation baseline"),
                ('{"version": true, "findings": []}', "unsupported documentation baseline"),
                ('{"version": 1, "findings": "no"}', "findings must be an array"),
                ('{"version": 1, "findings": [1]}', "finding 1 must be an object"),
                ('{"version": 1, "findings": [{"code": "a"}]}', "finding 1 is incomplete"),
            ]:
                _write(repo, "b.json", content)
                code, _, err = _run_cli(["--repo", str(repo)])
                self.assertEqual(code, 2)
                self.assertIn(msg, err)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
