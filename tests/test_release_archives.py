# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from tests.test_skill_workflows import YAML_KEY, YamlContractAssertions  # noqa: E402

import build_release_archives as release_archives  # noqa: E402
import build_skill_bundle as skill_bundle  # noqa: E402

# The consumer-facing adapter takes no version-file input; the privileged core
# it calls keeps its own, defaulted to VERSION.
ADAPTER_INPUTS = ("artifact-stem", "source-directory", "tag-prefix", "required-checks")
CORE_INPUTS = (
    "required-checks",
    "artifact-stem",
    "source-directory",
    "tag-prefix",
    "version-file",
    "skill-archives",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _zip_files(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {
            item.filename: archive.read(item.filename)
            for item in archive.infolist()
            if not item.is_dir()
        }


def _tar_files(path: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    with tarfile.open(path, "r:gz") as archive:
        for item in archive.getmembers():
            if not item.isfile():
                continue
            stream = archive.extractfile(item)
            if stream is None:
                raise AssertionError(f"could not read {item.name}")
            files[item.name] = stream.read()
    return files


def publication_shell_code(entry: str) -> str:
    """The trusted publication code: the family entry script and the core it sources.

    `scripts/publish_common.sh` holds the draft, upload, inspection and
    publication sequence both families run; the entry script holds only that
    family's assets. Every assertion below is about the pair.
    """
    return (ROOT / "scripts" / entry).read_text(encoding="utf-8") + (
        ROOT / "scripts" / "publish_common.sh"
    ).read_text(encoding="utf-8")


class ReleaseArchiveBuilderTests(unittest.TestCase):
    def test_parser_defaults_to_the_repository_root(self) -> None:
        arguments = release_archives._parser().parse_args(
            ["--commit", "HEAD", "--prefix", "example/", "--output-base", "dist/example"]
        )

        self.assertEqual(".", arguments.source_directory)

    def test_builder_pins_git_conversion_and_timezone(self) -> None:
        with TemporaryDirectory() as temporary, mock.patch.object(
            release_archives.subprocess,
            "run",
        ) as run:
            run.side_effect = (
                subprocess.CompletedProcess(["git", "rev-parse"], 0, stdout="a" * 40 + "\n"),
                subprocess.CompletedProcess(
                    ["git", "show"], 0, stdout="1234567890\n", stderr=""
                ),
                subprocess.CompletedProcess(["git", "archive"], 0),
                subprocess.CompletedProcess(["git", "archive"], 0),
            )
            outputs = release_archives.build_release_archives(
                commit="deadbeef",
                prefix="example-1.2.3/",
                output_base=Path(temporary) / "dist" / "example-1.2.3",
                cwd=ROOT,
            )

        self.assertEqual(4, run.call_count)
        self.assertEqual(
            ("git", "show", "-s", "--format=%ct", "a" * 40),
            run.call_args_list[1].args[0],
        )
        self.assertEqual(
            ("example-1.2.3.zip", "example-1.2.3.tar.gz"),
            tuple(path.name for path in outputs),
        )
        for call in run.call_args_list[2:]:
            self.assertEqual(
                (
                    "git",
                    "-c",
                    "core.autocrlf=false",
                    "-c",
                    "core.eol=lf",
                    "archive",
                ),
                call.args[0][:6],
            )
            self.assertEqual("UTC", call.kwargs["env"]["TZ"])
            self.assertEqual(ROOT, call.kwargs["cwd"])
            self.assertTrue(call.kwargs["check"])
            self.assertIn("--mtime=@1234567890", call.args[0])

    def test_builder_rejects_a_non_numeric_commit_timestamp(self) -> None:
        with TemporaryDirectory() as temporary, mock.patch.object(
            release_archives.subprocess,
            "run",
            side_effect=[
                subprocess.CompletedProcess(["git", "rev-parse"], 0, stdout="a" * 40),
                subprocess.CompletedProcess(["git", "show"], 0, stdout="not-a-timestamp\n"),
            ],
        ), self.assertRaisesRegex(ValueError, "timestamp"):
            release_archives.build_release_archives(
                commit="deadbeef",
                prefix="example-1.2.3/",
                output_base=Path(temporary) / "dist" / "example-1.2.3",
                cwd=ROOT,
            )

    def test_repeated_archives_are_identical_and_formats_agree(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            with mock.patch.dict(os.environ, {"TZ": "Australia/Sydney"}):
                first = release_archives.build_release_archives(
                    commit="HEAD",
                    prefix="release-test/",
                    output_base=root / "first" / "release-test",
                    cwd=ROOT,
                )
            with mock.patch.dict(os.environ, {"TZ": "Pacific/Auckland"}):
                second = release_archives.build_release_archives(
                    commit="HEAD",
                    prefix="release-test/",
                    output_base=root / "second" / "release-test",
                    cwd=ROOT,
                )

            self.assertEqual(
                tuple(_sha256(path) for path in first),
                tuple(_sha256(path) for path in second),
            )
            self.assertEqual(_zip_files(first[0]), _tar_files(first[1]))
            self.assertTrue(
                all(name.startswith("release-test/") for name in _zip_files(first[0]))
            )

    def test_component_archive_contains_only_the_selected_tracked_tree(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "--quiet", "-b", "main"], cwd=root, check=True)
            subprocess.run(
                ["git", "config", "user.email", "test@example.invalid"],
                cwd=root,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Release Policy Test"],
                cwd=root,
                check=True,
            )
            # git commit otherwise spawns `git maintenance run --auto`, which
            # detaches on current Git and can still be writing into .git while
            # the temporary directory is removed.
            subprocess.run(
                ["git", "config", "maintenance.auto", "false"], cwd=root, check=True
            )
            (root / "root.txt").write_text("root\n", encoding="utf-8")
            component = root / "packages" / "example-tool"
            component.mkdir(parents=True)
            (component / "VERSION").write_text("1.2.3\n", encoding="utf-8")
            (component / "source.txt").write_text("component\n", encoding="utf-8")
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            subprocess.run(
                ["git", "commit", "--quiet", "-m", "fixture"],
                cwd=root,
                check=True,
            )

            outputs = release_archives.build_release_archives(
                commit="HEAD",
                prefix="example-tool-1.2.3/",
                source_directory="packages/example-tool",
                output_base=root / "dist" / "example-tool-1.2.3",
                cwd=root,
            )

            expected = {
                "example-tool-1.2.3/VERSION": b"1.2.3\n",
                "example-tool-1.2.3/source.txt": b"component\n",
            }
            self.assertEqual(expected, _zip_files(outputs[0]))
            self.assertEqual(expected, _tar_files(outputs[1]))

    def test_component_archive_rejects_unsafe_untracked_file_and_symlink_paths(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "--quiet", "-b", "main"], cwd=root, check=True)
            subprocess.run(
                ["git", "config", "user.email", "test@example.invalid"],
                cwd=root,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Release Policy Test"],
                cwd=root,
                check=True,
            )
            # No detached auto-maintenance after the commit; see the test above.
            subprocess.run(
                ["git", "config", "maintenance.auto", "false"], cwd=root, check=True
            )
            tracked = root / "packages" / "tracked"
            tracked.mkdir(parents=True)
            (tracked / "source.txt").write_text("tracked\n", encoding="utf-8")
            (root / "tracked-file.txt").write_text("file\n", encoding="utf-8")
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            subprocess.run(
                ["git", "commit", "--quiet", "-m", "fixture"],
                cwd=root,
                check=True,
            )
            untracked = root / "packages" / "untracked"
            untracked.mkdir()
            (untracked / "source.txt").write_text("untracked\n", encoding="utf-8")

            cases = (
                "",
                str(root.resolve()),
                "/abs/escape",
                "C:/escape",
                "bad\x01dir",
                "../escape",
                "packages\\tracked",
                "packages/bad name",
                "packages/untracked",
                "tracked-file.txt",
            )
            for index, source_directory in enumerate(cases):
                with self.subTest(source_directory=source_directory), self.assertRaises(
                    ValueError
                ):
                    release_archives.build_release_archives(
                        commit="HEAD",
                        prefix="safe/",
                        source_directory=source_directory,
                        output_base=root / "dist" / f"unsafe-{index}",
                        cwd=root,
                    )

            link = root / "packages" / "linked"
            try:
                link.symlink_to(tracked, target_is_directory=True)
            except OSError as error:
                self.skipTest(f"directory symlinks are unavailable: {error}")
            with self.assertRaises(ValueError):
                release_archives.build_release_archives(
                    commit="HEAD",
                    prefix="safe/",
                    source_directory="packages/linked",
                    output_base=root / "dist" / "linked",
                    cwd=root,
                )

    def test_builder_refuses_unsafe_prefixes_and_existing_outputs(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            for prefix in ("absolute", "/absolute/", "../escape/", "safe/../escape/"):
                with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                    release_archives.build_release_archives(
                        commit="HEAD",
                        prefix=prefix,
                        output_base=root / "archive",
                        cwd=ROOT,
                    )

            existing = root / "existing.zip"
            existing.write_bytes(b"keep")
            with self.assertRaises(FileExistsError):
                release_archives.build_release_archives(
                    commit="HEAD",
                    prefix="safe/",
                    output_base=root / "existing",
                    cwd=ROOT,
                )
            self.assertEqual(b"keep", existing.read_bytes())

    def test_builder_rejects_an_output_directory_symlinked_outside_the_checkout(self) -> None:
        with (
            TemporaryDirectory(dir=ROOT) as consumer_temporary,
            TemporaryDirectory() as outside_temporary,
        ):
            consumer = Path(consumer_temporary)
            outside = Path(outside_temporary)
            output_link = consumer / "dist"
            try:
                output_link.symlink_to(outside, target_is_directory=True)
            except OSError as error:
                self.skipTest(f"directory symlinks are unavailable: {error}")

            with self.assertRaises(ValueError):
                release_archives.build_release_archives(
                    commit="HEAD",
                    prefix="safe/",
                    output_base=output_link / "safe",
                    cwd=ROOT,
                )
            self.assertEqual([], list(outside.iterdir()))

    def test_invalid_revisions_and_relative_traversal_have_no_write_side_effects(self) -> None:
        with TemporaryDirectory(dir=ROOT) as temporary:
            parent = Path(temporary)
            outside = parent / "escaped"
            for revision in ("--help", "--format=%ct", "missing", "HEAD^{tree}"):
                with self.subTest(revision=revision), self.assertRaises(ValueError):
                    release_archives.build_release_archives(
                        commit=revision, prefix="safe/", output_base=outside / "archive", cwd=ROOT,
                    )
                self.assertEqual([], list(parent.iterdir()))
            relative = Path(os.path.relpath(parent, ROOT)) / ".." / parent.name / "escaped/archive"
            with self.assertRaises(ValueError):
                release_archives.build_release_archives(
                    commit="HEAD", prefix="safe/", output_base=relative, cwd=ROOT,
                )
            self.assertEqual([], list(parent.iterdir()))

    def test_intermediate_and_dangling_parent_links_create_nothing(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            outside = root / "outside"
            outside.mkdir()
            for target in (outside, root / "missing"):
                link = root / "linked"
                try:
                    link.symlink_to(target, target_is_directory=True)
                except OSError as error:
                    self.skipTest(f"directory symlinks are unavailable: {error}")
                before = sorted(str(path.relative_to(root)) for path in root.rglob("*"))
                with self.assertRaises(ValueError):
                    release_archives.build_release_archives(
                        commit="HEAD", prefix="safe/", output_base=link / "nested/archive", cwd=ROOT,
                    )
                self.assertEqual(before, sorted(str(path.relative_to(root)) for path in root.rglob("*")))
                self.assertEqual([], list(outside.iterdir()))
                self.assertFalse((root / "missing").exists())
                link.unlink()

    def test_existing_and_dangling_archive_links_are_preserved(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target"
            for suffix in (".zip", ".tar.gz"):
                link = root / f"archive{suffix}"
                try:
                    link.symlink_to(target)
                except OSError as error:
                    self.skipTest(f"file symlinks are unavailable: {error}")
                with self.assertRaises(FileExistsError):
                    release_archives.build_release_archives(
                        commit="HEAD", prefix="safe/", output_base=root / "archive", cwd=ROOT,
                    )
                self.assertTrue(link.is_symlink())
                self.assertFalse(target.exists())
                link.unlink()

    def test_preflight_rejects_resolved_parent_aliases_without_writing(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            outside = root / "outside"
            outside.mkdir()
            link = root / "linked"
            try:
                link.symlink_to(outside, target_is_directory=True)
            except OSError as error:
                self.skipTest(f"directory symlinks are unavailable: {error}")
            before = sorted(path.name for path in root.iterdir())
            original = Path.is_symlink

            # Junction-like aliases can resolve elsewhere without being reported
            # as symbolic links. Exercise the separate resolved-parent invariant.
            def is_symlink(path: Path) -> bool:
                return False if path == link else original(path)

            with mock.patch.object(Path, "is_symlink", is_symlink), self.assertRaisesRegex(
                ValueError, "symbolic links"
            ):
                release_archives._preflight_outputs(link / "archive", root, relative=False)
            self.assertEqual(before, sorted(path.name for path in root.iterdir()))
            self.assertEqual([], list(outside.iterdir()))
            self.assertTrue(link.is_symlink())

    def test_preflight_refuses_a_relative_destination_outside_the_repository(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            repository = root / "checkout"
            repository.mkdir()
            before = sorted(str(path.relative_to(root)) for path in root.rglob("*"))
            with self.assertRaisesRegex(ValueError, "inside the repository"):
                release_archives._preflight_outputs(
                    root / "outside" / "archive", repository, relative=True
                )
            self.assertEqual(before, sorted(str(path.relative_to(root)) for path in root.rglob("*")))

    def test_component_must_be_a_tree_at_the_selected_historical_commit(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            repository = root / "checkout"
            repository.mkdir()
            subprocess.run(["git", "init", "--quiet", "-b", "main"], cwd=repository, check=True)
            for key, value in (
                ("user.email", "test@example.invalid"),
                ("user.name", "Release Policy Test"),
                ("maintenance.auto", "false"),
            ):
                subprocess.run(["git", "config", key, value], cwd=repository, check=True)
            component = repository / "component"
            component.write_text("formerly a file\n", encoding="utf-8")
            subprocess.run(["git", "add", "-A"], cwd=repository, check=True)
            subprocess.run(["git", "commit", "--quiet", "-m", "blob"], cwd=repository, check=True)
            old_commit = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repository,
                check=True, capture_output=True, text=True,
            ).stdout.strip()
            component.unlink()
            component.mkdir()
            (component / "VERSION").write_text("1.2.3\n", encoding="utf-8")
            subprocess.run(["git", "add", "-A"], cwd=repository, check=True)
            subprocess.run(["git", "commit", "--quiet", "-m", "tree"], cwd=repository, check=True)
            before = sorted(str(path.relative_to(root)) for path in root.rglob("*"))
            with self.assertRaisesRegex(ValueError, "tree at the selected commit"):
                release_archives.build_release_archives(
                    commit=old_commit, prefix="safe/", source_directory="component",
                    output_base=root / "outside" / "archive", cwd=repository,
                )
            self.assertEqual(before, sorted(str(path.relative_to(root)) for path in root.rglob("*")))

    def test_a_historical_component_is_read_from_its_commit_not_the_checkout(self) -> None:
        # The archive comes from the selected commit, so a component the checkout
        # has removed since still builds, and one the commit lacks, or reaches
        # through a symlink or gitlink there, is refused whatever the checkout holds.
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            repository = root / "checkout"
            repository.mkdir()

            def git(*args: str, stdin: str = "") -> str:
                # Bytes, so Windows does not turn mktree's "\n" into "\r\n".
                return subprocess.run(
                    ["git", *args], cwd=repository, check=True, capture_output=True,
                    input=stdin.encode(),
                ).stdout.decode().strip()

            def write(relative: str, text: str) -> None:
                (repository / relative).parent.mkdir(parents=True, exist_ok=True)
                (repository / relative).write_text(text, encoding="utf-8")

            git("init", "--quiet", "-b", "main")
            for key, value in (
                ("user.email", "test@example.invalid"),
                ("user.name", "Release Policy Test"),
                ("maintenance.auto", "false"),
            ):
                git("config", key, value)
            write("packages/old/VERSION", "1.0.0\n")
            git("add", "-A")
            git("commit", "--quiet", "-m", "old component")
            old = git("rev-parse", "HEAD")
            write("link-target", "packages/old")
            blob = git("hash-object", "-w", "link-target")
            (repository / "link-target").unlink()
            git("update-index", "--add", "--cacheinfo", f"120000,{blob},linked")
            git("update-index", "--add", "--cacheinfo", f"160000,{old},nested")
            git("commit", "--quiet", "-m", "links")
            links = git("rev-parse", "HEAD")
            git("rm", "--quiet", "-r", "--cached", "linked", "nested")
            git("rm", "--quiet", "-r", "packages/old")
            for name in ("linked", "nested", "packages/new"):
                write(f"{name}/VERSION", "2.0.0\n")
            git("add", "-A")
            git("commit", "--quiet", "-m", "now")
            # Git never commits an empty directory, but a crafted tree can hold one.
            empty = git("mktree")
            hollow = git("commit-tree", git("mktree", stdin=f"040000 tree {empty}\tempty\n"),
                         "-m", "empty component")

            outputs = release_archives.build_release_archives(
                commit=old, prefix="safe/", source_directory="packages/old",
                output_base=root / "outside" / "old", cwd=repository,
            )
            self.assertEqual({"safe/VERSION": b"1.0.0\n"}, _zip_files(outputs[0]))
            for index, (commit, source, message) in enumerate((
                (links, "linked", "symbolic link or gitlink"),
                (links, "nested", "symbolic link or gitlink"),
                (links, "linked/inner", "symbolic link or gitlink"),
                (old, "packages/old/VERSION/inner", "must be a tree at the selected commit"),
                (old, "packages/new", "missing at the selected commit"),
                ("HEAD", "packages/old", "missing at the selected commit"),
                (hollow, "empty", "must contain tracked Git files"),
            )):
                with self.subTest(source=source), self.assertRaisesRegex(ValueError, message):
                    release_archives.build_release_archives(
                        commit=commit, prefix="safe/", source_directory=source,
                        output_base=root / "outside" / f"case-{index}", cwd=repository,
                    )

    def test_failed_archive_generation_removes_only_partial_outputs(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            keep = root / "keep"
            keep.write_bytes(b"keep")
            original = release_archives.subprocess.run

            def fail_archive(args, **kwargs):
                if "archive" in args:
                    output = next(argument.removeprefix("--output=") for argument in args
                                  if argument.startswith("--output="))
                    Path(output).write_bytes(b"partial")
                    raise subprocess.CalledProcessError(1, args)
                return original(args, **kwargs)

            with mock.patch.object(release_archives.subprocess, "run", side_effect=fail_archive), \
                    self.assertRaises(subprocess.CalledProcessError):
                release_archives.build_release_archives(
                    commit="HEAD", prefix="safe/", output_base=root / "archive", cwd=ROOT,
                )
            self.assertEqual([keep], list(root.iterdir()))
            self.assertEqual(b"keep", keep.read_bytes())


class SkillBundleBuilderTests(unittest.TestCase):
    def write_archives(self, root: Path, names: tuple[str, ...]) -> list[Path]:
        archives = []
        for name in names:
            path = root / name
            path.write_bytes(name.encode() * 3)
            archives.append(path)
        return archives

    def test_bundle_stores_each_archive_in_byte_order_with_fixed_metadata(self) -> None:
        root = Path(self.enterContext(TemporaryDirectory()))
        archives = self.write_archives(
            root, ("example-1.2.3-b-skill.zip", "example-1.2.3-a.zip", "example-1.2.3-a-two.zip")
        )
        output = root / "bundle.zip"

        code = skill_bundle.main(
            ["--mtime", "1234567890", "--output", str(output), *map(str, archives)]
        )

        self.assertEqual(0, code)
        with zipfile.ZipFile(output) as bundle:
            entries = bundle.infolist()
            # "-" sorts before ".", so a-two comes before a.
            self.assertEqual(
                ["example-1.2.3-a-two.zip", "example-1.2.3-a.zip", "example-1.2.3-b-skill.zip"],
                [entry.filename for entry in entries],
            )
            for entry in entries:
                with self.subTest(entry=entry.filename):
                    self.assertEqual((2009, 2, 13, 23, 31, 30), entry.date_time)
                    self.assertEqual(zipfile.ZIP_STORED, entry.compress_type)
                    self.assertEqual(3, entry.create_system)
                    self.assertEqual(0o100644 << 16, entry.external_attr)
                    self.assertEqual(entry.filename.encode() * 3, bundle.read(entry))

    def test_bundle_bytes_depend_only_on_the_archives_and_time(self) -> None:
        root = Path(self.enterContext(TemporaryDirectory()))
        archives = self.write_archives(root, ("example-1.2.3-a.zip", "example-1.2.3-b.zip"))
        first, second = root / "first.zip", root / "second.zip"

        skill_bundle.build_skill_bundle(output=first, archives=archives, mtime=1234567890)
        skill_bundle.build_skill_bundle(
            output=second, archives=archives[::-1], mtime=1234567890
        )

        self.assertEqual(first.read_bytes(), second.read_bytes())
        with self.assertRaises(FileExistsError):
            skill_bundle.build_skill_bundle(output=first, archives=archives, mtime=1234567890)


class ReleaseArchiveWorkflowTests(YamlContractAssertions, unittest.TestCase):
    @staticmethod
    def named_step(workflow: str, name: str) -> str:
        marker = f"      - name: {name}\n"
        start = workflow.index(marker)
        end = workflow.find("\n      - name:", start + len(marker))
        return workflow[start:] if end < 0 else workflow[start:end]

    def sequence_mapping_keys(self, text: str, *, indent: int) -> tuple[str, ...]:
        keys: list[str] = []
        pattern = re.compile(rf"^-\s+(?P<key>{YAML_KEY})\s*:")
        for raw_line in text.splitlines():
            active = self.uncomment_yaml_line(raw_line)
            if not active.strip():
                continue
            leading = len(active) - len(active.lstrip(" "))
            if leading != indent or not active[indent:].startswith("-"):
                continue
            content = active[indent:]
            match = pattern.match(content)
            self.assertIsNotNone(
                match,
                f"unsupported sequence mapping syntax at indentation {indent}: "
                f"{content}",
            )
            key = match.group("key")
            if key[:1] in {"'", '"'}:
                key = key[1:-1]
            keys.append(key)
        return tuple(keys)

    def assert_source_consumer_contract(self, adapter: str) -> None:
        jobs = self.mapping_block(adapter, "jobs", indent=0)
        consumer_job = self.mapping_block(jobs, "consumer-tests", indent=2)
        job_keys = self.mapping_keys(consumer_job, indent=4)
        step_keys = self.sequence_mapping_keys(
            consumer_job,
            indent=6,
        ) + self.mapping_keys(consumer_job, indent=8)

        self.assertEqual(
            (
                "timeout-minutes",
                "name",
                "needs",
                "runs-on",
                "outputs",
                "permissions",
                "steps",
            ),
            job_keys,
        )
        self.assertNotIn("continue-on-error", job_keys)
        self.assertNotIn("continue-on-error", step_keys)
        self.assertEqual(
            {"contents": "read"},
            self.permission_map(consumer_job, indent=4),
        )
        self.assertIn("fetch-depth: 0", consumer_job)
        self.assertRegex(
            consumer_job,
            r"(?s)Check out the tagged consumer source.*?path: consumer",
        )
        self.assertRegex(
            consumer_job,
            r"(?s)Check out release-policy at the calling pin.*?"
            r"repository: ryanduguid/release-policy.*?"
            r"ref: \$\{\{ job\.workflow_sha \}\}.*?path: policy",
        )
        self.assertRegex(consumer_job, r"\^\[0-9a-f\]\{40\}\$")
        self.assertIn(
            'test "$(git -C policy rev-parse HEAD)" = "$MODULE_SHA"',
            consumer_job,
        )
        consumer_checkout = consumer_job.index("Check out the tagged consumer source")
        policy_checkout = consumer_job.index(
            "Check out release-policy at the calling pin"
        )
        python_setup = consumer_job.index("Set up Python")
        pin_check = consumer_job.index("Require an immutable policy pin")
        test_command = "python -B -m unittest discover -s tests -v"
        self.assertLess(consumer_checkout, policy_checkout)
        self.assertLess(policy_checkout, python_setup)
        self.assertLess(python_setup, pin_check)
        # The gate runs in its own job, which holds the Actions read scope and
        # never fetches the consumer tree; this job runs the consumer's code.
        checks_job = self.mapping_block(
            self.mapping_block(adapter, "jobs", indent=0), "checks", indent=2
        )
        native_check = 'gate_required_checks "$GITHUB_SHA" "$GITHUB_REPOSITORY" "$REQUIRED_CHECKS"'
        self.assertIn(native_check, checks_job)
        self.assertIn("actions: read", checks_job)
        self.assertNotIn("path: consumer", checks_job)
        # The strict head check runs first, before the wait; the publish job's
        # later gates accept an ancestor that leaves the component untouched.
        head_check = 'gate_main_matches "$GITHUB_SHA" "$GITHUB_REPOSITORY"'
        self.assertIn(head_check, checks_job)
        self.assertLess(
            checks_job.index(head_check), checks_job.index(native_check)
        )
        self.assertNotIn("gate_main_matches", consumer_job)
        self.assertEqual(self.mapping_value(consumer_job, "needs", indent=4), "checks")
        self.assertNotIn("gate_required_checks", consumer_job)
        self.assertNotIn("actions: read", consumer_job)
        core = (ROOT / ".github" / "workflows" / "publish-archives.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(native_check, core)
        core_jobs = self.mapping_block(core, "jobs", indent=0)
        core_publish = self.mapping_block(core_jobs, "publish", indent=2)
        self.assertEqual(self.mapping_value(core_publish, "needs", indent=4), "checks")
        self.assertNotIn("actions: read", core_publish)
        self.assertIn('python-version: "3.14"', consumer_job)
        self.assertIn("working-directory: consumer", consumer_job)
        self.assertEqual(1, consumer_job.count(test_command))

    def assert_workflow_call_input_contract(
        self,
        workflow: str,
        expected: tuple[str, ...],
    ) -> None:
        trigger = self.mapping_block(workflow, "on", indent=0)
        workflow_call = self.mapping_block(trigger, "workflow_call", indent=2)
        inputs = self.mapping_block(workflow_call, "inputs", indent=4)

        self.assertEqual(expected, self.mapping_keys(inputs, indent=6))

    def assert_source_adapter_release_contract(self, adapter: str) -> None:
        jobs = self.mapping_block(adapter, "jobs", indent=0)
        self.assertEqual(
            self.mapping_keys(jobs, indent=2),
            ("checks", "consumer-tests", "release"),
        )
        release_job = self.mapping_block(jobs, "release", indent=2)
        self.assertEqual(
            self.mapping_keys(release_job, indent=4),
            ("needs", "permissions", "uses", "with"),
        )
        self.assertEqual(
            self.mapping_value(release_job, "needs", indent=4),
            "consumer-tests",
        )
        self.assertEqual(
            self.permission_map(release_job, indent=4),
            {
                "actions": "read",
                "attestations": "write",
                "contents": "write",
                "id-token": "write",
            },
        )
        self.assertEqual(
            self.mapping_value(release_job, "uses", indent=4),
            "./.github/workflows/publish-archives.yml",
        )
        inputs = self.mapping_block(release_job, "with", indent=4)
        self.assertEqual(
            self.mapping_keys(inputs, indent=6),
            ("required-checks", "artifact-stem", "source-directory", "tag-prefix"),
        )
        self.assertEqual(
            self.mapping_value(inputs, "artifact-stem", indent=6),
            "${{ inputs.artifact-stem }}",
        )
        self.assertEqual(
            self.mapping_value(inputs, "source-directory", indent=6),
            "${{ needs.consumer-tests.outputs.source-directory }}",
        )
        self.assertEqual(
            self.mapping_value(inputs, "tag-prefix", indent=6),
            "${{ needs.consumer-tests.outputs.tag-prefix }}",
        )

    def assert_publication_core_permission_contract(self, core: str) -> None:
        jobs = self.mapping_block(core, "jobs", indent=0)
        self.assertEqual(self.mapping_keys(jobs, indent=2), ("checks", "publish"))
        checks = self.mapping_block(jobs, "checks", indent=2)
        self.assertEqual(self.permission_map(checks, indent=4), {"contents": "read", "actions": "read"})
        self.assertIn("gate_required_checks", checks)
        self.assertNotIn("Check out the tagged consumer", checks)
        publish_job = self.mapping_block(jobs, "publish", indent=2)
        self.assertEqual(
            self.mapping_keys(publish_job, indent=4),
            (
                "needs",
                "timeout-minutes",
                "name",
                "runs-on",
                "permissions",
                "concurrency",
                "steps",
            ),
        )
        self.assertEqual(
            self.permission_map(publish_job, indent=4),
            {
                "attestations": "write",
                "contents": "write",
                "id-token": "write",
            },
        )

    def test_source_adapter_preserves_its_closed_input_and_fixed_test_contract(self) -> None:
        adapter = (ROOT / ".github" / "workflows" / "release-archive.yml").read_text(
            encoding="utf-8"
        )

        self.assert_workflow_call_input_contract(adapter, ADAPTER_INPUTS)
        self.assert_source_consumer_contract(adapter)

    def test_component_inputs_are_validated_before_archive_test_or_publication_use(
        self,
    ) -> None:
        adapter = (ROOT / ".github" / "workflows" / "release-archive.yml").read_text(
            encoding="utf-8"
        )
        core = (ROOT / ".github" / "workflows" / "publish-archives.yml").read_text(
            encoding="utf-8"
        )
        jobs = self.mapping_block(adapter, "jobs", indent=0)
        consumer = self.mapping_block(jobs, "consumer-tests", indent=2)

        self.assertLess(
            consumer.index("Validate the component release inputs"),
            consumer.index("steps.inputs.outputs.source-path"),
        )
        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}",
            consumer,
        )
        self.assertIn(
            "source-directory: ${{ needs.consumer-tests.outputs.source-directory }}",
            adapter,
        )
        self.assertLess(
            core.index("Validate the component release inputs"),
            core.index("steps.inputs.outputs.source-path"),
        )
        self.assertIn(
            '--source-directory "${{ steps.inputs.outputs.source-directory }}"',
            core,
        )
        self.assertIn(
            "name: ${{ steps.release.outputs.artifact-tag }}-",
            core,
        )
        self.assertNotIn(
            "name: ${{ steps.release.outputs.tag }}-",
            core,
        )

    def test_nested_publication_scopes_every_local_asset_to_the_component(self) -> None:
        core = (ROOT / ".github" / "workflows" / "publish-archives.yml").read_text(
            encoding="utf-8"
        )
        build = self.named_step(core, "Build deterministic source archives")
        sbom = self.named_step(core, "Generate an SPDX SBOM for the ZIP archive")
        inventory = self.named_step(core, "Write and verify the exact release asset inventory")
        upload = self.named_step(core, "Preserve the exact candidate assets")
        provenance = self.named_step(core, "Attest release asset provenance")
        sbom_attestation = self.named_step(
            core, "Attest the SPDX SBOM for both source archives"
        )
        verify = self.named_step(
            core, "Verify provenance and SBOM attestations before publication"
        )
        recheck = self.named_step(core, "Re-check the remote tag, main and release absence")
        publish = self.named_step(core, "Create, inspect and publish the immutable release")

        output_match = re.search(r'--output-base "([^"]+)"', build)
        self.assertIsNotNone(output_match)
        output_template = output_match.group(1)  # type: ignore[union-attr]
        self.assertEqual(
            "${{ steps.inputs.outputs.source-path }}/dist/$stem-$version",
            output_template,
        )
        action_base = (
            "${{ steps.inputs.outputs.source-root }}/dist/"
            "${{ steps.release.outputs.stem }}-${{ steps.release.outputs.version }}"
        )
        self.assertIn(f"file: {action_base}.zip", sbom)
        self.assertIn(f"output-file: {action_base}.spdx.json", sbom)
        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}", inventory
        )
        for block in (upload, provenance):
            for suffix in (".zip", ".tar.gz", ".spdx.json"):
                self.assertIn(f"{action_base}{suffix}", block)
            self.assertIn(
                "${{ steps.inputs.outputs.source-root }}/dist/SHA256SUMS", block
            )
        self.assertIn(f"{action_base}.zip", sbom_attestation)
        self.assertIn(f"{action_base}.tar.gz", sbom_attestation)
        self.assertIn(f"sbom-path: {action_base}.spdx.json", sbom_attestation)
        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}", verify
        )
        self.assertIn("working-directory: consumer", recheck)
        self.assertIn("working-directory: consumer", publish)
        self.assertIn(
            "SOURCE_PATH: ${{ steps.inputs.outputs.source-path }}", publish
        )
        publication_script = publication_shell_code("publish_archives.sh")
        self.assertIn('dist="$source_path/dist"', publication_script)
        self.assertIn(
            '--rawfile body "$source_path/RELEASE_NOTES.md"', publication_script
        )
        self.assertNotIn("consumer/dist/", core)

        with TemporaryDirectory() as temporary:
            repository = Path(temporary)
            subprocess.run(
                ["git", "init", "--quiet", "-b", "main"], cwd=repository, check=True
            )
            subprocess.run(
                ["git", "config", "user.email", "test@example.invalid"],
                cwd=repository,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Release Policy Test"],
                cwd=repository,
                check=True,
            )
            # No detached auto-maintenance after the commit; see the builder tests.
            subprocess.run(
                ["git", "config", "maintenance.auto", "false"],
                cwd=repository,
                check=True,
            )
            component = repository / "packages" / "example-toolkit"
            component.mkdir(parents=True)
            (repository / "root.txt").write_text("root\n", encoding="utf-8")
            (component / "VERSION").write_text("1.2.3\n", encoding="utf-8")
            subprocess.run(["git", "add", "-A"], cwd=repository, check=True)
            subprocess.run(
                ["git", "commit", "--quiet", "-m", "fixture"],
                cwd=repository,
                check=True,
            )
            resolved_output = output_template.replace(
                "${{ steps.inputs.outputs.source-path }}", str(component.resolve())
            ).replace("$stem", "example-toolkit").replace("$version", "1.2.3")
            output_base = Path(resolved_output)
            if not output_base.is_absolute():
                output_base = repository / output_base

            outputs = release_archives.build_release_archives(
                commit="HEAD",
                prefix="example-toolkit-1.2.3/",
                source_directory="packages/example-toolkit",
                output_base=output_base,
                cwd=repository,
            )

            self.assertEqual(component / "dist" / "example-toolkit-1.2.3.zip", outputs[0])
            self.assertEqual(
                component / "dist" / "example-toolkit-1.2.3.tar.gz", outputs[1]
            )
            self.assertFalse((repository / "dist").exists())

    def test_publication_core_delegates_the_release_state_machine_to_policy_code(
        self,
    ) -> None:
        core = (ROOT / ".github" / "workflows" / "publish-archives.yml").read_text(
            encoding="utf-8"
        )
        publish = self.named_step(core, "Create, inspect and publish the immutable release")
        script = ROOT / "scripts" / "publish_archives.sh"

        self.assertTrue(script.is_file(), "the trusted publication script is missing")
        script_text = publication_shell_code("publish_archives.sh")
        self.assertIn("working-directory: consumer", publish)
        self.assertIn(
            '"$GITHUB_WORKSPACE/policy/scripts/publish_archives.sh"', publish
        )
        self.assertNotIn("cleanup_current_draft()", publish)
        self.assertIn("cleanup_current_draft()", script_text)
        self.assertNotIn("${{", script_text)
        self.assertIn('--rawfile body "$source_path/RELEASE_NOTES.md"', script_text)
        self.assertIn('source_directory="$6"', script_text)
        self.assertIn("SOURCE_DIRECTORY: ${{ steps.release.outputs.source-directory }}", publish)
        recheck = self.named_step(core, "Re-check the remote tag, main and release absence")
        self.assertIn(
            'gate_main_contains "$expected_commit" "$GITHUB_REPOSITORY" \\\n'
            '            "${{ steps.release.outputs.source-directory }}"',
            recheck,
        )

    def test_source_adapter_delegates_release_without_an_execution_surface(self) -> None:
        adapter = (ROOT / ".github" / "workflows" / "release-archive.yml").read_text(
            encoding="utf-8"
        )

        self.assert_source_adapter_release_contract(adapter)

    def test_publication_core_has_the_narrow_privileged_contract(self) -> None:
        core = (ROOT / ".github" / "workflows" / "publish-archives.yml").read_text(
            encoding="utf-8"
        )
        jobs = self.mapping_block(core, "jobs", indent=0)
        publish_job = self.mapping_block(jobs, "publish", indent=2)

        self.assert_workflow_call_input_contract(core, CORE_INPUTS)
        self.assert_publication_core_permission_contract(core)
        self.assertIn("group: release-${{ github.repository }}-${{ github.ref }}", publish_job)
        self.assertIn("cancel-in-progress: false", publish_job)

    def test_direct_test_entry_point_loads(self) -> None:
        result = subprocess.run(
            [sys.executable, "-B", str(Path(__file__).resolve()), "--help"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("usage:", result.stdout)
        self.assertNotIn("ModuleNotFoundError", result.stderr)

    def test_publication_core_uses_sibling_checkouts_and_only_policy_programs(self) -> None:
        core = (ROOT / ".github" / "workflows" / "publish-archives.yml").read_text(
            encoding="utf-8"
        )
        publication_script = publication_shell_code("publish_archives.sh")
        policy_code = core + publication_script

        self.assertRegex(
            core,
            r"(?s)Check out the tagged consumer source.*?path: consumer",
        )
        self.assertRegex(
            core,
            r"(?s)Check out release-policy at the calling pin.*?"
            r"repository: ryanduguid/release-policy.*?"
            r"ref: \$\{\{ job\.workflow_sha \}\}.*?path: policy",
        )
        self.assertRegex(core, r"\^\[0-9a-f\]\{40\}\$")
        self.assertIn('test "$(git -C policy rev-parse HEAD)" = "$MODULE_SHA"', core)
        self.assertIn('$GITHUB_WORKSPACE/policy/scripts/gates.sh', core)
        self.assertIn("unset RELEASE_POLICY_BIN", core)
        self.assertIn('rp="$(release_policy_bin)"', core)
        self.assertEqual(core.count('"$rp" build-release-archives'), 2)
        self.assertNotIn("build_release_archives.py", core)
        self.assertIn('$GITHUB_WORKSPACE/policy/scripts/publish_archives.sh', core)
        self.assertNotIn("../policy/scripts/", policy_code)
        for forbidden in (
            "pip install",
            "unittest discover",
            "scripts/validate_validation.py",
            "tests/verify_skills_cli.py",
            "python scripts/",
            "python tests/",
            "./scripts/",
            "./tests/",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, policy_code)

    def test_publication_core_preserves_candidates_assets_and_signer_identity(self) -> None:
        core = (ROOT / ".github" / "workflows" / "publish-archives.yml").read_text(
            encoding="utf-8"
        )
        publication_script = publication_shell_code("publish_archives.sh")
        upload_start = core.index("uses: actions/upload-artifact@")
        upload_end = core.index("      - name:", upload_start)
        upload = core[upload_start:upload_end]
        action_asset_paths = re.findall(
            r"^            (\$\{\{ steps\.inputs\.outputs\.source-root \}\}/dist/[^\r\n]+)$",
            core,
            re.MULTILINE,
        )

        self.assertIn(
            "name: ${{ steps.release.outputs.artifact-tag }}-${{ github.run_id }}-"
            "${{ github.run_attempt }}-candidate-assets",
            upload,
        )
        self.assertIn("overwrite: false", upload)
        # The 4 fixed assets and the skill upload ZIP glob.
        self.assertEqual(5, len(set(action_asset_paths)))
        self.assertNotIn("consumer/dist/", core)
        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}",
            core,
        )
        self.assertIn(
            '--rawfile body "$source_path/RELEASE_NOTES.md"', publication_script
        )
        self.assertIn(
            'signer="ryanduguid/release-policy/.github/workflows/publish-archives.yml"',
            core,
        )
        self.assertNotIn("github.repository_owner", core)

    def test_provenance_bundle_is_verified_and_published_outside_the_checksums(
        self,
    ) -> None:
        core = (ROOT / ".github" / "workflows" / "publish-archives.yml").read_text(
            encoding="utf-8"
        )
        publication_script = publication_shell_code("publish_archives.sh")
        inventory = self.named_step(core, "Write and verify the exact release asset inventory")
        provenance = self.named_step(core, "Attest release asset provenance")
        bundle_step = self.named_step(core, "Write the provenance bundle as a release asset")
        verify = self.named_step(
            core, "Verify provenance and SBOM attestations before publication"
        )

        self.assertIn("id: provenance", provenance)
        self.assertLess(core.index(provenance), core.index(bundle_step))
        self.assertLess(core.index(bundle_step), core.index(verify))
        self.assertIn(
            "working-directory: ${{ steps.inputs.outputs.source-path }}", bundle_step
        )
        self.assertIn(
            "BUNDLE_PATH: ${{ steps.provenance.outputs.bundle-path }}", bundle_step
        )
        self.assertIn(
            'bundle="dist/${{ steps.release.outputs.stem }}-'
            '${{ steps.release.outputs.version }}.intoto.jsonl"',
            bundle_step,
        )
        self.assertIn("jq -se 'length == 1'", bundle_step)
        self.assertIn('--bundle "$base.intoto.jsonl"', verify)
        self.assertNotIn("intoto", inventory)
        self.assertIn('provenance="$dist/$base.intoto.jsonl"', publication_script)
        self.assertIn('"$checksums" "$provenance" "${skill_zips[@]}")', publication_script)
        self.assertIn(
            'upload_asset "$provenance" application/jsonl', publication_script
        )

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "POSIX bash required")
    def test_inventory_refuses_any_unlisted_entry_the_skill_zip_globs_match(self) -> None:
        core = (ROOT / ".github" / "workflows" / "publish-archives.yml").read_text(
            encoding="utf-8"
        )
        step = self.named_step(core, "Write and verify the exact release asset inventory")
        script = re.search(r"(?s)\n        run: \|\n((?:          .*\n)+)", step)
        assert script is not None
        code = (
            re.sub(r"(?m)^ {10}", "", script.group(1))
            .replace("${{ steps.release.outputs.stem }}", "example")
            .replace("${{ steps.release.outputs.version }}", "1.2.3")
        )
        # The upload, attestation and publication steps glob these names, so a
        # directory the inventory's file listing skips would reach them unchecked.
        for listed, skill_asset, extra_directory, accepted in (
            ("skills/example-skill", "example-1.2.3-example-skill.zip", None, True),
            ("skills/*", "example-1.2.3-skills.bundle.zip", None, True),
            ("skills/*", "example-1.2.3-example-skill.zip", None, False),
            ("", None, "example-1.2.3-extra.zip", False),
            ("skills/example-skill", "example-1.2.3-example-skill.zip",
             "example-1.2.3-extra.zip", False),
        ):
            with self.subTest(listed=listed, skill_asset=skill_asset,
                              extra_directory=extra_directory):
                workspace = Path(self.enterContext(TemporaryDirectory()))
                dist = workspace / "dist"
                dist.mkdir()
                names = ["example-1.2.3.zip", "example-1.2.3.tar.gz", "example-1.2.3.spdx.json"]
                if skill_asset:
                    names.append(skill_asset)
                for name in names:
                    (dist / name).write_bytes(name.encode())
                if extra_directory:
                    (dist / extra_directory).mkdir()
                result = subprocess.run(  # nosec B603 B607  # nosemgrep
                    ["bash", "-c", code],
                    cwd=workspace,
                    env={**os.environ, "SKILL_ARCHIVES": listed},
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(accepted, result.returncode == 0, result.stderr)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "POSIX bash required")
    def test_build_step_ships_a_parent_line_as_one_deterministic_bundle(self) -> None:
        core = (ROOT / ".github" / "workflows" / "publish-archives.yml").read_text(
            encoding="utf-8"
        )
        step = self.named_step(core, "Build deterministic source archives")
        script = re.search(r"(?s)\n        run: \|\n((?:          .*\n)+)", step)
        assert script is not None
        workspace = Path(self.enterContext(TemporaryDirectory())).resolve()
        consumer = workspace / "consumer"
        consumer.mkdir()

        def git(*args: str) -> str:
            return subprocess.run(
                ["git", *args], cwd=consumer, check=True, capture_output=True, text=True
            ).stdout.strip()

        git("init", "--quiet", "-b", "main")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "Release Policy Test")
        for relative in (
            "skills/b-skill/SKILL.md",
            "skills/a-skill/SKILL.md",
            "skills/a-skill/references/notes.md",
            "skills/README.md",
        ):
            (consumer / relative).parent.mkdir(parents=True, exist_ok=True)
            (consumer / relative).write_text(f"{relative}\n", encoding="utf-8")
        git("add", "-A")
        git("commit", "--quiet", "-m", "skills")
        commit = git("rev-parse", "HEAD")
        timestamp = int(git("show", "-s", "--format=%ct", commit))
        code = re.sub(r"(?m)^ {10}", "", script.group(1))
        for expression, value in (
            ("${{ steps.release.outputs.stem }}", "example"),
            ("${{ steps.release.outputs.version }}", "1.2.3"),
            ("${{ steps.release.outputs.commit }}", commit),
            ("${{ steps.release.outputs.prefix }}", "example-1.2.3/"),
            ("${{ steps.inputs.outputs.source-directory }}", "."),
            ("${{ steps.inputs.outputs.source-path }}", str(consumer)),
            ('python "$GITHUB_WORKSPACE/policy/', f'"{sys.executable}" "{ROOT}/'),
            ('"$GITHUB_WORKSPACE/policy/', f'"{ROOT}/'),
        ):
            self.assertIn(expression, code)
            code = code.replace(expression, value)
        self.assertNotIn("${{", code)

        def run_step(listed: str, run: str) -> subprocess.CompletedProcess[str]:
            runner_temp = workspace / f"runner-{run}"
            runner_temp.mkdir()
            return subprocess.run(  # nosec B603 B607  # nosemgrep
                ["bash", "-c", code],
                cwd=consumer,
                env={**os.environ, "SKILL_ARCHIVES": listed,
                     "RUNNER_TEMP": str(runner_temp), "TZ": "UTC"},
                check=False,
                capture_output=True,
                text=True,
            )

        def build(listed: str, run: str) -> Path:
            result = run_step(listed, run)
            self.assertEqual(0, result.returncode, result.stderr)
            return (consumer / "dist").rename(workspace / f"dist-{run}")

        first = build("skills/*", "first")
        second = build("skills/*", "second")
        listed = build("skills/a-skill\nskills/b-skill", "listed")
        # A parent line mixed with another line stops the step before any skill ZIP or bundle.
        mixed = run_step("skills/*\nskills/a-skill", "mixed")
        self.assertNotEqual(0, mixed.returncode)
        self.assertIn("must be the only skill-archives line", mixed.stderr)
        self.assertEqual(
            ["example-1.2.3.tar.gz", "example-1.2.3.zip"],
            sorted(path.name for path in (consumer / "dist").iterdir()),
        )

        bundle = "example-1.2.3-skills.bundle.zip"
        skill_zips = ["example-1.2.3-a-skill.zip", "example-1.2.3-b-skill.zip"]
        self.assertEqual(
            [bundle, "example-1.2.3.tar.gz", "example-1.2.3.zip"],
            sorted(path.name for path in first.iterdir()),
        )
        self.assertEqual(
            [*skill_zips, "example-1.2.3.tar.gz", "example-1.2.3.zip"],
            sorted(path.name for path in listed.iterdir()),
        )
        self.assertEqual((first / bundle).read_bytes(), (second / bundle).read_bytes())
        self.assertEqual(
            {"a-skill/SKILL.md", "a-skill/references/notes.md"},
            set(_zip_files(listed / skill_zips[0])),
        )
        # The commit time, at the 2-second resolution ZIP keeps.
        *day, second_of_minute = time.gmtime(timestamp)[:6]
        with zipfile.ZipFile(first / bundle) as archive:
            self.assertEqual(skill_zips, archive.namelist())
            for entry in archive.infolist():
                with self.subTest(entry=entry.filename):
                    self.assertEqual((listed / entry.filename).read_bytes(), archive.read(entry))
                    self.assertEqual((*day, second_of_minute // 2 * 2), entry.date_time)

    def test_publication_core_preserves_exact_asset_and_publication_gates(self) -> None:
        core = (ROOT / ".github" / "workflows" / "publish-archives.yml").read_text(
            encoding="utf-8"
        )
        publication_script = publication_shell_code("publish_archives.sh")
        policy_code = core + publication_script

        for required in (
            "SHA256SUMS",
            ".spdx.json",
            ".tar.gz",
            ".zip",
            "actions/attest@",
            "actions/upload-artifact@",
            "gh attestation verify",
            "gh release verify-asset",
            "gate_main_contains",
            "gate_no_existing_release",
        ):
            with self.subTest(required=required):
                self.assertIn(required, policy_code)

        self.assertIn("draft: true", publication_script)
        self.assertIn("-F draft=false", publication_script)
        final_recheck = 'final_tag_commit="$(git ls-remote'
        publish = "gh api --method PATCH"
        self.assertIn(final_recheck, publication_script)
        self.assertIn(
            'gate_main_contains "$expected_commit" "$GITHUB_REPOSITORY" "$source_directory"',
            publication_script,
        )
        self.assertGreater(
            publication_script.index(final_recheck),
            publication_script.index("/tmp/draft-digests"),
        )
        self.assertGreater(
            publication_script.index(publish),
            publication_script.index(final_recheck),
        )
        publish_block = publication_script[
            publication_script.index(publish) : publication_script.index(publish) + 300
        ]
        self.assertIn("repos/$GITHUB_REPOSITORY/releases/$release_id", publish_block)

    def test_neither_archive_workflow_uses_forbidden_handoff_or_upload_paths(self) -> None:
        workflows = tuple(
            (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
            for name in ("release-archive.yml", "publish-archives.yml")
        )

        for workflow in workflows:
            for forbidden in (
                ".release-policy-verified",
                "secrets: inherit",
                "gh release upload",
            ):
                with self.subTest(forbidden=forbidden):
                    self.assertNotIn(forbidden, workflow)



if __name__ == "__main__":
    unittest.main()
