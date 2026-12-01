#!/usr/bin/env bash
# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${REPOSITORY_ROOT:-$HERE/..}"
PYTHON="${PYTHON:-python3}"
command -v "$PYTHON" >/dev/null 2>&1 || PYTHON=python

"$PYTHON" - "$ROOT" <<'PY'
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path


root = Path(sys.argv[1]).resolve()

# These digests are the single canonical contract for the reviewed policy and
# workflow documents. Keeping action pins and permission maps inside the exact
# workflow documents avoids a second, drift-prone representation here.
CANONICAL_SHA256 = {
    "docs/release-preflight.md": "cd8792460abe261325180c9db3f3e6e3d95f1b8cc294ebd990bc6693dcac570e",
    "docs/attribution-policy-stage2.yml": "e8e9921e796bb308117778d8444b21e01f8d6b04a45bc37ad49a3a8f18b2fde2",
    ".github/workflows/pr-review-central.yml": "b17d9cf3d7758d71122e068df7dc2c4e264433de6cb20a8d70bf8900ac7d5841",
    ".github/pr-review-build-wheels.txt": "567614fc86335120c54ed44c43f431dc5b618ff95e1ed4a19b423e32227e94dd",
    "docs/pr-review.md": "14c3d28caa9a4c3db884655b900c9d1734a7270103ee88e26a756adfc362cb86",
    ".github/pr-review-policy.json": "71e5b111327cec51395e23dc8502e3eca61f5bb1a499b53c336384875d5b7afc",
    ".github/pr-review-betterleaks.toml": "1eed180d7357bcb40496cb176f6eefa0e5d085d55ef7dc88d80672121466b415",
    ".github/workflows/pr-review.yml": "dcd540ac574da482ba778a7e083c0ac167f09e2f4a55ff7eb78285c4e03dcdd0",
    "docs/attribution-consumers.md": "86bfa9f5a779e102c3eb4c0a7c0f97bb23f326b938efc29ef8092840b9833deb",
    ".github/ci/check_gates.py": "f10beb3a9a7c61412dd444ced5664662f9444764591d01a670319c51bc5d9323",
    ".github/actions/no-ai-attribution/action.yml": "c9181672a3b2e4ab7a486f906ba8481d33aabac5d7fcf21979d32d6b74fe9243",
    ".gitattributes": "1b68dbd3930948532f9bbdfa9e2302a5bd589e2c800d6e9ae74b9de7397a32d5",
    ".github/dependabot.yml": "90dbe47bed2575b91714fad2305edc9af9b4cc9b3ad6571310cd613b847db0b8",
    ".github/workflows/ci.yml": "c8766ec4099dd41e07f5c7f8b1a9e36f50c1f152df0675372aec648f0c9b0131",
    ".github/workflows/codeql.yml": "005ca9e67d092a2ad7defde67fc00672b8f18f6453490a6fec63fc0b1c77e5c7",
    ".github/workflows/scorecard.yml": "0cfb357dd0c38ab298a1c761f83f8c087997b05b6038a838ee27655a9199780c",
    ".github/workflows/no-ai-attribution.yml": "2c517d6f7eda8667c8a2eba186ef15d9e27b4c91d4617a39083b0a31f26f2834",
    ".github/workflows/attribution-policy.yml": "007cb9c3ab9f2da43893cdbbcf0293bf3f9935a28cf59c59256676c05c1cfdae",
    ".github/workflows/attribution-repin.yml": "310f3c875f502ce59a1ca9258fbc3275db44c16b16838cb02a1161c4247cf139",
    ".github/workflows/publish-archives.yml": "8284b63bd40f6750d61ce183617a877f09e7c4760763345d49490a984c9f41ef",
    ".github/workflows/release-archive.yml": "21dee8370a36f36d406a83197c2d42ce98d929eb87ce8bd086d740eca5faaac4",
    ".github/workflows/release-binary.yml": "0f59ae2605842603049752db9a075628cea3ec37e664c233bd5033f91684389d",
    ".github/workflows/release-disposable-binary-canary.yml": "66a983e188dd86e7c10d25c87c9dec576b358d12ce4150b0611382fa76431174",
    ".github/workflows/release-python.yml": "3c843a8e3b13114631b0d8aebc1bb1ba18d1c3486ccee403ed76b15616724ba2",
    ".github/workflows/release.yml": "418295f8db5cb3c68db3a93dc8cbdb6c59ee712045e133fa301ebe49ca111c37",
    ".github/workflows/release-skills.yml": "08294e3b687f3549dc5d6fdb3f686f34ae94d7ca44983e2701afe0a086a1434e",
    ".github/workflows/verify-skills.yml": "32a1bf89b606b6d97dbfa5c2b15d2b94708327cef1ca5d2f1bcd01d5589a8727",
    ".github/workflows/virustotal-release.yml": "08893856bdfedaa6083f91bf4f5e47ddf1e5c78fb1701b45c034713846491551",
    "README.md": "cf89d888ce31e7b416f8f8c83fb3895466bc45f29871544ab93464993f9bc27b",
    "docs/python-consumers.md": "31b9b83f80ca4eb1d60f316c702d8f1cada79092b309d1bbe8632c7b14c28814",
    "docs/pypi-publishing.md": "382852691f80fdc35a34adfcd37e2ce55f31e1544b138cd83ca553e2cea98c37",
    "docs/archive-consumers.md": "1d28e68a6e4faa23b3cfe0be711cb3123dfa9f16583a9f568bdaf9f6f2a18df6",
    "docs/binary-consumers.md": "ac4ab27a8ae2df3dcbc75c1df42772598a3462929500f07b55a462f4ff6708be",
    "docs/skill-consumers.md": "ecc932e0c1e9e4a0d58ad4bd4aadfb7fc7728264de050fdaa3d03282c04f2062",
    "docs/consumer-prerequisites.md": "a05e829eee27a0fb68bef68dde001ac2386b11c6e4c3789b33918f016c9f18a5",
    "docs/guarantees-and-evidence.md": "50a89a59f8e2e730efffd9e0ba0ee61b01beb73f4d498fb28de8e02f180ec23f",
    "docs/verify-a-release.md": "4186fdde430804bba4d6c1153c1cd736ec0f29ded5e64a5ea189205946bd37b6",
    "docs/egress-check.md": "2d8f86aad40c65edec23d370cbfb39864cf5a101d24839055c7b2718592f5994",
    "docs/re-pinning.md": "01d18ca687f3cdb9a4890d3daa53954e99dbf4a52e93b83237ab3da20ad918a8",
    "SECURITY.md": "9f9cea868cdb60a00c98ebaa892125d83a94fba1589d55227cd239c6af7804f9",
    "docs/secrets-scan-consumers.md": "6fdf273e6b16291a621a00742bf1d4766e63efd52cb34c124571fe832d22afc5",
    ".github/actions/secrets-scan/rules.toml": "0f9c6175f79012af334a0c0ffdcb5860ecbf6d7e432361577354ee0fd1606017",
    ".github/actions/secrets-scan/scan.sh": "f0b80ad83c0071eccfad5c511aa75b166dc4fa9c1da93f3705368ad8abfb2a78",
    ".github/actions/secrets-scan/install.sh": "d57f582e0d41e389f2435936627466c1f5db25a54bfd67006815be62a71a3ff4",
    ".github/actions/secrets-scan/action.yml": "203e6ea46dcdfb1057e3802fa53bc0424913ff276b56d1c4b294430c0a957227",
    ".github/workflows/betterleaks-release.yml": "4cfc2ace35d233dc0ef77e835af99ad4b828fd0f37da980e1f14b477f119d6b9",
    ".github/workflows/hook-coverage.yml": "196a42e41caee4d956a74219602fa747ea8fa267892fb049051220e9312eca77",
}

# A third-party pin is hashed as action@<40 zeros> # vMAJOR, so a Dependabot minor
# or patch bump moves no digest. The action, its path, the major version and every
# other byte stay pinned: a major bump, a new action or a pin without its version
# comment still needs a reviewed digest change. The placeholder is itself a valid
# pin, so no unpinned line can hash the same. This repository's own pins and local
# ./ actions are never normalised.
THIRD_PARTY_PIN = re.compile(
    rb"^(?P<head>[ \t]*(?:- )?uses: (?!(?i:ryanduguid)/)[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_./-]+)"
    rb"@[0-9a-f]{40} # (?P<major>v[0-9]+)(?:\.[0-9]+){0,2}$",
    re.MULTILINE,
)


def digest(canonical: bytes) -> str:
    return hashlib.sha256(
        THIRD_PARTY_PIN.sub(rb"\g<head>@" + b"0" * 40 + rb" # \g<major>", canonical)
    ).hexdigest()


def normalise(raw: bytes, path: str) -> tuple[bytes | None, str | None]:
    if raw.startswith(b"\xef\xbb\xbf"):
        return None, f"{path}: UTF-8 BOM is not canonical"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, f"{path}: document is not valid UTF-8"
    if "\r" in text.replace("\r\n", ""):
        return None, f"{path}: lone carriage return is not canonical"
    return text.replace("\r\n", "\n").encode("utf-8"), None


def validate(documents: dict[str, bytes]) -> list[str]:
    failures: list[str] = []
    for path in sorted(set(documents) - set(CANONICAL_SHA256)):
        failures.append(f"{path}: unexpected workflow document is outside the canonical set")
    for path, expected in CANONICAL_SHA256.items():
        raw = documents.get(path)
        if raw is None:
            failures.append(f"{path}: required canonical document is missing")
            continue
        canonical, error = normalise(raw, path)
        if error:
            failures.append(error)
            continue
        actual = digest(canonical)
        if actual != expected:
            failures.append(
                f"{path}: canonical content mismatch "
                f"(expected {expected}, found {actual})"
            )
    return failures


def load_documents() -> dict[str, bytes]:
    documents: dict[str, bytes] = {}
    for path in CANONICAL_SHA256:
        try:
            documents[path] = (root / path).read_bytes()
        except FileNotFoundError:
            pass
    workflow_root = root / ".github" / "workflows"
    if workflow_root.is_dir():
        for workflow in workflow_root.iterdir():
            if workflow.is_file() and workflow.suffix.casefold() in {".yml", ".yaml"}:
                path = workflow.relative_to(root).as_posix()
                documents.setdefault(path, workflow.read_bytes())
    return documents


def mutate(canonical: dict[str, bytes], name: str) -> dict[str, bytes]:
    documents = dict(canonical)
    if name == "dependabot-anchor":
        documents[".github/dependabot.yml"] += (
            b"canonical-alias: &canonical-alias\n  interval: daily\n"
        )
    elif name == "workflow-extra-file":
        documents[".github/workflows/extra.yml"] = (
            b"name: Extra\non: push\njobs:\n  extra:\n    runs-on: ubuntu-latest\n"
        )
    elif name in {"stage-two-draft", "release-preflight"}:
        path = "docs/attribution-policy-stage2.yml" if name == "stage-two-draft" else "docs/release-preflight.md"
        documents[path] = bytes([documents[path][0] ^ 1]) + documents[path][1:]
    elif name.startswith("pin-"):
        path = ".github/workflows/ci.yml"
        pin = re.compile(rb"(uses: actions/checkout)@[0-9a-f]{40} # v([0-9]+)(?:\.[0-9]+){0,2}$", re.MULTILINE)
        edits = {
            "pin-bump": lambda m: m[1] + b"@" + b"1" * 40 + b" # v" + m[2] + b".99.0",
            "pin-action": lambda m: m[0].replace(b"actions/", b"actionz/"),
            "pin-major": lambda m: m[1] + b"@" + b"1" * 40 + b" # v%d.0.0" % (int(m[2]) + 1),
            "pin-comment": lambda m: m[1] + b"@" + b"1" * 40,
            "pin-placeholder": lambda m: m[1] + b"@<pin> # v" + m[2],
            "pin-trailing": lambda m: m[0] + b" # extra",
        }
        documents[path], count = pin.subn(edits[name], documents[path], count=1)
        if count != 1:
            raise AssertionError(f"{path}: no actions/checkout pin to mutate")
    else:
        raise AssertionError(f"unknown mutation: {name}")
    return documents


documents = load_documents()
failures = validate(documents)
if failures:
    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    print(f"repository baseline failed: {len(failures)} failure(s)", file=sys.stderr)
    raise SystemExit(1)

canonical_lf: dict[str, bytes] = {}
for path, raw in documents.items():
    canonical, error = normalise(raw, path)
    if error:
        raise AssertionError(error)
    canonical_lf[path] = canonical

self_test_failures: list[str] = []
if validate(canonical_lf):
    self_test_failures.append("canonical LF control was rejected")
canonical_crlf = {path: raw.replace(b"\n", b"\r\n") for path, raw in canonical_lf.items()}
if validate(canonical_crlf):
    self_test_failures.append("canonical CRLF control was rejected")
if validate(mutate(canonical_lf, "pin-bump")):
    self_test_failures.append("third-party minor pin bump control was rejected")
for action in (
    b"ryanduguid/release-policy/.github/workflows/pr-review.yml",
    b"RyanDuguid/release-policy/.github/workflows/pr-review.yml",
    b"./build/action",
):
    line = b"uses: " + action + b"@%s # v1.0.0\n"
    if digest(line % (b"a" * 40)) == digest(line % (b"b" * 40)):
        self_test_failures.append(f"pin was normalised: {action.decode()}")

adverse = (
    "dependabot-anchor",
    "workflow-extra-file",
    "stage-two-draft",
    "release-preflight",
    "pin-action",
    "pin-major",
    "pin-comment",
    "pin-placeholder",
    "pin-trailing",
)
for name in adverse:
    if not validate(mutate(canonical_lf, name)):
        self_test_failures.append(f"adverse mutation was accepted: {name}")

if self_test_failures:
    for failure in self_test_failures:
        print(f"FAIL self-test: {failure}", file=sys.stderr)
    print(
        f"repository baseline self-test failed: {len(self_test_failures)} failure(s)",
        file=sys.stderr,
    )
    raise SystemExit(1)

print(
    f"repository baseline passed: {len(CANONICAL_SHA256)} canonical documents; "
    f"LF/CRLF controls and {len(adverse)} adverse variants"
)
PY
