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
    "docs/release-preflight.md": "a8d073c5534a56f29010f3c6865d253dfcc42a1b6469348778a0a3faa6ab3979",
    "docs/attribution-policy-stage2.yml": "acefb4bbb5c87a85fef2225f3836abff1a034415971f44a06b2c0302e2abd010",
    ".github/workflows/pr-review-central.yml": "7aed0d0b9e3396fca0df79899df84aa9d493e88b88be1c865a36309303b8b788",
    ".github/pr-review-build-wheels.txt": "567614fc86335120c54ed44c43f431dc5b618ff95e1ed4a19b423e32227e94dd",
    "docs/pr-review.md": "0d37f94ed7133eae403988ede021782c8da759d94327eda6aa9300f01e33748d",
    ".github/pr-review-policy.json": "71e5b111327cec51395e23dc8502e3eca61f5bb1a499b53c336384875d5b7afc",
    ".github/pr-review-betterleaks.toml": "c349c1fce44b6f37b7df706d3e51de03c0d6b78ad4dc699ab2fe3628948f53ab",
    ".github/workflows/pr-review.yml": "5602f4631f8737e9786f6a6a353bdce7badb7453ca6191da2d9cd59129ffaccf",
    "docs/attribution-consumers.md": "86bfa9f5a779e102c3eb4c0a7c0f97bb23f326b938efc29ef8092840b9833deb",
    ".github/actions/no-ai-attribution/action.yml": "c9181672a3b2e4ab7a486f906ba8481d33aabac5d7fcf21979d32d6b74fe9243",
    ".gitattributes": "caf8767ff6becd4b480dee9faffeedff5fcdc8427fe4742ecd5497d9ee577fce",
    ".github/dependabot.yml": "8b2349cb900ddfc3e64e81f26c10c7790dc9329ebd79b1f5edd59b8903f5a29c",
    ".github/workflows/ci.yml": "c0a5af53657cce28492107f3d22a221345c577987a8c7374ca83e38f5d6e1058",
    ".github/workflows/sonar.yml": "b7a19d6f82ca7039350b12a77d7be41e223ede1957d7889d6ae7816a9ccdf123",
    ".github/workflows/mutation-score.yml": "f4c4911976ac66485312231af7e412fc5f78e399655d2bda3ccd82e5a2bae9e2",
    ".github/workflows/codeql.yml": "7e29c029493d3a9451bd0442bf3727eefed54dfe9451eb423a9ba5c4867bac0a",
    ".github/workflows/scorecard.yml": "0cfb357dd0c38ab298a1c761f83f8c087997b05b6038a838ee27655a9199780c",
    ".github/workflows/no-ai-attribution.yml": "2c517d6f7eda8667c8a2eba186ef15d9e27b4c91d4617a39083b0a31f26f2834",
    ".github/workflows/attribution-policy.yml": "007cb9c3ab9f2da43893cdbbcf0293bf3f9935a28cf59c59256676c05c1cfdae",
    ".github/workflows/attribution-repin.yml": "54063185fe65d490ea02fe8c9f747f3ab980f6b043bbb5d390a828302d294c82",
    ".github/workflows/publish-archives.yml": "285405d4da80fc5f7581e47bd92cd3bd7b878088bd56806b91b020fc0552b59c",
    ".github/workflows/release-archive.yml": "dd55736e38f9213b5f3a3e125ae97d9fe8f9e468994205d3ee1a6fa9ff96307e",
    ".github/workflows/release-binary.yml": "1e7bc64060b634eb934aa2e2f92976bec7396df10811134f77e76a8984949d41",
    ".github/workflows/release-binary-preflight.yml": "e8c2ca6cdfbd69c651d3ad462c3444260257cc3603eaadfe956aad111451af58",
    ".github/workflows/release-disposable-binary-canary.yml": "7e3eec0cfc0505842eb3971942b496f39e083451b7c2b19120cdf3c29e75e312",
    ".github/workflows/release-python.yml": "ddd8c0f5e99ec04b1c2a4953d35ff44b4c092169a0ea1c59c3a5e684cfab40a9",
    ".github/workflows/release.yml": "1cf0cfa965425c31b07c38f0b0b9c06c8d1d8b52a1aad99d06a7b5db1700b902",
    ".github/workflows/release-skills.yml": "e21021e145ab8d50bcad1671042e1040ed0e5e28b8ecf40c3e09aa2cec03ac82",
    ".github/workflows/verify-skills.yml": "30b1eaf3e9c3b778d2144f0cd9eead1590e8ba95b8bc7b6a8a7e6a532b852610",
    ".github/workflows/virustotal-release.yml": "08893856bdfedaa6083f91bf4f5e47ddf1e5c78fb1701b45c034713846491551",
    ".github/workflows/check-docs.yml": "d8bfec715ad91619a642dd498c1730095bf1e8ba0e10ec134e3ff2b218e55877",
    ".github/workflows/docs-policy.yml": "de98832d93fa48dcdc6c4b6cd62370be69802fd3d80afa77a15668d2fd1f1294",
    "docs/docs-policy-consumers.md": "ce230b5c825d775ef9c92e81aa75aab59bf77c2b5f6803558a01cb3c32d6834d",
    "README.md": "d70a36e31587aa61c3ed51f8e185093b02a5c24ca90d166a88688fce7dd968c0",
    "docs/python-consumers.md": "ec12d421597555820ca143eee0c67fa186f6e9021495668d358ad33902b19d9d",
    "docs/pypi-publishing.md": "f41d6741b68d155e679e3457bb49309c50639372fa9a617682418d1d6e2a715b",
    "docs/archive-consumers.md": "229cd68eee8e5257cccbbf214951e22b246d4c1fd9716aac6f6c51fae5d1940c",
    "docs/binary-consumers.md": "b849dcd404f6148a4031f10a53b3b253a8f836c80ec69b77d6ec35b14466e45d",
    "docs/skill-consumers.md": "ecc932e0c1e9e4a0d58ad4bd4aadfb7fc7728264de050fdaa3d03282c04f2062",
    "docs/consumer-prerequisites.md": "f3a7e95428362bc5bca3063d3b79225839d7cefc72c566cc933456b2d723d6eb",
    "docs/guarantees-and-evidence.md": "f2af7e1e9ccd0afb34742485e1309cda1604b004dd08ad86cd2bcad3bd3629fe",
    "docs/verify-a-release.md": "0cf8d96a118427a5a7dde292d29677aed69065ee27fe2af254594e8d6169b7fa",
    "docs/egress-check.md": "2165984d3e48e890d82fba4f815c5d192905cdefad544542fd9423b87fed27bb",
    "docs/re-pinning.md": "46c79e8ca50ad10f6d9b402b834b1d5a363368b0cc504e5fdd0c72653ff91409",
    "SECURITY.md": "9f9cea868cdb60a00c98ebaa892125d83a94fba1589d55227cd239c6af7804f9",
    "docs/secrets-scan-consumers.md": "228bb543e4eadf12ba30b9939e9416a18905d89ba0a371b03707f9be911ff4ba",
    ".github/actions/secrets-scan/rules.toml": "66a77c0521764e6df069de1b32593548cbc198dda16676a4d3d326939f29be19",
    ".github/actions/secrets-scan/identifier-rules.toml": "ea363533f246c28a783fa7d6b7119b3b7bc8a6ac92068e10da93ff17bc97abf0",
    ".github/actions/secrets-scan/scan.sh": "f3e77ee08762f0823749a209b9c107ab523bb46fafa5115517732251cfc65ded",
    ".github/actions/secrets-scan/install.sh": "900309cd747f5fac3cbfa554c36f36014c36b4e218586eedd36ce2cf94731de4",
    ".github/actions/secrets-scan/action.yml": "aea258d67d55d07c663939c6de2b0068547ae085fdb433e28ddd7301e438518f",
    ".github/workflows/betterleaks-release.yml": "4cfc2ace35d233dc0ef77e835af99ad4b828fd0f37da980e1f14b477f119d6b9",
    ".github/workflows/hook-coverage.yml": "1d4e8cefa99931c279587c67f4727b32292314ad2e10a3122b65bfbbd4d33c73",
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
