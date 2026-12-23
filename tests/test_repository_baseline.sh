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
    ".github/workflows/pr-review-central.yml": "b17d9cf3d7758d71122e068df7dc2c4e264433de6cb20a8d70bf8900ac7d5841",
    ".github/pr-review-build-wheels.txt": "567614fc86335120c54ed44c43f431dc5b618ff95e1ed4a19b423e32227e94dd",
    "docs/pr-review.md": "0d37f94ed7133eae403988ede021782c8da759d94327eda6aa9300f01e33748d",
    ".github/pr-review-policy.json": "71e5b111327cec51395e23dc8502e3eca61f5bb1a499b53c336384875d5b7afc",
    ".github/pr-review-betterleaks.toml": "c349c1fce44b6f37b7df706d3e51de03c0d6b78ad4dc699ab2fe3628948f53ab",
    ".github/workflows/pr-review.yml": "5602f4631f8737e9786f6a6a353bdce7badb7453ca6191da2d9cd59129ffaccf",
    "docs/attribution-consumers.md": "86bfa9f5a779e102c3eb4c0a7c0f97bb23f326b938efc29ef8092840b9833deb",
    ".github/actions/no-ai-attribution/action.yml": "c9181672a3b2e4ab7a486f906ba8481d33aabac5d7fcf21979d32d6b74fe9243",
    ".gitattributes": "caf8767ff6becd4b480dee9faffeedff5fcdc8427fe4742ecd5497d9ee577fce",
    ".github/dependabot.yml": "8b2349cb900ddfc3e64e81f26c10c7790dc9329ebd79b1f5edd59b8903f5a29c",
    ".github/workflows/ci.yml": "61ed691d6fbeeb081ef8252575ccf0459a90463c486e9f2649e0c2a02a7885d2",
    ".github/workflows/sonar.yml": "0a6bfc0afa46c4e8a3fc1fce55fef0d97209dcd4fc14525704d53cdf70385268",
    ".github/workflows/mutation-score.yml": "f4c4911976ac66485312231af7e412fc5f78e399655d2bda3ccd82e5a2bae9e2",
    ".github/workflows/codeql.yml": "efffd486f3ccf99bbbc6bc9510e80531e4096fb8a0b9280bede898fb53a8b4b2",
    ".github/workflows/scorecard.yml": "0cfb357dd0c38ab298a1c761f83f8c087997b05b6038a838ee27655a9199780c",
    ".github/workflows/no-ai-attribution.yml": "2c517d6f7eda8667c8a2eba186ef15d9e27b4c91d4617a39083b0a31f26f2834",
    ".github/workflows/attribution-policy.yml": "007cb9c3ab9f2da43893cdbbcf0293bf3f9935a28cf59c59256676c05c1cfdae",
    ".github/workflows/attribution-repin.yml": "54063185fe65d490ea02fe8c9f747f3ab980f6b043bbb5d390a828302d294c82",
    ".github/workflows/publish-archives.yml": "285405d4da80fc5f7581e47bd92cd3bd7b878088bd56806b91b020fc0552b59c",
    ".github/workflows/release-archive.yml": "9bb8376dc08c34cab9fcececae172296874f2c7ae658d8e924588b1f38bbada1",
    ".github/workflows/release-binary.yml": "1e7bc64060b634eb934aa2e2f92976bec7396df10811134f77e76a8984949d41",
    ".github/workflows/release-binary-preflight.yml": "e8c2ca6cdfbd69c651d3ad462c3444260257cc3603eaadfe956aad111451af58",
    ".github/workflows/release-disposable-binary-canary.yml": "ef854cbacad2751e93dcc3a819ac59e4bf1c3bc7f0a6098a00c78cb44acfe5d8",
    ".github/workflows/release-python.yml": "9a592984a3385283de8b3c329d3e38025ca2b47f6b6f08f16fa9fd533997d14c",
    ".github/workflows/release.yml": "3094a9fb61ddbf59561d266b6940b756d3b4e044093001d7f1eca7a029c3469d",
    ".github/workflows/release-skills.yml": "e21021e145ab8d50bcad1671042e1040ed0e5e28b8ecf40c3e09aa2cec03ac82",
    ".github/workflows/verify-skills.yml": "30b1eaf3e9c3b778d2144f0cd9eead1590e8ba95b8bc7b6a8a7e6a532b852610",
    ".github/workflows/virustotal-release.yml": "08893856bdfedaa6083f91bf4f5e47ddf1e5c78fb1701b45c034713846491551",
    ".github/workflows/check-docs.yml": "c0de6b04e3cc489d25ed1a7b817b04ad2ea3512451f4b53e351b5b3b7feffd89",
    ".github/workflows/docs-policy.yml": "de98832d93fa48dcdc6c4b6cd62370be69802fd3d80afa77a15668d2fd1f1294",
    "docs/docs-policy-consumers.md": "ce230b5c825d775ef9c92e81aa75aab59bf77c2b5f6803558a01cb3c32d6834d",
    "README.md": "b01821578319f2fb1dea1c0edbe8df2d91790251ceb6e6fa905112e8498ade11",
    "docs/python-consumers.md": "f394075beb0d92788c54b37f212db574eaf42f6146d1ab938d7e691f30afd503",
    "docs/pypi-publishing.md": "666e5aea1e655141d07b2465d95707feb3fa920edaa5cc3f62fab4fd8978c101",
    "docs/archive-consumers.md": "1d28e68a6e4faa23b3cfe0be711cb3123dfa9f16583a9f568bdaf9f6f2a18df6",
    "docs/binary-consumers.md": "70acb3a5cd3f19fa8daac13b6d8f603a6371adcfd9576fb3da9ca441b64186cd",
    "docs/skill-consumers.md": "ecc932e0c1e9e4a0d58ad4bd4aadfb7fc7728264de050fdaa3d03282c04f2062",
    "docs/consumer-prerequisites.md": "f3a7e95428362bc5bca3063d3b79225839d7cefc72c566cc933456b2d723d6eb",
    "docs/guarantees-and-evidence.md": "47523a3eb356822ff5562e5e0e79615bcbe0dba4d9cd941338eb4e4dd6f61b09",
    "docs/verify-a-release.md": "0cf8d96a118427a5a7dde292d29677aed69065ee27fe2af254594e8d6169b7fa",
    "docs/egress-check.md": "2165984d3e48e890d82fba4f815c5d192905cdefad544542fd9423b87fed27bb",
    "docs/re-pinning.md": "56a8419b2679cc78a04f60c042306f88c118f83ca0d1748bd4441d774c8f9f91",
    "SECURITY.md": "9f9cea868cdb60a00c98ebaa892125d83a94fba1589d55227cd239c6af7804f9",
    "docs/secrets-scan-consumers.md": "ae9d6108ee9d3b9beab2833a8fcdbdfeb57d29a441382e2d8aea6d659d60dbe8",
    ".github/actions/secrets-scan/rules.toml": "9e479a167c4765eac2062553bd1957a0228ef614c7b62275e8e23ed6190c3e6f",
    ".github/actions/secrets-scan/scan.sh": "ecdf0ad3d0f0e8418c8817564d589963edc8d152ee667a1c2d96204ca4e694f4",
    ".github/actions/secrets-scan/install.sh": "900309cd747f5fac3cbfa554c36f36014c36b4e218586eedd36ce2cf94731de4",
    ".github/actions/secrets-scan/action.yml": "203e6ea46dcdfb1057e3802fa53bc0424913ff276b56d1c4b294430c0a957227",
    ".github/workflows/betterleaks-release.yml": "4cfc2ace35d233dc0ef77e835af99ad4b828fd0f37da980e1f14b477f119d6b9",
    ".github/workflows/hook-coverage.yml": "c4ecbc7ee5cf737ad102c2e16187070d0d792b32900b13796394c63ae9ebba97",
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
