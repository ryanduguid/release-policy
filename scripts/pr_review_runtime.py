# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Shared validation, pricing and bounded HTTP helpers for the PR-review engine."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import socket
import sys
from decimal import Context, Decimal, localcontext
from http.client import HTTPException, HTTPSConnection
from pathlib import Path, PurePosixPath
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

_FULL_SHA = re.compile(r"[0-9a-f]{40}\Z")
_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")

MODELS = ("claude-opus-5-5", "claude-sonnet-5-5")
PR_AGENT_SHA = "06a2991c0ce6b055c77fbcbd7f09faf4c5acfcaf"
ANTHROPIC_API = "https://api.anthropic.com/v1/"
ANTHROPIC_VERSION = "2026-10-21"
SCANNER_VERSION = "betterleaks/2.0.3"
MAX_RESPONSE_BYTES = 12_000_000

POLICY_REPOSITORY = "ryanduguid/release-policy"
POLICY_REPOSITORY_ID = 1336599635
OWNER_ID = 152749594
MODE = "central_public_report_v1"
WORKFLOW_REF = POLICY_REPOSITORY + "/.github/workflows/pr-review-central.yml@refs/heads/main"
_PUBLIC_URL = re.compile(
    r"https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)/"
    r"([A-Za-z0-9_.-]{1,100})/pull/([1-9][0-9]{0,9})",
    re.ASCII,
)

_SECRET_TOKEN = re.compile(r"(?:sk-ant-|gh[pousr]_|github_pat_)[A-Za-z0-9_-]+")
_DECIMAL_DIGITS = re.compile(r"[0-9]+\Z")
_JSON_ESCAPE = re.compile(
    r"\\(?:u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[\"\\/bfnrt])"
)
# Consume the entire hash run even when there is no opening bracket.
_WORKFLOW_DELIM = re.compile(r":{2,}|#{2,}\[?")
_MONEY = Context(prec=700)
Fetch = Callable[[str], Any]

REVIEW_SCHEMA: dict[str, Any] = {
    "type": "object", "additionalProperties": False, "required": ["review"],
    "properties": {"review": {
        "type": "object", "additionalProperties": False,
        "required": ["key_issues_to_review", "security_concerns", "merge_recommendation", "risk_level"],
        "properties": {
            "risk_level": {"type": "string", "enum": ["low", "medium", "high"]},
            "merge_recommendation": {"type": "string", "enum": ["safe_to_merge", "merge_with_caution", "changes_required"]},
            "security_concerns": {"type": "string", "minLength": 1},
            "key_issues_to_review": {"type": "array", "maxItems": 12, "items": {
                "type": "object", "additionalProperties": False,
                "required": ["relevant_file", "issue_header", "issue_content", "start_line", "end_line"],
                "properties": {
                    "relevant_file": {"type": "string"},
                    "issue_header": {"type": "string", "pattern": r"^\[P[0-3]\] .+"},
                    "issue_content": {"type": "string", "minLength": 1, "maxLength": 4000},
                    "start_line": {"type": "integer", "minimum": 1},
                    "end_line": {"type": "integer", "minimum": 1},
                },
            }},
        },
    }},
}


class ReviewError(Exception):
    """A sanitised failure code; no remote body or source excerpt belongs here."""


def require(condition: Any, code: str) -> None:
    if not condition:
        raise ReviewError(code)


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def write_json(path: Path, value: Any) -> None:
    # Operator CLI flags (--policy, --snapshot, --report) choose local file paths.
    path.write_bytes(canonical(value) + b"\n")  # NOSONAR


def read_json(path: Path) -> Any:
    # Operator CLI flags (--policy, --snapshot, --report) choose local file paths.
    require(path.stat().st_size <= MAX_RESPONSE_BYTES, "oversized_json")  # NOSONAR
    return json.loads(path.read_bytes())  # NOSONAR


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: Any, msg: Any,
                         headers: Any, newurl: Any) -> Any:
        raise ReviewError("http_redirect_refused")


class KeepAliveConnection(HTTPSConnection):
    def connect(self) -> None:
        super().connect()
        # Anthropic's long-request guidance: TCP keep-alive stops networks
        # dropping a connection that waits minutes for a non-streaming reply.
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 60)


class KeepAliveHTTPSHandler(HTTPSHandler):
    def https_open(self, req: Any) -> Any:
        # Without a context argument the connection builds Python's default verified context.
        return self.do_open(KeepAliveConnection, req)


def _decode_json_escapes(raw_text: str) -> tuple[str, list[int]]:
    """Decode JSON escapes and map each raw index to its decoded index."""
    decoded: list[str] = []
    raw_to_dec: list[int] = []
    pos = 0
    for match in _JSON_ESCAPE.finditer(raw_text):
        start, end = match.span()
        chunk = raw_text[pos:start]
        base = len(decoded)
        decoded.extend(chunk)
        raw_to_dec.extend(range(base, base + len(chunk)))
        char = json.loads(f'"{match[0]}"').encode("utf-8", "replace").decode("utf-8")
        char_index = len(decoded)
        decoded.append(char)
        raw_to_dec.extend([char_index] * (end - start))
        pos = end
    tail = raw_text[pos:]
    base = len(decoded)
    decoded.extend(tail)
    raw_to_dec.extend(range(base, base + len(tail)))
    return "".join(decoded), raw_to_dec


def _find_spans(text: str, key: str) -> list[tuple[int, int]]:
    spans = [match.span() for match in _SECRET_TOKEN.finditer(text)]
    if key:
        spans.extend((match.start(), match.start() + len(key))
                     for match in re.finditer(f"(?={re.escape(key)})", text))
    return spans


def _apply_spans(text: str, spans: list[tuple[int, int]], safe_len: int) -> str:
    """Merge overlapping spans and replace them up to safe_len."""
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    out: list[str] = []
    pos = 0
    for start, end in merged:
        if start >= safe_len:
            break
        out.append(text[pos:start])
        out.append("[redacted]")
        pos = end
    out.append(text[pos:safe_len])
    return "".join(out)


def _content_length_ok(headers: Any, actual_bytes: int) -> bool:
    """Verify a single RFC 9110 decimal-digit Content-Length matches actual_bytes."""
    get_all = getattr(headers, "get_all", None)
    raw_values = get_all("Content-Length") if get_all is not None else None
    if not raw_values:
        return True
    if len(raw_values) != 1:
        return False
    token = raw_values[0].strip(" \t")
    if len(token) > 18 or not _DECIMAL_DIGITS.fullmatch(token):
        return False
    return actual_bytes == int(token)


def _read_api_error(error: HTTPError, key: str) -> tuple[bytes, bool] | None:
    read_limit = 16384 + max(len(key.encode("utf-8")) * 6, 1024)
    try:
        raw = error.read(read_limit + 1)
    except (OSError, HTTPException, ValueError):
        return None
    truncated = len(raw) > read_limit
    if truncated:
        raw = raw[:read_limit]
    if not truncated and not _content_length_ok(error.headers, len(raw)):
        return None
    return raw, truncated


def _sanitise_api_error_bytes(raw: bytes, truncated: bool, key: str) -> str:
    raw_text = raw.decode("utf-8", "replace")
    text, raw_to_dec = _decode_json_escapes(raw_text)
    spans = _find_spans(text, key)
    spans.extend((raw_to_dec[s], raw_to_dec[e - 1] + 1) for s, e in _find_spans(raw_text, key))
    safe_len = max(0, len(text) - (len(key) + 256)) if truncated else len(text)
    collapsed = " ".join(_apply_spans(text, spans, safe_len).splitlines())
    return _WORKFLOW_DELIM.sub(
        lambda m: m[0] if m[0].endswith("#") else " ".join(m[0]), collapsed
    )[:4096]


def _sanitised_api_error(error: HTTPError, key: str) -> str:
    """Bounded single-line API error text for the log, without credentials."""
    loaded = _read_api_error(error, key)
    return "" if loaded is None else _sanitise_api_error_bytes(*loaded, key)


def _is_anthropic_billing_refusal(raw: bytes) -> bool:
    try:
        body = _parse_api_json(raw)
    except (ValueError, ReviewError):
        return False
    if not isinstance(body, dict) or body.get("type") != "error":
        return False
    err = body.get("error")
    if not isinstance(err, dict):
        return False
    kind, message = err.get("type"), err.get("message")
    return kind == "billing_error" or (
        kind == "invalid_request_error"
        and isinstance(message, str)
        and "credit balance is too low" in message.lower()
    )


def _api_error_code(anthropic: bool, status: int, loaded: tuple[bytes, bool] | None) -> str:
    if (
        anthropic
        and status in (400, 402)
        and loaded is not None
        and not loaded[1]
        and _is_anthropic_billing_refusal(loaded[0])
    ):
        return "anthropic_billing_refused"
    return f"http_{status}"


def _parse_api_json(body: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        require(len(items) == len(dict(items)), "duplicate_api_json_key")
        return dict(items)

    def constant(_value: str) -> None:
        raise ReviewError("non_finite_api_json_number")

    return json.loads(body, object_pairs_hook=pairs, parse_constant=constant)


def request_json(url: str, key: str, payload: Any = None, *,
                 response_observer: Callable[[], None] | None = None,
                 timeout: int = 240) -> Any:
    """Send only to fixed API origins; never forward a credential through a redirect."""
    anthropic = url.startswith(ANTHROPIC_API)
    require(anthropic or url.startswith("https://api.github.com/"), "untrusted_api_origin")
    # A dot segment could reach another endpoint of the fixed origin with the same key.
    require(not {".", ".."} & {unquote(part) for part in urlsplit(url).path.split("/")},
            "dot_segment_api_path")
    headers = {"Accept": "application/json", "User-Agent": "independent-pr-review/1"}
    if anthropic:
        headers.update({"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION})
    else:
        require(not key, "github_auth_not_permitted")
    if payload is not None:
        headers["Content-Type"] = "application/json"
    # The origin is fixed, and literal or percent-encoded dot segments are refused above.
    req = Request(url, data=None if payload is None else canonical(payload), headers=headers)  # NOSONAR
    try:
        with build_opener(NoRedirect(), KeepAliveHTTPSHandler()).open(req, timeout=timeout) as response:
            if response_observer is not None:
                response_observer()
            body = response.read(MAX_RESPONSE_BYTES + 1)
        require(len(body) <= MAX_RESPONSE_BYTES, "oversized_api_response")
        return _parse_api_json(body)
    except HTTPError as error:
        try:
            if response_observer is not None:
                response_observer()
            loaded = _read_api_error(error, key)
            detail = "" if loaded is None else _sanitise_api_error_bytes(*loaded, key)
            if detail:
                print(f"API error body: {detail}", file=sys.stderr)
            raise ReviewError(_api_error_code(anthropic, error.code, loaded)) from None
        finally:
            error.close()
    except (URLError, TimeoutError, OSError, ValueError):
        raise ReviewError("api_transport_or_json_error") from None


def validate_policy(policy: dict[str, Any]) -> None:
    require(policy["schema"] == 1 and policy["mode"] == "advisory", "unsupported_policy")
    require(tuple(policy["models"]) == MODELS, "forbidden_model_or_fallback")
    require(policy["private_repositories"] is False, "private_routes_not_qualified")
    for field, ceiling in (("max_review_usd", 3), ("max_chunks", 12), ("chunk_bytes", 180000),
                           ("output_tokens", 16000)):
        value = policy[field]
        require(type(value) in (int, float) and math.isfinite(value) and 0 < value <= ceiling,
                "invalid_budget_or_size_limit")
    require(all(type(policy[field]) is int for field in ("max_chunks", "chunk_bytes", "output_tokens")),  # pylint: disable=unidiomatic-typecheck
            "non_integer_size_limit")
    require(isinstance(policy["instructions"], str) and len(policy["instructions"]) <= 8000,
            "invalid_review_instructions")
    require(set(policy["prices"]) == set(MODELS), "invalid_price_ceiling")
    for model in MODELS:
        prices = policy["prices"][model]
        require(set(prices) == {"input", "output"}
                and all(type(prices[field]) in (int, float) and math.isfinite(prices[field])
                        and 0 < prices[field] <= 25 for field in prices), "invalid_price_ceiling")


def safe_path(path: str) -> None:
    parts = PurePosixPath(path).parts
    require(isinstance(path, str) and path and not path.startswith("/")
            and all(part not in (".", "..") for part in parts)
            and not any(char in path for char in "\\\r\n\x00"), "unsafe_file_path")
    lower = path.lower()
    require(not re.search(r"(?:^|/)(?:\.env(?:\.|$)|\.secrets|credentials|secrets/|private[-_]key)", lower)
            and not lower.endswith((".pem", ".key", ".p12", ".pfx", ".token", ".tokens")),
            "secret_path_refused")


def verify_snapshot(snapshot: dict[str, Any], policy: dict[str, Any], policy_sha: str) -> None:
    validate_policy(policy)
    require(snapshot["schema"] == 1 and snapshot["policy_sha"] == policy_sha
            and _FULL_SHA.fullmatch(policy_sha) and snapshot["policy_hash"] == digest(policy)
            and snapshot["engine_sha"] == PR_AGENT_SHA, "snapshot_policy_mismatch")
    require(snapshot["context_hash"] == digest({k: v for k, v in snapshot.items() if k != "context_hash"}),
            "snapshot_hash_mismatch")
    require(_REPOSITORY.fullmatch(snapshot["repository"]) and type(snapshot["pr"]) is int  # pylint: disable=unidiomatic-typecheck
            and snapshot["pr"] > 0, "invalid_pr")
    require(all(_FULL_SHA.fullmatch(snapshot[side]) for side in ("head", "base", "merge_base")), "invalid_commit")
    require(snapshot["scanner_version"] == SCANNER_VERSION, "missing_secret_scan")
    require(snapshot["files"] and len({f["path"] for f in snapshot["files"]}) == len(snapshot["files"]),
            "invalid_snapshot_files")
    for f in snapshot["files"]:
        safe_path(f["path"])
        safe_path(f["old_path"])


def chunks(snapshot: dict[str, Any], policy: dict[str, Any]) -> list[list[dict[str, Any]]]:
    limit = policy["chunk_bytes"]
    result: list[list[dict[str, Any]]] = []
    group: list[dict[str, Any]] = []
    group_bytes = 0
    for f in snapshot["files"]:
        item_bytes = len(canonical([f]))
        require(item_bytes <= limit, "file_exceeds_context_budget")
        # Compact JSON arrays add one comma byte between adjacent elements:
        # len([g0,...,gk,f]) == len([g0,...,gk]) + len([f]) - 1.
        if group and group_bytes + item_bytes - 1 > limit:
            result.append(group)
            group = []
            group_bytes = 0
        group_bytes = group_bytes + item_bytes - 1 if group else item_bytes
        group.append(f)
    result.append(group)
    require(len(result) <= policy["max_chunks"], "review_exceeds_chunk_budget")
    return result


def validate_review(review: dict[str, Any], group: list[dict[str, Any]]) -> None:
    require(set(review) == set(REVIEW_SCHEMA["properties"]["review"]["required"]),
            "invalid_review_schema")
    require(isinstance(review["key_issues_to_review"], list) and len(review["key_issues_to_review"]) <= 12,
            "invalid_findings")
    require(isinstance(review["security_concerns"], str) and review["security_concerns"].strip(),
            "missing_security_result")
    require(review["merge_recommendation"] in ("safe_to_merge", "merge_with_caution", "changes_required")
            and review["risk_level"] in ("low", "medium", "high"), "invalid_recommendation")
    files = {f["path"]: max(len(f["before" if f["status"] == "removed" else "after"].splitlines()), 1) for f in group}
    for issue in review["key_issues_to_review"]:
        require(set(issue) == set(REVIEW_SCHEMA["properties"]["review"]["properties"]["key_issues_to_review"]["items"]["required"]),
                "invalid_issue_schema")
        path = issue["relevant_file"]
        require(path in files and type(issue["start_line"]) is int and type(issue["end_line"]) is int  # pylint: disable=unidiomatic-typecheck
                and 1 <= issue["start_line"] <= issue["end_line"] <= files[path], "invalid_finding_location")
        require(isinstance(issue["issue_header"], str) and re.match(r"\[P[0-3]\] .+", issue["issue_header"])
                and isinstance(issue["issue_content"], str) and 0 < len(issue["issue_content"]) <= 4000,
                "invalid_finding_text")


def standard_rate(usage: dict[str, Any]) -> bool:
    """The computed cost prices standard-rate input and output tokens only."""
    return (all(usage.get(field) is None or (type(usage[field]) is int and usage[field] == 0)  # pylint: disable=unidiomatic-typecheck
                for field in ("cache_creation_input_tokens", "cache_read_input_tokens"))
            and usage.get("speed") in (None, "standard") and usage.get("service_tier") in (None, "standard"))


def validate_completion(response: dict[str, Any], model: str) -> str:
    require(response.get("type") == "message" and response.get("role") == "assistant"
            and response.get("model") == model, "unexpected_model")
    require(response.get("stop_reason") == "end_turn", "incomplete_completion")
    blocks: Any = response.get("content")
    require(isinstance(blocks, list) and all(isinstance(block, dict) and block.get("type") in
                                             ("thinking", "redacted_thinking", "text") for block in blocks),
            "unexpected_completion_content")
    texts = [block.get("text") for block in blocks if block["type"] == "text"]
    require(len(texts) == 1 and isinstance(texts[0], str) and texts[0].strip(), "empty_completion")
    require(isinstance(response.get("id"), str) and response["id"], "missing_generation_id")
    usage: Any = response.get("usage")
    require(isinstance(usage, dict) and all(type(usage.get(field)) is int and usage[field] > 0  # pylint: disable=unidiomatic-typecheck
                                            for field in ("input_tokens", "output_tokens")), "missing_usage")
    require(standard_rate(usage), "unexpected_billing_rate")
    return texts[0]


def validate_generation_receipts(report: dict[str, Any]) -> None:
    require(report["schema"] == 3, "unsupported_public_report_schema")
    require(set(report) <= {"schema", "context_hash", "engine_sha", "complete", "remaining_files",
                            "failed_chunks", "reservation_usd", "spent_usd", "reviews"},
            "unexpected_public_report_fields")
    for entry in report["reviews"]:
        require(set(entry) == {"model", "chunk_hashes", "results", "generations"},
                "unexpected_public_review_fields")
        for generation in entry["generations"]:
            require(set(generation) == {"generation_id_sha256", "stop_reason", "usage"}
                    and isinstance(generation["generation_id_sha256"], str)
                    and re.fullmatch(r"[a-f0-9]{64}", generation["generation_id_sha256"])
                    and generation["stop_reason"] == "end_turn", "incomplete_generation_receipt")
            usage = generation["usage"]
            require(set(usage) == {"input_tokens", "output_tokens", "cost"}
                    and all(type(usage[field]) is int and usage[field] > 0  # pylint: disable=unidiomatic-typecheck
                            for field in ("input_tokens", "output_tokens"))
                    and type(usage["cost"]) in (int, float) and math.isfinite(usage["cost"])
                    and usage["cost"] >= 0, "invalid_generation_usage")


def call_cost(usage: dict[str, Any], prices: dict[str, Any]) -> Decimal:
    """Anthropic reports tokens, not money: price them at the policy's list prices."""
    with localcontext(_MONEY):
        return (Decimal(usage["input_tokens"]) * Decimal(str(prices["input"]))
                + Decimal(usage["output_tokens"]) * Decimal(str(prices["output"]))) / Decimal(1_000_000)


def guard_amount(value: Decimal) -> float:
    """Report a one-sided bound: the float never rounds below the decimal amount."""
    amount = float(value)
    return math.nextafter(amount, math.inf) if Decimal.from_float(amount) < value else amount


def write_report(path: Path, report: dict[str, Any]) -> None:
    validate_generation_receipts(report)
    write_json(path, report)


def parse_public_url(url: str) -> tuple[str, int]:
    require(isinstance(url, str) and len(url) <= 512, "invalid_public_pr_url")
    match = _PUBLIC_URL.fullmatch(url)
    if match is None or match[2] in (".", "..") or int(match[3]) > 2147483647:
        raise ReviewError("invalid_public_pr_url")
    return f"{match[1]}/{match[2]}", int(match[3])


def caller_context() -> dict[str, str]:
    expected = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REPOSITORY": POLICY_REPOSITORY,
                "GITHUB_REPOSITORY_ID": str(POLICY_REPOSITORY_ID),
                "GITHUB_REPOSITORY_OWNER_ID": str(OWNER_ID), "GITHUB_ACTOR_ID": str(OWNER_ID),
                "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_WORKFLOW_REF": WORKFLOW_REF}
    require(all(os.environ.get(key) == value for key, value in expected.items()),
            "untrusted_central_dispatch")
    sha, run = os.environ.get("GITHUB_WORKFLOW_SHA", ""), os.environ.get("GITHUB_RUN_ID", "")
    require(_FULL_SHA.fullmatch(sha) and re.fullmatch(r"[1-9][0-9]{0,19}", run),
            "invalid_caller_identity")
    return {"workflow_ref": WORKFLOW_REF, "workflow_sha": sha, "run_id": run}


def anonymous(path: str) -> Any:
    """Read public GitHub metadata without carrying any policy token."""
    return request_json("https://api.github.com/" + path, "")


def pr_metadata(fetch: Fetch, repo: str, number: int) -> dict[str, Any]:
    require(_REPOSITORY.fullmatch(repo) and type(number) is int and number > 0, "invalid_pr")  # pylint: disable=unidiomatic-typecheck
    pr = fetch(f"repos/{repo}/pulls/{number}")
    require(pr["base"]["repo"]["full_name"].casefold() == repo.casefold(), "wrong_repository")
    require(pr["base"]["repo"]["private"] is False, "private_routes_not_qualified")
    for side in ("head", "base"):
        require(_FULL_SHA.fullmatch(pr[side]["sha"]), "invalid_commit")
    require(not pr["draft"] and pr["state"] == "open", "pr_not_ready")
    return pr


def public_identity(fetch: Fetch, repo: str, number: int) -> dict[str, Any]:
    repository = fetch(f"repos/{repo}")
    canonical_repo = repository["full_name"]
    require(parse_public_url(f"https://github.com/{canonical_repo}/pull/{number}")[0].casefold() == repo.casefold()
            and repository["private"] is False and type(repository["id"]) is int  # pylint: disable=unidiomatic-typecheck
            and 0 < repository["id"] != POLICY_REPOSITORY_ID, "public_target_required")
    pr = pr_metadata(fetch, canonical_repo, number)
    require(pr["number"] == number and pr["user"]["type"] == "User"
            and type(pr["user"]["id"]) is int and pr["user"]["id"] == OWNER_ID,  # pylint: disable=unidiomatic-typecheck
            "central_author_required")
    require(type(pr["changed_files"]) is int and 0 < pr["changed_files"] <= 3000,  # pylint: disable=unidiomatic-typecheck
            "unsupported_file_count")
    bound = {"repository": canonical_repo, "repository_id": repository["id"], "author_id": OWNER_ID,
             "changed_files": pr["changed_files"]}
    for side in ("head", "base"):
        source = pr[side]["repo"]
        require(source and source["private"] is False and type(source["id"]) is int  # pylint: disable=unidiomatic-typecheck
                and source["id"] > 0, "public_source_repository_required")
        bound[side + "_repository_id"] = source["id"]
        bound[side] = pr[side]["sha"]
    require(bound["base_repository_id"] == repository["id"], "target_repository_mismatch")
    return bound


def verify_live(snapshot: dict[str, Any], policy: dict[str, Any], policy_sha: str,
                fetch: Fetch = anonymous) -> None:
    require(snapshot.get("snapshot_kind") == MODE
            and snapshot.get("publication_capability") == "report_only"
            and snapshot.get("caller_repository") == POLICY_REPOSITORY
            and snapshot.get("caller_repository_id") == POLICY_REPOSITORY_ID,
            "central_report_capability_required")
    verify_snapshot(snapshot, policy, policy_sha)
    require(snapshot["caller"] == caller_context(), "central_caller_changed")
    current = public_identity(fetch, snapshot["repository"], snapshot["pr"])
    require(current == snapshot["target_identity"]
            and all(current[side] == snapshot[side] for side in ("head", "base")),
            "central_identity_changed")
