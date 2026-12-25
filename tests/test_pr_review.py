# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import copy
import importlib
import io
import json
import os
import re
import runpy
import socket
import ssl
import sys
import tempfile
import types
import unittest
from contextlib import closing, redirect_stderr
from decimal import Decimal
from http.client import HTTPResponse, IncompleteRead
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parents[1]
# The policy scripts also import one another when invoked by their file path.
sys.path.insert(0, str(ROOT / "scripts"))
review = importlib.import_module("pr_review_runtime")
agent = importlib.import_module("pr_review_agent")
POLICY = json.loads((ROOT / ".github/pr-review-policy.json").read_bytes())


class SchemaRejection(ValueError):
    """Stand in for the installed native validator's dedicated rejection type."""


HEAD, BASE, POLICY_SHA, MERGE_BASE = (char * 40 for char in "abcd")
REPO = "example/repository"
PR = 7


def metadata(**changes):
    pr = {"number": PR, "state": "open", "draft": False, "changed_files": 1, "author_association": "OWNER",
          "head": {"sha": HEAD}, "base": {"sha": BASE, "repo": {"full_name": REPO, "private": False, "id": 123}},
          "user": {"login": "example"}}
    pr.update(changes)
    return pr


def snapshot(files=None, **overrides):
    frozen = [{
        "path": "code.py", "old_path": "code.py", "status": "modified",
        "patch": "@@ -1 +1 @@\n-return False\n+return True",
        "before": "return False\n", "after": "return True\n",
    }] if files is None else files
    snap = {
        "schema": 1, "repository": REPO, "pr": PR, "head": HEAD, "base": BASE,
        "policy_sha": POLICY_SHA, "policy_hash": review.digest(POLICY),
        "engine_sha": review.PR_AGENT_SHA, "merge_base": MERGE_BASE,
        "scanner_version": review.SCANNER_VERSION, "files": frozen,
        "snapshot_kind": "installed_pr_review_v1", "publication_capability": "status",
        "caller_repository": REPO, "repository_id": 123, "caller_repository_id": 123,
        "date": "2026-10-03",
    }
    snap.update(overrides)
    snap["context_hash"] = review.digest({k: v for k, v in snap.items() if k != "context_hash"})
    return snap


def clean_result():
    return {"key_issues_to_review": [], "security_concerns": "No",
            "merge_recommendation": "safe_to_merge", "risk_level": "low"}


def finding():
    return {"relevant_file": "code.py", "issue_header": "[P1] Wrong result",
            "issue_content": "The change returns True for a case requiring False.",
            "start_line": 1, "end_line": 1}


def completion(selected_model, **changes):
    obj = {"id": f"msg_1-{review.MODELS.index(selected_model)}", "type": "message", "role": "assistant",
           "model": selected_model, "stop_reason": "end_turn",
           "content": [{"type": "thinking", "thinking": "", "signature": "fixture"},
                       {"type": "text", "text": json.dumps({"review": clean_result()})}],
           "usage": {"input_tokens": 100, "output_tokens": 100}}
    obj.update(changes)
    return obj


def counted(paid=None):
    """Answer each free token count with one token; send paid calls to paid."""
    def send(url, key, body=None, **kwargs):
        if url.endswith("/count_tokens"):
            return {"input_tokens": 1}
        return completion(body["model"]) if paid is None else paid(url, key, body, **kwargs)
    return send


def model_report(snap=None):
    snap = snapshot() if snap is None else snap
    groups = review.chunks(snap, POLICY)
    return {"schema": 3, "context_hash": snap["context_hash"], "complete": True, "engine_sha": review.PR_AGENT_SHA,
            "remaining_files": [], "failed_chunks": 0, "reviews": [
                {"model": model,
                 "chunk_hashes": [review.digest(group) for group in groups],
                 "results": [clean_result() for _ in groups],
                 "generations": [{"stop_reason": "end_turn",
                                  "generation_id_sha256": review.hashlib.sha256(f"msg_{review.MODELS.index(model)}-{i}".encode()).hexdigest(),
                                  "usage": {"input_tokens": 100, "output_tokens": 100, "cost": 0.0024}}
                                 for i, _ in enumerate(groups)]} for model in review.MODELS]}


class ReviewBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}))

    def test_policy_allows_exactly_two_distinct_models(self):
        review.validate_policy(POLICY)
        for field, value in (("models", ["claude"]), ("mode", "enforce"), ("schema", 2),
                             ("private_repositories", True), ("max_review_usd", float("nan")),
                             ("max_review_usd", 4),
                             ("output_tokens", 16001), ("output_tokens", 15999.5), ("output_tokens", True),
                             ("max_chunks", 1.5), ("instructions", "x" * 8001)):
            policy = copy.deepcopy(POLICY)
            policy[field] = value
            with self.subTest(field=field), self.assertRaises(review.ReviewError):
                review.validate_policy(policy)
        for prices in ({review.MODELS[0]: POLICY["prices"][review.MODELS[0]]},
                       {**POLICY["prices"], "claude-haiku-5-5": {"input": 1, "output": 5}}):
            with self.subTest(prices=prices), self.assertRaisesRegex(review.ReviewError, "invalid_price_ceiling"):
                review.validate_policy({**POLICY, "prices": prices})
        for price in ({"input": 4}, {"input": 4, "output": 20, "cache_read": 1}, {"input": 0, "output": 20},
                      {"input": 26, "output": 20}, {"input": True, "output": 20}, {"input": "4", "output": 20},
                      {"input": 4, "output": float("inf")}):
            policy = copy.deepcopy(POLICY)
            policy["prices"][review.MODELS[0]] = price
            with self.subTest(price=price), self.assertRaisesRegex(review.ReviewError, "invalid_price_ceiling"):
                review.validate_policy(policy)

    def test_file_paths_refuse_unsafe_and_secret_paths(self):
        for path in ("/absolute", "../outside", "line\nbreak", "a\\b", "credentials", "secrets/key.txt",
                     ".env.production", "private_key.txt", "cert.pem", "a.token"):
            with self.subTest(path=path), self.assertRaises(review.ReviewError):
                review.safe_path(path)
        review.safe_path("src/normal.py")

    def test_larger_complete_records_preserve_source_and_exact_byte_boundaries(self):
        before = 'x = "\\β🙂"\r\n' * 3500
        after = "y" + before[1:]
        patch = "@@ -1 +1 @@\n-" + before.splitlines()[0] + "\n+" + after.splitlines()[0]
        snap = snapshot(files=[{"path": "code.py", "old_path": "code.py", "status": "modified",
                                "patch": patch, "before": before, "after": after}])
        size = len(review.canonical(snap["files"]))
        self.assertGreater(size, 120000)
        self.assertLessEqual(size, 180000)
        groups = review.chunks(snap, POLICY)
        self.assertEqual(groups, [snap["files"]])
        self.assertEqual(review.chunks(snap, {**POLICY, "chunk_bytes": size}), groups)
        with self.assertRaisesRegex(review.ReviewError, "file_exceeds_context_budget"):
            review.chunks(snap, {**POLICY, "chunk_bytes": size - 1})
        for value in (180001, True, 180000.5):
            with self.subTest(value=value), self.assertRaises(review.ReviewError):
                review.validate_policy({**POLICY, "chunk_bytes": value})

        def boundary_record(padding, heading=""):
            text = "return True" + " " * padding + "\n"
            patch_text = "@@ -1 +1 @@" + heading + "\n-return False\n+" + text.rstrip("\n")
            return snapshot(files=[{"path": "code.py", "old_path": "code.py", "status": "modified",
                                    "patch": patch_text, "before": "return False\n", "after": text}])

        overhead = len(review.canonical(boundary_record(0)["files"]))
        padding, odd_byte = divmod(POLICY["chunk_bytes"] - overhead, 2)
        exact = boundary_record(padding, " " * odd_byte)
        self.assertEqual(len(review.canonical(exact["files"])), 180000)
        self.assertEqual(review.chunks(exact, POLICY), [exact["files"]])
        over = boundary_record(padding, " " * (odd_byte + 1))
        self.assertEqual(len(review.canonical(over["files"])), 180001)
        send = mock.Mock()
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic-fixture-key"}), \
                self.assertRaisesRegex(review.ReviewError, "file_exceeds_context_budget"):
            agent.review_snapshot(over, POLICY, send)
        send.assert_not_called()
        with self.assertRaisesRegex(review.ReviewError, "snapshot_policy_mismatch"):
            review.verify_snapshot(exact, {**POLICY, "chunk_bytes": 120000}, POLICY_SHA)

    def test_unready_private_and_invalid_metadata_fail(self):
        for pr in (metadata(draft=True), metadata(state="closed"), metadata(head={"sha": "bad"}),
                   metadata(base={"sha": BASE, "repo": {"full_name": "other/repo", "private": False}}),
                   metadata(base={"sha": BASE, "repo": {"full_name": REPO, "private": True}})):
            with self.assertRaises(review.ReviewError):
                review.pr_metadata(lambda _path: pr, REPO, PR)
        for repo, number in (("../bad", PR), (REPO, 0), (REPO, True)):
            with self.assertRaises(review.ReviewError):
                review.pr_metadata(lambda _path: metadata(), repo, number)
        self.assertEqual(review.pr_metadata(lambda _path: metadata(), REPO, PR)["number"], PR)

    def test_snapshot_integrity_and_required_receipt(self):
        snap = snapshot()
        review.verify_snapshot(snap, POLICY, POLICY_SHA)
        for field, value, expected in (("policy_sha", HEAD, "policy_mismatch"),
                                        ("context_hash", "bad", "hash_mismatch"),
                                        ("head", "bad", "invalid_commit"),
                                        ("repository", "bad", "invalid_pr"),
                                        ("files", [], "snapshot_files"),
                                        ("scanner_version", "none", "missing_secret_scan")):
            bad = copy.deepcopy(snap)
            bad[field] = value
            if field != "context_hash":
                bad["context_hash"] = review.digest({k: v for k, v in bad.items() if k != "context_hash"})
            with self.subTest(field=field), self.assertRaisesRegex(review.ReviewError, expected):
                review.verify_snapshot(bad, POLICY, POLICY_SHA)

    def test_chunks_never_drop_or_split_a_file(self):
        snap = snapshot()
        snap["files"] *= 3
        policy = {**POLICY, "chunk_bytes": len(review.canonical([snap["files"][0]])) + 1}
        self.assertEqual(len(review.chunks(snap, policy)), 3)
        with self.assertRaisesRegex(review.ReviewError, "chunk_budget"):
            review.chunks(snap, {**policy, "max_chunks": 2})
        with self.assertRaisesRegex(review.ReviewError, "file_exceeds"):
            review.chunks(snap, {**policy, "chunk_bytes": 1})

    def test_chunks_account_exact_bytes_in_linear_passes(self):
        files = [
            {"path": f"f{i}.py", "old_path": f"f{i}.py", "status": "modified",
             "patch": f"@@ -1 +1 @@\n-a\n+β🙂{i}", "before": "a\n", "after": f"β🙂{i}\n"}
            for i in range(5)
        ]
        snap = snapshot(files=files)
        two_bytes = len(review.canonical(files[:2]))
        exact = review.chunks(snap, {**POLICY, "chunk_bytes": two_bytes})
        self.assertEqual(exact, [files[:2], files[2:4], files[4:]])
        tight = review.chunks(snap, {**POLICY, "chunk_bytes": two_bytes - 1})
        self.assertEqual(tight, [[f] for f in files])
        total_bytes = len(review.canonical(files))
        with mock.patch.object(review, "canonical", wraps=review.canonical) as wrapped:
            all_one = review.chunks(snap, {**POLICY, "chunk_bytes": total_bytes})
        self.assertEqual(all_one, [files])
        self.assertEqual(wrapped.call_count, len(files))

    def test_message_shape_model_and_standard_rate_usage_are_required(self):
        model = review.MODELS[0]
        text = json.dumps({"review": clean_result()})
        self.assertEqual(review.validate_completion(completion(model), model), text)
        usage = completion(model)["usage"]
        for changes in ({"cache_creation_input_tokens": None, "cache_read_input_tokens": 0,
                         "speed": "standard", "service_tier": "standard", "inference_geo": "us"}, {}):
            self.assertEqual(review.validate_completion(completion(model, usage={**usage, **changes}), model), text)
        text_block = {"type": "text", "text": text}
        for changes, expected in (({"model": review.MODELS[1]}, "unexpected_model"), ({"model": None}, "unexpected_model"),
                                   ({"type": "error"}, "unexpected_model"), ({"role": "user"}, "unexpected_model"),
                                   ({"content": [{"type": "tool_use"}, text_block]}, "unexpected_completion_content"),
                                   ({"content": ["text"]}, "unexpected_completion_content"),
                                   ({"content": None}, "unexpected_completion_content"),
                                   ({"content": [text_block, text_block]}, "empty_completion"),
                                   ({"content": [{"type": "thinking"}]}, "empty_completion"),
                                   ({"content": [{"type": "text", "text": " "}]}, "empty_completion"),
                                   ({"content": [{"type": "text"}]}, "empty_completion"),
                                   ({"id": ""}, "generation_id"), ({"id": None}, "generation_id"),
                                   ({"usage": None}, "missing_usage"), ({"usage": {}}, "missing_usage"),
                                   ({"usage": {"input_tokens": True, "output_tokens": 1}}, "missing_usage"),
                                   ({"usage": {"input_tokens": 1, "output_tokens": 0}}, "missing_usage")):
            with self.subTest(changes=changes), self.assertRaisesRegex(review.ReviewError, expected):
                review.validate_completion(completion(model, **changes), model)
        for changes in ({"cache_creation_input_tokens": 5}, {"cache_read_input_tokens": 1},
                        {"cache_read_input_tokens": False}, {"speed": "fast"}, {"service_tier": "priority"},
                        {"service_tier": "batch"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(review.ReviewError, "unexpected_billing_rate"):
                review.validate_completion(completion(model, usage={**usage, **changes}), model)
        for reason in ("max_tokens", "refusal", "pause_turn", "tool_use", "stop_sequence",
                       "model_context_window_exceeded", None):
            with self.subTest(reason=reason), self.assertRaisesRegex(review.ReviewError, "incomplete_completion"):
                review.validate_completion(completion(model, stop_reason=reason), model)

    def test_cost_is_priced_exactly_from_usage_at_list_prices(self):
        prices = POLICY["prices"]
        self.assertEqual(review.call_cost({"input_tokens": 100, "output_tokens": 100}, prices[review.MODELS[0]]),
                         Decimal("0.0024"))
        self.assertEqual(review.call_cost({"input_tokens": 376000, "output_tokens": 16000}, prices[review.MODELS[0]])
                         + review.call_cost({"input_tokens": 376000, "output_tokens": 16000}, prices[review.MODELS[1]]),
                         Decimal("2.736"))
        self.assertEqual(review.call_cost({"input_tokens": 1, "output_tokens": 1}, {"input": 0.1, "output": 0.2}),
                         Decimal("3E-7"))

    def test_review_shapes_and_locations_fail_closed(self):
        group = snapshot()["files"]
        clean = clean_result()
        review.validate_review(clean, group)
        for changes in ({"extra": "field"}, {"key_issues_to_review": "none"}, {"security_concerns": ""},
                        {"merge_recommendation": "approved"}, {"risk_level": "unknown"}):
            with self.assertRaises(review.ReviewError):
                review.validate_review({**clean, **changes}, group)
        for index, issue in enumerate((finding(), {**finding(), "relevant_file": "other.py"}, {**finding(), "start_line": True},
                                       {**finding(), "end_line": 100}, {**finding(), "issue_header": "Good job"},
                                       {**finding(), "issue_content": ""}, {**finding(), "extra": 1})):
            result = {**clean, "key_issues_to_review": [issue]}
            if index == 0:
                review.validate_review(result, group)
            else:
                with self.assertRaises(review.ReviewError):
                    review.validate_review(result, group)
        removed_group = [{**group[0], "status": "removed", "before": "a\nb\n", "after": ""}]
        review.validate_review({**clean, "key_issues_to_review": [{**finding(), "start_line": 2, "end_line": 2}]},
                               removed_group)

    def test_json_transport_is_bounded_redirect_free_and_sanitised(self):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b'{"ok":true}'
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(review, "build_opener", return_value=opener):
            with self.assertRaisesRegex(review.ReviewError, "github_auth_not_permitted"):
                review.request_json("https://api.github.com/test", "fixture-key")
            self.assertEqual(review.request_json("https://api.github.com/test", ""), {"ok": True})
            self.assertIsNone(opener.open.call_args.args[0].get_header("Authorization"))
            self.assertIsNone(opener.open.call_args.args[0].get_header("X-api-key"))
            review.request_json("https://api.anthropic.com/v1/messages", "fixture-key", {"x": 1}, timeout=600)
            request = opener.open.call_args.args[0]
            self.assertEqual(request.get_header("X-api-key"), "fixture-key")
            self.assertEqual(request.get_header("Anthropic-version"), "2026-10-21")
            self.assertIsNone(request.get_header("Authorization"))
            self.assertEqual(opener.open.call_args.kwargs, {"timeout": 600})
            for error in (HTTPError("url", 429, "secret-body", {}, None), URLError("secret-body"),
                          TimeoutError("secret-body"), ValueError("secret-body")):
                opener.open.side_effect = error
                captured = io.StringIO()
                with redirect_stderr(captured), self.assertRaises(review.ReviewError) as caught:
                    review.request_json("https://api.github.com/test", "")
                self.assertNotIn("secret-body", str(caught.exception))
                self.assertNotIn("secret-body", captured.getvalue())
            payload = (
                b'{"type":"error","error":{"type":"invalid_request_error",'
                b'"message":"unsupported regex in pattern"},"request_id":"req_1",'
                b'"echo":"fixture-key sk-ant-api03-secretvalue"}'
            )
            opener.open.side_effect = HTTPError("url", 400, "Bad Request", {}, io.BytesIO(payload))
            captured = io.StringIO()
            with redirect_stderr(captured), self.assertRaises(review.ReviewError) as caught:
                review.request_json(review.ANTHROPIC_API + "messages/count_tokens", "fixture-key", {"x": 1})
            self.assertEqual(str(caught.exception), "http_400")
            self.assertNotIn("fixture-key", str(caught.exception))
            logged = captured.getvalue()
            self.assertIn("unsupported regex in pattern", logged)
            self.assertIn("API error body:", logged)
            self.assertNotIn("fixture-key", logged)
            self.assertNotIn("sk-ant-api03-secretvalue", logged)
            opener.open.side_effect = HTTPError(
                "url", 400, "Bad Request", {},
                io.BytesIO(b'{"error":{"message":"still visible sk-ant-api03-other"}}'))
            captured = io.StringIO()
            with redirect_stderr(captured), self.assertRaisesRegex(review.ReviewError, "http_400"):
                review.request_json(review.ANTHROPIC_API + "messages/count_tokens", "")
            self.assertIn("still visible", captured.getvalue())
            self.assertNotIn("sk-ant-api03-other", captured.getvalue())

            class Unreadable(io.RawIOBase):
                def readable(self) -> bool:
                    return True

                def read(self, size: int = -1) -> bytes:
                    raise OSError("unread-secret")

            opener.open.side_effect = HTTPError("url", 500, "Error", {}, Unreadable())
            captured = io.StringIO()
            with redirect_stderr(captured), self.assertRaisesRegex(review.ReviewError, "http_500"):
                review.request_json(review.ANTHROPIC_API + "messages", "fixture-key")
            self.assertNotIn("unread-secret", captured.getvalue())
            opener.open.side_effect = None
            observer = mock.Mock()
            review.request_json("https://api.github.com/test", "", response_observer=observer)
            observer.assert_called_once()
            for raw, code in ((b'{"cost":0,"cost":1}', "duplicate_api_json_key"),
                              (b'{"cost":NaN}', "non_finite_api_json_number")):
                response.__enter__.return_value.read.return_value = raw
                with self.assertRaisesRegex(review.ReviewError, code):
                    review.request_json("https://api.github.com/test", "")
            response.__enter__.return_value.read.return_value = b"x" * (review.MAX_RESPONSE_BYTES + 1)
            with self.assertRaisesRegex(review.ReviewError, "oversized"):
                review.request_json("https://api.github.com/test", "")
        for url in ("https://attacker.example", "https://openrouter.ai/api/v1/key",
                    "https://api.anthropic.com/v2/messages", "https://api.anthropic.com.attacker.example/v1/"):
            with self.subTest(url=url), mock.patch.object(review, "build_opener") as opener, \
                    self.assertRaisesRegex(review.ReviewError, "origin"):
                review.request_json(url, "fixture-key")
            opener.assert_not_called()
        for path in ("repos/../user", "repos/owner/./name", "repos/%2E%2E/user", "repos/owner/..?ref=x"):
            with (self.subTest(path=path), mock.patch.object(review, "build_opener") as opener,
                  self.assertRaisesRegex(review.ReviewError, "dot_segment_api_path")):
                review.request_json("https://api.github.com/" + path, "")
            opener.assert_not_called()
        with self.assertRaisesRegex(review.ReviewError, "redirect"):
            review.NoRedirect().redirect_request(None, None, 302, "", {}, "https://attacker.example")

    def test_error_text_only_spaces_complete_workflow_delimiters(self):
        hashes = "#" * 2048
        text = f"{hashes} plain #[:##[a]###[b]:::"
        with closing(HTTPError("url", 400, "Bad Request", {}, io.BytesIO(text.encode()))) as err:
            self.assertEqual(
                review._sanitised_api_error(err, ""),
                f"{hashes} plain #[:# # [a]# # # [b]: : :",
            )

    def test_api_error_redaction_boundary_and_workflow_command_hardening(self):
        def make_token(parts: tuple[str, ...], tag: str) -> str:
            return "".join((*parts, tag, "0" * 12, "9" * 12))

        supplied_non_pattern = "".join(("fixture", "-nonpattern-", "secret0001"))
        supplied_gh = make_token(("gh", "p_"), "supplied")
        other_anth = make_token(("sk", "-ant-"), "api03-echoed")
        token_families = (
            ("sk", "-ant-"), ("gh", "p_"), ("gh", "o_"), ("gh", "u_"),
            ("gh", "s_"), ("gh", "r_"), ("github", "_pat_"),
            ("github", "_pat_", "11", "A" * 20, "_", "B" * 29),
        )
        opener = mock.Mock()
        with mock.patch.object(review, "build_opener", return_value=opener):
            body = f'{{"error":"denied for {supplied_non_pattern}"}}'.encode()
            opener.open.side_effect = HTTPError("url", 400, "Bad Request", {}, io.BytesIO(body))
            captured = io.StringIO()
            with redirect_stderr(captured), self.assertRaises(review.ReviewError) as caught:
                review.request_json(review.ANTHROPIC_API + "messages", supplied_non_pattern)
            self.assertEqual(str(caught.exception), "http_400")
            logged = captured.getvalue()
            self.assertIn("denied for [redacted]", logged)
            self.assertNotIn(supplied_non_pattern, logged)

            for index, parts in enumerate(token_families):
                token = make_token(parts, f"empty{index}")
                body = f'{{"message":"empty-key-case-{index} {token}"}}'.encode()
                opener.open.side_effect = HTTPError("url", 401, "Unauthorized", {}, io.BytesIO(body))
                captured = io.StringIO()
                with self.subTest(family=index), redirect_stderr(captured), \
                        self.assertRaises(review.ReviewError) as caught:
                    review.request_json("https://api.github.com/test", "")
                self.assertEqual(str(caught.exception), "http_401")
                self.assertIn(f'"empty-key-case-{index} [redacted]"', captured.getvalue())
                self.assertNotIn(token, captured.getvalue())

            other_gh = make_token(("github", "_pat_"), "other99")
            body = f'{{"message":"different-echo {other_gh} {other_anth}"}}'.encode()
            opener.open.side_effect = HTTPError("url", 403, "Forbidden", {}, io.BytesIO(body))
            captured = io.StringIO()
            with redirect_stderr(captured), self.assertRaises(review.ReviewError) as caught:
                review.request_json(review.ANTHROPIC_API + "messages", supplied_gh)
            self.assertEqual(str(caught.exception), "http_403")
            self.assertIn("different-echo [redacted] [redacted]", captured.getvalue())

            for label, key, boundary_token in (
                ("supplied", supplied_non_pattern, supplied_non_pattern),
                ("anthropic", "", other_anth),
                ("github", "", other_gh),
            ):
                body = b"x" * 4090 + boundary_token.encode() + b" trailing"
                with closing(HTTPError("url", 400, "Bad Request", {}, io.BytesIO(body))) as err:
                    opener.open.side_effect = err
                    captured = io.StringIO()
                    with self.subTest(boundary=label), redirect_stderr(captured), \
                            self.assertRaises(review.ReviewError) as caught:
                        review.request_json(review.ANTHROPIC_API + "messages", key)
                logged = captured.getvalue()
                self.assertIn("API error body: " + "x" * 4090 + "[redac", logged)
                self.assertLessEqual(len(logged.removeprefix("API error body: ").rstrip("\n")), 4096)
                self.assertNotIn(boundary_token[:6], logged)

            long_non_pattern = "".join(("fixture", "-multibyte-", "credential", "-0000000001"))
            for label, body in (
                ("utf8-8k", ("\u2603" * 2725).encode("utf-8") + long_non_pattern.encode("utf-8")),
                ("utf8-tail-token", ("\u2603" * 5760).encode("utf-8") + b" gh\\u0070_tail000000000000 " + b"z" * 200),
                ("json-escaped-boundary", b"\\u0061" * 2899 + long_non_pattern.encode("utf-8")),
            ):
                with closing(HTTPError("url", 400, "Bad Request", {}, io.BytesIO(body))) as err:
                    opener.open.side_effect = err
                    captured = io.StringIO()
                    with self.subTest(boundary_pad=label), redirect_stderr(captured), \
                            self.assertRaises(review.ReviewError):
                        review.request_json(review.ANTHROPIC_API + "messages", long_non_pattern)
                self.assertNotIn(long_non_pattern[:10], captured.getvalue())

            inner_gh = make_token(("gh", "p_"), "inner")
            outer_pat = "".join(("github", "_pat_", "AAA", inner_gh, "C" * 22))
            short_key = "".join(("sub", "key", "777"))
            outer_with_short = "".join(("github", "_pat_", "BBB", short_key, "D" * 22))
            for label, key, body_text, forbidden in (
                ("nested-gh", inner_gh, f'{{"err":"{outer_pat}"}}', (inner_gh, outer_pat, "C" * 22)),
                ("short-substring", short_key, f'{{"err":"{outer_with_short}"}}', (short_key, outer_with_short, "D" * 22)),
            ):
                with closing(HTTPError("url", 400, "Bad Request", {}, io.BytesIO(body_text.encode()))) as err:
                    opener.open.side_effect = err
                    captured = io.StringIO()
                    with self.subTest(overlap=label), redirect_stderr(captured), \
                            self.assertRaises(review.ReviewError):
                        review.request_json(review.ANTHROPIC_API + "messages", key)
                logged = captured.getvalue()
                self.assertIn('{"err":"[redacted]"}', logged)
                for secret in forbidden:
                    self.assertNotIn(secret, logged)

            quote_key = "".join(("fix", '"quote', "-key01"))
            slash_key = "".join(("fix", "\\slash", "-key02"))
            literal_u_key = "".join(("fix", "\\u0074", "-key03"))
            emoji_key = "".join(("fix", "\U0001f600", "-key04"))
            mixed_gh_key = "".join(("gh", "p_", "alpha", "beta", "0" * 12))
            mixed_gh_body = f'{{"err":"{"gh"}{"p_"}alpha\\u0062eta{"0" * 12}"}}'.encode()
            escaped_gh_body = f'{{"err":"gh\\u0070_{"escaped00"}{"0" * 12}"}}'.encode()
            for label, key, raw_body, forbidden in (
                ("escaped-prefix", "", escaped_gh_body, ("escaped00", "gh\\u0070_", "".join(("gh", "p_")))),
                ("mixed-literal-and-escaped-empty-key", "", mixed_gh_body, ("alpha", "beta", "0" * 12)),
                ("mixed-literal-and-escaped-matching-key", mixed_gh_key, mixed_gh_body, (mixed_gh_key, "alpha", "beta", "0" * 12)),
                ("escaped-supplied", supplied_non_pattern, b'{"err":"fix\\u0074ure-nonpattern-secret0001"}',
                 (supplied_non_pattern, "nonpattern-secret0001")),
                ("escaped-quote", quote_key, json.dumps({"err": quote_key}, separators=(",", ":")).encode(),
                 (quote_key, 'quote-key01', '\\"quote')),
                ("escaped-slash", slash_key, json.dumps({"err": slash_key}, separators=(",", ":")).encode(),
                 (slash_key, "slash-key02")),
                ("literal-unicode-raw", literal_u_key, f'{{"err":"{literal_u_key}"}}'.encode(), (literal_u_key, "-key03")),
                ("literal-unicode-json", literal_u_key, json.dumps({"err": literal_u_key}, separators=(",", ":")).encode(),
                 (literal_u_key, "-key03")),
                ("surrogate-pair", emoji_key, json.dumps({"err": emoji_key}, separators=(",", ":"), ensure_ascii=True).encode(),
                 (emoji_key, "-key04", "d83d", "de00")),
            ):
                with closing(HTTPError("url", 400, "Bad Request", {}, io.BytesIO(raw_body))) as err:
                    opener.open.side_effect = err
                    captured = io.StringIO()
                    with self.subTest(json_escape=label), redirect_stderr(captured), \
                            self.assertRaises(review.ReviewError):
                        review.request_json(review.ANTHROPIC_API + "messages", key)
                logged = captured.getvalue()
                self.assertIn('{"err":"[redacted]"}', logged)
                for secret in forbidden:
                    self.assertNotIn(secret, logged.lower() if secret.islower() else logged)

            class MemorySocket:
                def __init__(self, wire: bytes) -> None:
                    self._wire = wire

                def makefile(self, mode: str) -> io.BytesIO:
                    return io.BytesIO(self._wire)

            partial_body = f'{{"err":"{long_non_pattern[:16]}'.encode()
            complete_body = f'{{"err":"ok {long_non_pattern}"}}'.encode()
            # Some HTTP parsers reject a 4,500-digit length before our handler runs.
            headers = mock.Mock()
            headers.get_all.return_value = ["9" * 4500]
            with closing(HTTPError("url", 502, "Bad Gateway", headers, io.BytesIO(partial_body))) as err:
                self.assertEqual(review._sanitised_api_error(err, long_non_pattern), "")

            for label, wire, expect_empty in (
                ("premature-eof",
                 f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: {len(partial_body) + 50}\r\n\r\n".encode() + partial_body,
                 True),
                ("malformed-length",
                 b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: invalid\r\n\r\n" + partial_body,
                 True),
                ("negative-length",
                 b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: -1\r\n\r\n" + partial_body,
                 True),
                ("plus-length",
                 f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: +{len(partial_body)}\r\n\r\n".encode() + partial_body,
                 True),
                ("underscore-length",
                 b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0_24\r\n\r\n" + partial_body,
                 True),
                ("conflicting-duplicates",
                 f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: {len(partial_body)}\r\nContent-Length: {len(partial_body) + 50}\r\n\r\n".encode() + partial_body,
                 True),
                ("comma-duplicate-length",
                 b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 5, 5\r\n\r\n" + partial_body + (b"x" * 100),
                 True),
                ("oversize-length",
                 f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: {len(partial_body):019d}\r\n\r\n".encode() + partial_body,
                 True),
                ("no-content-length",
                 b"HTTP/1.1 502 Bad Gateway\r\n\r\n" + complete_body,
                 False),
                ("complete-length",
                 f"HTTP/1.1 502 Bad Gateway\r\nContent-Length: {len(complete_body)}\r\n\r\n".encode() + complete_body,
                 False),
            ):
                resp = HTTPResponse(MemorySocket(wire))
                resp.begin()
                with closing(HTTPError("url", resp.status, resp.reason, resp.headers, resp)) as err:
                    opener.open.side_effect = err
                    captured = io.StringIO()
                    with self.subTest(http_response=label), redirect_stderr(captured), \
                            self.assertRaises(review.ReviewError) as caught:
                        review.request_json(review.ANTHROPIC_API + "messages", long_non_pattern)
                self.assertEqual(str(caught.exception), "http_502")
                logged = captured.getvalue()
                if expect_empty:
                    self.assertEqual(logged, "")
                else:
                    self.assertIn('{"err":"ok [redacted]"}', logged)
                self.assertNotIn(long_non_pattern[:10], logged)

            multiline = (
                "bad input\n::error::injected\r\n:::error:::triple\n::::quad::::"
                "\u2028##[error]legacy\n###[warning]triple-hash"
            ).encode()
            with closing(HTTPError("url", 400, "Bad Request", {}, io.BytesIO(multiline))) as err:
                opener.open.side_effect = err
                captured = io.StringIO()
                with redirect_stderr(captured), self.assertRaises(review.ReviewError):
                    review.request_json(review.ANTHROPIC_API + "messages", "")
            logged = captured.getvalue()
            self.assertIn("bad input", logged)
            self.assertEqual(len(logged.splitlines()), 1)
            self.assertNotIn("::", logged)
            self.assertNotIn("##[", logged)

            opener.open.side_effect = URLError(f"proxy rejected {supplied_gh} {other_anth}")
            captured = io.StringIO()
            with redirect_stderr(captured), self.assertRaises(review.ReviewError) as caught:
                review.request_json(review.ANTHROPIC_API + "messages", supplied_gh)
            self.assertEqual(str(caught.exception), "api_transport_or_json_error")
            self.assertEqual(captured.getvalue(), "")

            class FailingBody(io.RawIOBase):
                def __init__(self, exc: BaseException) -> None:
                    self._exc = exc

                def readable(self) -> bool:
                    return True

                def read(self, size: int = -1) -> bytes:
                    raise self._exc

            closed_stream = io.BytesIO(f"secret {supplied_gh}".encode())
            closed_stream.close()
            for label, stream in (
                ("oserror", FailingBody(OSError(f"socket reset {supplied_gh}"))),
                ("incomplete-read", FailingBody(IncompleteRead(supplied_gh.encode(), expected=64))),
                ("closed-stream", closed_stream),
            ):
                with closing(HTTPError("url", 502, "Bad Gateway", {}, stream)) as err:
                    opener.open.side_effect = err
                    captured = io.StringIO()
                    with self.subTest(read_error=label), redirect_stderr(captured), \
                            self.assertRaises(review.ReviewError) as caught:
                        review.request_json(review.ANTHROPIC_API + "messages", supplied_gh)
                self.assertEqual(str(caught.exception), "http_502")
                self.assertEqual(captured.getvalue(), "")

    def test_https_connections_keep_alive_with_default_verification(self):
        opener = review.build_opener(review.NoRedirect(), review.KeepAliveHTTPSHandler())
        handler = next(item for item in opener.handlers if isinstance(item, review.HTTPSHandler))
        self.assertIsInstance(handler, review.KeepAliveHTTPSHandler)
        with mock.patch.object(review.KeepAliveHTTPSHandler, "do_open", return_value="opened") as do_open:
            self.assertEqual(handler.https_open("request"), "opened")
        do_open.assert_called_once_with(review.KeepAliveConnection, "request")
        connection = review.KeepAliveConnection("api.anthropic.com")
        self.assertEqual(connection._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(connection._context.check_hostname)
        connection.sock = mock.Mock()
        with mock.patch.object(review.HTTPSConnection, "connect") as connect:
            connection.connect()
        connect.assert_called_once_with()
        self.assertEqual(connection.sock.setsockopt.call_args_list,
                         [mock.call(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
                          mock.call(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60),
                          mock.call(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 60)])


class ReviewAgentTests(unittest.TestCase):
    def test_guard_conversion_never_rounds_below_the_decimal_reservation(self):
        for value in (Decimal("0.1"), Decimal("0.3"), Decimal("0.173"),
                      Decimal("2.99999999999999999999999999"), Decimal(3)):
            converted = agent.guard_amount(value)
            self.assertGreaterEqual(Decimal.from_float(converted), value)

    def test_payload_pins_model_price_region_and_strict_output(self):
        original = copy.deepcopy(review.REVIEW_SCHEMA)
        for model in review.MODELS:
            body = agent.request_body(model, POLICY, "system", "user")
            self.assertEqual(set(body), {"model", "max_tokens", "system", "messages", "thinking",
                                         "output_config", "inference_geo", "service_tier"})
            self.assertEqual(body["model"], model)
            self.assertEqual(body["max_tokens"], 16000)
            self.assertEqual(body["system"], "system")
            self.assertEqual(body["messages"], [{"role": "user", "content": "user"}])
            self.assertEqual(body["thinking"], {"type": "adaptive"})
            self.assertEqual(body["inference_geo"], "global")
            self.assertEqual(body["service_tier"], "standard_only")
            self.assertEqual(body["output_config"]["effort"], "high")
            self.assertEqual(body["output_config"]["format"]["type"], "json_schema")
        schema = agent.request_body(review.MODELS[0], POLICY, "", "")["output_config"]["format"]["schema"]
        self.assertEqual(review.REVIEW_SCHEMA, original)
        wire = review.canonical(schema).decode()
        for keyword in ("minLength", "maxLength", "maxItems", "minimum"):
            self.assertIn(f'"{keyword}"', review.canonical(original).decode())
            self.assertNotIn(f'"{keyword}"', wire)
        self.assertIn('"pattern"', wire)
        self.assertIn('"additionalProperties":false', wire)
        with self.assertRaises(review.ReviewError):
            agent.request_body("claude", POLICY, "", "")

    def test_key_missing_stops_before_imports_or_calls(self):
        for environment in ({"ANTHROPIC_API_KEY": ""}, {"OPENROUTER_API_KEY": "synthetic-fixture-key"}):
            send, builder = mock.Mock(), mock.Mock()
            with self.subTest(environment=list(environment)), mock.patch.dict(os.environ, environment), \
                    self.assertRaisesRegex(review.ReviewError, "anthropic_key_not_provisioned"):
                if not environment.get("ANTHROPIC_API_KEY"):
                    os.environ.pop("ANTHROPIC_API_KEY", None)
                agent.review_snapshot(snapshot(), POLICY, send=send, prompt_builder=builder)
            send.assert_not_called()
            builder.assert_not_called()

    def test_key_leaves_the_environment_before_engine_code_runs(self):
        prompts = {model: [("system", "context")] for model in review.MODELS}
        keys = []

        def builder(*args):
            self.assertNotIn("ANTHROPIC_API_KEY", os.environ)
            return prompts

        def send(url, key, body=None, **kwargs):
            keys.append(key)
            return counted()(url, key, body)

        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic-fixture-key"}):
            agent.review_snapshot(snapshot(), POLICY, send, builder, lambda content: clean_result())
            self.assertNotIn("ANTHROPIC_API_KEY", os.environ)
        self.assertEqual(keys, ["synthetic-fixture-key"] * 4)

    def test_token_count_must_fit_the_byte_bound_before_any_paid_call(self):
        prompts = {model: [("system", "context")] for model in review.MODELS}
        body = agent.request_body(review.MODELS[0], POLICY, "system", "context")
        size = len(review.canonical(body))
        for answer in ({"input_tokens": size}, {"input_tokens": 1}):
            calls = []

            def send(url, key, payload=None, **kwargs):
                calls.append((url, payload))
                return answer if url.endswith("/count_tokens") else completion(payload["model"])

            with self.subTest(answer=answer), mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}):
                report = agent.review_snapshot(snapshot(), POLICY, send, lambda *args: prompts,
                                               lambda content: clean_result())
            self.assertTrue(report["complete"])
            self.assertEqual([url for url, _ in calls],
                             [review.ANTHROPIC_API + "messages/count_tokens"] * 2 + [review.ANTHROPIC_API + "messages"] * 2)
            self.assertEqual(calls[0][1], {key: value for key, value in body.items()
                                           if key not in ("max_tokens", "inference_geo", "service_tier")})
        for answer in ({"input_tokens": size + 1}, {"input_tokens": 0}, {"input_tokens": True},
                       {"input_tokens": 1.0}, {}, [], review.ReviewError("http_500")):
            paid = []

            def refuse(url, key, payload=None, **kwargs):
                if url.endswith("/count_tokens"):
                    if isinstance(answer, Exception):
                        raise answer
                    return answer
                paid.append(payload)
                return completion(payload["model"])

            with tempfile.TemporaryDirectory() as directory, self.subTest(answer=answer), \
                    mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}), \
                    self.assertRaisesRegex(review.ReviewError, "unbounded_input_tokens|http_500"):
                agent.review_snapshot(snapshot(), POLICY, refuse, lambda *args: prompts,
                                      lambda content: clean_result(), receipt_path=Path(directory) / "receipts.json")
            self.assertEqual(paid, [])

    def test_independence_failures_and_cost_errors_cannot_complete(self):
        snap = snapshot()
        prompts = {model: [("system", "identical frozen context")] for model in review.MODELS}
        send = counted()
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic-fixture-key"}):
            report = agent.review_snapshot(snap, POLICY, send, lambda *args: prompts,
                                           lambda content: json.loads(content)["review"])
            self.assertTrue(report["complete"])
            self.assertEqual(report["remaining_files"], [])
            self.assertEqual([r["model"] for r in report["reviews"]], list(review.MODELS))
            self.assertEqual([r["generations"][0]["usage"] for r in report["reviews"]],
                             [{"input_tokens": 100, "output_tokens": 100, "cost": review.guard_amount(Decimal(cost))}
                              for cost in ("0.0024", "0.0012")])
            self.assertGreaterEqual(Decimal.from_float(report["spent_usd"]), Decimal("0.0036"))
            self.assertLess(report["spent_usd"], 0.0036000001)
        wrong = {**prompts, review.MODELS[1]: [("system", "previous model's opinion")]}
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic-fixture-key"}), \
                self.assertRaisesRegex(review.ReviewError, "context_mismatch"):
            agent.review_snapshot(snap, POLICY, send, lambda *args: wrong)
        for error in (review.ReviewError("fixture_failure"), ValueError("raw-private-response")):
            with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic-fixture-key"}), \
                    self.assertRaisesRegex(review.ReviewError, "fixture_failure|invalid_model_output"):
                agent.review_snapshot(snap, POLICY, send, lambda *args: prompts,
                                      mock.Mock(side_effect=error))

        def expensive(url, key, body=None, **kwargs):
            obj = send(url, key, body)
            if not url.endswith("/count_tokens"):
                obj["usage"]["input_tokens"] = 10**7
            return obj

        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic-fixture-key"}), \
                self.assertRaisesRegex(review.ReviewError, "unexpected_token_usage"):
            agent.review_snapshot(snap, POLICY, expensive, lambda *args: prompts,
                                  lambda content: clean_result())

    def test_aggregate_reservation_exhaustion_stops_before_paid_requests(self):
        snap = snapshot()
        template = snap["files"][0]
        snap["files"] = [{**template, "path": f"file-{i}.py", "old_path": f"file-{i}.py",
                          "before": "x\n" * 20000, "after": "y\n" + "x\n" * 19999,
                          "patch": "@@ -1 +1 @@\n-x\n+y"} for i in range(3)]
        prompts = {model: [("s" * 600000, "context")] * 3 for model in review.MODELS}
        send = mock.Mock(return_value={"input_tokens": 1})
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic-fixture-key"}):
            with self.assertRaisesRegex(review.ReviewError, "review_budget_exceeded"):
                agent.review_snapshot(snap, POLICY, send, lambda *args: prompts)
        send.assert_not_called()

    def test_complete_request_context_boundary_stops_before_any_network_call(self):
        body = agent.request_body(review.MODELS[0], POLICY, "", "")
        available = agent.CONTEXT_TOKENS - POLICY["output_tokens"] - 1000 - len(review.canonical(body))
        body["messages"][0]["content"] = "s" * available
        self.assertEqual(agent.input_token_bound(body) + POLICY["output_tokens"], agent.CONTEXT_TOKENS)
        body["messages"][0]["content"] += "s"
        with self.assertRaisesRegex(review.ReviewError, "request_exceeds_context_budget"):
            agent.input_token_bound(body)
        prompts = {model: [("s" * agent.CONTEXT_TOKENS, "context")] for model in review.MODELS}
        send = mock.Mock()
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}), \
                self.assertRaisesRegex(review.ReviewError, "request_exceeds_context_budget"):
            agent.review_snapshot(snapshot(), POLICY, send, lambda *args: prompts)
        send.assert_not_called()

    def test_reported_token_overruns_preserve_bill_and_block_remaining_calls(self):
        prompts = {model: [("system", "context")] for model in review.MODELS}
        body = agent.request_body(review.MODELS[0], POLICY, "system", "context")
        for usage in ({"input_tokens": agent.input_token_bound(body) + 1, "output_tokens": 100},
                      {"input_tokens": 100, "output_tokens": POLICY["output_tokens"] + 1}):
            response = completion(review.MODELS[0], usage=usage)
            send = mock.Mock(side_effect=[{"input_tokens": 1}, {"input_tokens": 1}, response])
            with tempfile.TemporaryDirectory() as directory, \
                    mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}):
                path = Path(directory) / "receipts.json"
                with self.assertRaisesRegex(review.ReviewError, "unexpected_token_usage"):
                    agent.review_snapshot(snapshot(), POLICY, send, lambda *args: prompts, receipt_path=path)
                data = review.read_json(path)
                self.assertEqual(data["calls"][0]["diagnostic_category"], "completion_contract")
                self.assertEqual(data["calls"][0]["usage"]["cost"],
                                 review.guard_amount(review.call_cost(usage, POLICY["prices"][review.MODELS[0]])))
                self.assertEqual(data["calls"][1]["transport_state"], "not_started")
                self.assertFalse(data["finished"])
                self.assertEqual(send.call_count, 3)

    def test_json_parser_rejects_duplicate_keys(self):
        module = types.ModuleType("pr_agent.algo.output_models")
        module.PRReview = types.SimpleNamespace(model_validate=mock.Mock())
        with mock.patch.dict(sys.modules, {"pr_agent.algo.output_models": module,
                                           "pydantic": types.SimpleNamespace(ValidationError=SchemaRejection)}):
            self.assertEqual(agent.parse_review(json.dumps({"review": clean_result()})), clean_result())
            with self.assertRaisesRegex(review.ReviewError, "duplicate_review_key"):
                agent.parse_review('{"review":{},"review":{}}')
            with self.assertRaisesRegex(review.ReviewError, "invalid_review_json"):
                agent.parse_review("partial {")

    def test_output_categories_are_fixed_and_preserve_strict_rejection(self):
        validator = mock.Mock()
        module = types.SimpleNamespace(PRReview=types.SimpleNamespace(model_validate=validator))
        cases = [("partial private-data", "json_syntax"),
                 ('{} trailing-private-data', "json_syntax"),
                 ('```json\n{}\n```', "json_syntax"),
                 ('NaN', "json_syntax"), ('Infinity', "json_syntax"), ('-Infinity', "json_syntax"),
                 ('{"review":{"risk_level":NaN}}', "json_syntax"),
                 ('{"review":{},"review":{}}', "duplicate_keys"),
                 ('{"review":{"private-key":1,"private-key":2}}', "duplicate_keys"),
                 ('{"review":{},"revi\\u0065w":{}}', "duplicate_keys"),
                 ('null', "root_or_nesting"), ('[]', "root_or_nesting"),
                 ('{"review":null}', "root_or_nesting"),
                 ('{"review":"private-data"}', "root_or_nesting")]
        with mock.patch.dict(sys.modules, {"pr_agent.algo.output_models": module,
                                           "pydantic": types.SimpleNamespace(ValidationError=SchemaRejection)}):
            self.assertEqual(agent.parse_review(json.dumps({"review": clean_result()})), clean_result())
            validator.assert_called_once_with({"review": clean_result()}, strict=True)
            for content, category in cases:
                with self.subTest(category=category, content=content):
                    with self.assertRaises(agent.OutputError) as caught:
                        agent.parse_review(content)
                    self.assertEqual(caught.exception.category, category)
                    self.assertNotIn("private", str(caught.exception))
            validator.side_effect = SchemaRejection("private-value; private-field-path; private-source")
            with self.assertRaises(agent.OutputError) as caught:
                agent.parse_review(json.dumps({"review": clean_result()}))
            self.assertEqual(caught.exception.category, "strict_schema")
            self.assertNotIn("private", str(caught.exception))

    def test_native_adapter_pin_and_context_contract_without_model_calls(self):
        native_system = "Review only concrete defects.\nPreserve uncertainty.\nThe output must be a YAML object equivalent to PRReview.\nExample output:\n```yaml\nreview: {}\n```\nAnswer should be a valid YAML."
        native_system = native_system.replace("Example output:",
            "One or two word title for the issue. For example: 'Possible Bug', etc.\nExample output:")
        native_user = "Preserve complete PR evidence.\nResponse (should be a valid YAML, and nothing else):\n```yaml\n"
        settings = types.SimpleNamespace(pr_review_prompt=types.SimpleNamespace(system=native_system, user=native_user))
        configured = {}

        def setting(key, value):
            configured[key] = value
            if key == "pr_review_prompt.system":
                settings.pr_review_prompt.system = value
            if key == "pr_review_prompt.user":
                settings.pr_review_prompt.user = value
        settings.set = setting

        class FakeNativeReviewer:
            async def _get_prediction(self, model, diff):
                configured.setdefault("previous_findings", []).append(self.vars["previous_findings"])
                reserve = self.ai_handler.get_output_token_reserve(model, 1000)
                configured.setdefault("reserves", []).append(reserve)
                return await self.ai_handler.chat_completion(model=model, temperature=0,
                                                             system=self.token_handler.system, user=self.token_handler.user + diff)

        modules = {}
        for name, fields in (("pr_agent.algo.token_handler", {"TokenHandler": lambda pr, variables, system, user, model: types.SimpleNamespace(system=system, user=user)}),
                             ("pr_agent.config_loader", {"get_settings": lambda: settings}),
                             ("pr_agent.log", {"get_logger": lambda: types.SimpleNamespace(remove=lambda: None)}),
                             ("pr_agent.tools.pr_reviewer", {"PRReviewer": FakeNativeReviewer})):
            module = types.ModuleType(name)
            module.__dict__.update(fields)
            modules[name] = module
        with tempfile.TemporaryDirectory() as directory:
            spec = types.SimpleNamespace(origin=str(Path(directory) / "pr_agent/__init__.py"))
            run = mock.Mock(side_effect=[types.SimpleNamespace(stdout=review.PR_AGENT_SHA), types.SimpleNamespace(stdout="")])
            with mock.patch.dict(sys.modules, modules), mock.patch.object(agent.importlib.util, "find_spec", return_value=spec), mock.patch.object(agent.subprocess, "run", run):
                snap = snapshot()
                prompts = agent.prepare_prompts(snap, review.chunks(snap, POLICY), POLICY)
                self.assertEqual(prompts[review.MODELS[0]], prompts[review.MODELS[1]])
                system = prompts[review.MODELS[0]][0][0]
                self.assertTrue(system.startswith("Review only concrete defects.\nPreserve uncertainty.\n"))
                self.assertIn("The output must be a JSON object", system)
                self.assertIn("review.security_concerns, never beside review at the root", system)
                self.assertIn('"review":{"key_issues_to_review":[],"merge_recommendation":"merge_with_caution","risk_level":"medium","security_concerns":"No"}', system)
                self.assertIn(review.canonical(review.REVIEW_SCHEMA).decode(), system)
                self.assertIn("Title starting with [P0], [P1], [P2] or [P3]", system)
                self.assertNotIn("One or two word title", system)
                self.assertEqual(configured["reserves"], [16000, 16000])
                self.assertEqual(configured["previous_findings"], ["", ""])
                self.assertNotIn("```yaml", system)
                self.assertNotIn("Answer should be a valid YAML", system)
                user = prompts[review.MODELS[0]][0][1]
                self.assertTrue(user.startswith("Preserve complete PR evidence.\n"))
                self.assertIn("Response (must be one JSON object", user)
                self.assertNotIn("valid YAML", user)
                self.assertNotIn("```yaml", user)
                self.assertEqual(settings.pr_review_prompt.user, native_user)
                self.assertEqual(configured["config.fallback_models"], [])
                self.assertEqual(configured["config.model"], review.MODELS[1])
                for unsupported in ("The output must be a YAML object", "Example output: changed layout"):
                    settings.pr_review_prompt.system = unsupported
                    run.side_effect = [types.SimpleNamespace(stdout=review.PR_AGENT_SHA),
                                       types.SimpleNamespace(stdout="")]
                    with self.assertRaisesRegex(review.ReviewError, "unsupported_native_prompt_format"):
                        agent.prepare_prompts(snap, [], POLICY)
                settings.pr_review_prompt.system = native_system
                for unsupported in ("changed user layout", "Response (should be a valid YAML, and nothing else):\n```json"):
                    settings.pr_review_prompt.user = unsupported
                    run.side_effect = [types.SimpleNamespace(stdout=review.PR_AGENT_SHA),
                                       types.SimpleNamespace(stdout="")]
                    with self.assertRaisesRegex(review.ReviewError, "unsupported_native_prompt_format"):
                        agent.prepare_prompts(snap, [], POLICY)
                settings.pr_review_prompt.user = native_user
            with mock.patch.object(agent.importlib.util, "find_spec", return_value=None):
                with self.assertRaisesRegex(review.ReviewError, "not_installed"):
                    agent.prepare_prompts(snapshot(), [], POLICY)
            with mock.patch.object(agent.importlib.util, "find_spec", return_value=spec), mock.patch.object(agent.subprocess, "run", return_value=types.SimpleNamespace(stdout="wrong")):
                with self.assertRaisesRegex(review.ReviewError, "pin_mismatch"):
                    agent.prepare_prompts(snapshot(), [], POLICY)
            secret_path = Path(directory) / "pr_agent/settings/.secrets.toml"
            secret_path.parent.mkdir(parents=True)
            secret_path.touch()
            with mock.patch.object(agent.importlib.util, "find_spec", return_value=spec):
                with self.assertRaisesRegex(review.ReviewError, "secret_file_refused"):
                    agent.prepare_prompts(snapshot(), [], POLICY)


class ReviewCliTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(
            os.environ, {"GITHUB_RUN_ATTEMPT": "1", "GITHUB_ACTIONS": "false"}
        ))

    def test_script_preserves_the_adapters_sanitised_failure_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy_path, snap_path = root / "policy.json", root / "snapshot.json"
            review.write_json(policy_path, POLICY)
            review.write_json(snap_path, snapshot())
            args = [str(ROOT / "scripts/pr_review_agent.py"), "review", "--policy", str(policy_path),
                    "--policy-sha", POLICY_SHA, "--snapshot", str(snap_path)]
            errors = io.StringIO()
            with mock.patch.object(sys, "argv", args), \
                    mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""}), \
                    redirect_stderr(errors), self.assertRaises(SystemExit) as caught:
                runpy.run_path(args[0], run_name="__main__")
            self.assertEqual(caught.exception.code, 1)
            self.assertIn("anthropic_key_not_provisioned", errors.getvalue())

    def test_reruns_cannot_read_source_or_spend(self):
        args = ["review", "--policy", "unused.json", "--policy-sha", POLICY_SHA]
        for attempt in ("2", "", None):
            with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), redirect_stderr(io.StringIO()) as errors:
                if attempt is None:
                    os.environ.pop("GITHUB_RUN_ATTEMPT", None)
                else:
                    os.environ["GITHUB_RUN_ATTEMPT"] = attempt
                with mock.patch.object(agent, "read_json") as source_read, \
                        mock.patch.object(agent, "review_snapshot") as paid:
                    self.assertEqual(agent.main(args), 1)
                    source_read.assert_not_called()
                    paid.assert_not_called()
                self.assertIn("workflow_rerun_requires_fresh_dispatch", errors.getvalue())

    def test_review_cli_success_and_safe_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy_path, snap_path, report_path = (root / name for name in ("policy.json", "snapshot.json", "review.json"))
            review.write_json(policy_path, POLICY)
            review.write_json(snap_path, snapshot())
            args = ["review", "--policy", str(policy_path), "--policy-sha", POLICY_SHA,
                    "--snapshot", str(snap_path), "--report", str(report_path)]
            with mock.patch.object(agent, "review_snapshot", return_value=model_report()):
                self.assertEqual(agent.main(args), 0)
            self.assertTrue(report_path.is_file())
            with mock.patch.object(agent, "read_json", side_effect=ValueError("secret-value")), \
                    redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(agent.main(args), 1)
                self.assertIn("invalid_input_or_runtime", errors.getvalue())
                self.assertNotIn("secret-value", errors.getvalue())
            with mock.patch.object(agent, "read_json", side_effect=review.ReviewError("known_failure")), \
                    redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(agent.main(args), 1)
                self.assertIn("known_failure", errors.getvalue())
            with mock.patch.object(Path, "stat", return_value=types.SimpleNamespace(st_size=review.MAX_RESPONSE_BYTES + 1)):
                with self.assertRaisesRegex(review.ReviewError, "oversized_json"):
                    review.read_json(policy_path)

    def test_anthropic_billing_refusal_named_in_failure_code(self):
        credit_low = (
            b'{"type":"error","error":{"type":"invalid_request_error",'
            b'"message":"Your credit balance is too low to access the Anthropic API. '
            b'Echo fixture-key"}}'
        )
        billing_err = b'{"type":"error","error":{"type":"billing_error","message":"Account suspended"}}'
        opener = mock.Mock()
        with mock.patch.object(review, "build_opener", return_value=opener):
            for status, payload, expected in (
                (400, credit_low, "anthropic_billing_refused"),
                (400, billing_err, "anthropic_billing_refused"),
                (402, billing_err, "anthropic_billing_refused"),
                (400, b'{"type":"error","error":{"type":"invalid_request_error","message":123}}', "http_400"),
                (400, b'{"type":"other","error":{"type":"billing_error"}}', "http_400"),
                (400, b'{"type":"error","error":"billing_error"}', "http_400"),
                (400, b'not-json', "http_400"),
                (400, b'{"type":"error","type":"error"}', "http_400"),
                (400, b" " * 18000 + billing_err, "http_400"),
                (500, billing_err, "http_500"),
            ):
                opener.open.side_effect = HTTPError("url", status, "Err", {}, io.BytesIO(payload))
                captured = io.StringIO()
                with self.subTest(status=status, expected=expected), redirect_stderr(captured), \
                        self.assertRaises(review.ReviewError) as caught:
                    review.request_json(review.ANTHROPIC_API + "messages/count_tokens", "fixture-key", {"x": 1})
                self.assertEqual(str(caught.exception), expected)
                self.assertNotIn("fixture-key", captured.getvalue())
            # GitHub 400 with identical payload stays http_400 (origin-scoped).
            opener.open.side_effect = HTTPError("url", 400, "Bad Request", {}, io.BytesIO(credit_low))
            with redirect_stderr(io.StringIO()), self.assertRaises(review.ReviewError) as caught:
                review.request_json("https://api.github.com/repos/o/r", "")
            self.assertEqual(str(caught.exception), "http_400")
            # Mismatched Content-Length drops the error body and falls back to http_400.
            bad_headers = mock.Mock()
            bad_headers.get_all.return_value = ["999"]
            opener.open.side_effect = HTTPError("url", 400, "Bad Request", bad_headers, io.BytesIO(billing_err))
            with redirect_stderr(io.StringIO()), self.assertRaises(review.ReviewError) as caught:
                review.request_json(review.ANTHROPIC_API + "messages/count_tokens", "fixture-key", {"x": 1})
            self.assertEqual(str(caught.exception), "http_400")

    def test_cli_reports_anthropic_billing_refusal(self):
        credit_low = (
            b'{"type":"error","error":{"type":"invalid_request_error",'
            b'"message":"Your credit balance is too low to access the Anthropic API. '
            b'Echo fixture-key"}}'
        )
        prompts = {model: [("system", "frozen context")] for model in review.MODELS}
        opener = mock.Mock()
        opener.open.side_effect = lambda *_a, **_kw: (_ for _ in ()).throw(
            HTTPError("url", 400, "Bad Request", {}, io.BytesIO(credit_low))
        )
        real_review = agent.review_snapshot
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(review, "build_opener", return_value=opener), \
                mock.patch.object(
                    agent, "review_snapshot",
                    side_effect=lambda s, p, **kw: real_review(s, p, prompt_builder=lambda *_: prompts, **kw),
                ):
            root = Path(directory)
            policy_path, snap_path = root / "policy.json", root / "snapshot.json"
            review.write_json(policy_path, POLICY)
            review.write_json(snap_path, snapshot())
            errors = io.StringIO()
            with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "fixture-key"}), \
                    redirect_stderr(errors):
                code = agent.main(["review", "--policy", str(policy_path), "--policy-sha", POLICY_SHA,
                                   "--snapshot", str(snap_path), "--report", str(root / "review.json")])
            self.assertEqual(code, 1)
            self.assertIn("Independent PR review failed: anthropic_billing_refused", errors.getvalue())
            self.assertNotIn("fixture-key", errors.getvalue())

    def test_api_key_stdin_reads_key_before_site_packages_load(self):
        seen_keys: list[str] = []

        def fake_send(url, key, payload=None, **_kwargs):
            seen_keys.append(key)
            return {"input_tokens": 10} if url.endswith("/count_tokens") else completion(payload["model"])

        prompts = {m: [("sys", "usr")] for m in review.MODELS}
        real_review = agent.review_snapshot
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(
                    agent, "review_snapshot",
                    side_effect=lambda s, p, **kw: real_review(
                        s, p, send=fake_send, prompt_builder=lambda *_: prompts,
                        parser=lambda content: json.loads(content)["review"], **kw),
                ), \
                mock.patch.object(sys, "stdin", io.StringIO("stdin-secret-key\n")), \
                mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ANTHROPIC_API_KEY", None)
            root = Path(directory)
            policy_path, snap_path = root / "policy.json", root / "snapshot.json"
            review.write_json(policy_path, POLICY)
            review.write_json(snap_path, snapshot())
            code = agent.main(["review", "--api-key-stdin", "--policy", str(policy_path),
                               "--policy-sha", POLICY_SHA, "--snapshot", str(snap_path),
                               "--report", str(root / "review.json")])
            self.assertEqual(code, 0)
            self.assertTrue(seen_keys)
            self.assertTrue(all(k == "stdin-secret-key" for k in seen_keys))

    def test_enable_site_packages_runs_site_main_only_when_deferred(self):
        fake_site = mock.MagicMock()
        without_site = {k: v for k, v in sys.modules.items() if k != "site"}
        with mock.patch.dict(sys.modules, without_site, clear=True), \
                mock.patch.dict(sys.modules, {"site": fake_site}):
            del sys.modules["site"]
            orig_import = __import__

            def fake_import(name, *args, **kwargs):
                if name == "site":
                    sys.modules["site"] = fake_site
                    return fake_site
                return orig_import(name, *args, **kwargs)

            with mock.patch("builtins.__import__", side_effect=fake_import):
                agent._enable_site_packages()
        fake_site.main.assert_called_once_with()


class PrReviewWorkflowContractTests(unittest.TestCase):
    def test_non_engine_jobs_use_pinned_cli_without_setup_python(self):
        text = (ROOT / ".github/workflows/pr-review.yml").read_text(encoding="utf-8")
        for retired in ("pr_review.py", "pr_review_public.py", "pr_review_measurements.py", "pr_review_benchmark.py"):
            self.assertNotIn(retired, text)
        self.assertEqual(text.count("actions/setup-python@"), 1)
        self.assertIn("env -u ANTHROPIC_API_KEY", text)
        self.assertIn("engine/.venv/bin/python -S policy/scripts/pr_review_agent.py review", text)
        self.assertIn("--api-key-stdin", text)
        jobs_text = text.split("\njobs:\n", 1)[1]
        jobs = dict(re.findall(r"^  ([a-z_]+):\n(.*?)(?=^  [a-z_]+:|\Z)", jobs_text, re.MULTILINE | re.DOTALL))
        self.assertEqual(set(jobs), {"capture", "central_capture", "review", "publish", "central_summary"})
        self.assertIn("actions/setup-python@", jobs["review"])
        for name in ("capture", "central_capture", "publish", "central_summary"):
            self.assertNotIn("actions/setup-python@", jobs[name], name)
            self.assertIn("unset RELEASE_POLICY_BIN", jobs[name], name)
            self.assertIn(". policy/scripts/gates.sh", jobs[name], name)
            self.assertIn('rp="$(release_policy_bin)"', jobs[name], name)
            self.assertIn('"$rp" pr-review ', jobs[name], name)
        for name in ("capture", "central_capture"):
            self.assertIn("--betterleaks-config policy/.github/pr-review-betterleaks.toml", jobs[name], name)


if __name__ == "__main__":
    unittest.main()
