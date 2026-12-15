# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import copy
import importlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from test_pr_review import (
    BASE,
    HEAD,
    POLICY,
    POLICY_SHA,
    PR,
    REPO,
    SchemaRejection,
    agent,
    clean_result,
    completion,
    counted,
    finding,
    metadata,
    model_report,
    review,
    snapshot,
)

receipts = importlib.import_module("pr_review_receipts")
PRICES = POLICY["prices"]
COST = {model: review.guard_amount(review.call_cost({"input_tokens": 100, "output_tokens": 100}, PRICES[model]))
        for model in review.MODELS}
URL = f"https://github.com/{REPO}/pull/{PR}"
CALLER = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
          "GITHUB_REPOSITORY": review.POLICY_REPOSITORY,
          "GITHUB_REPOSITORY_ID": str(review.POLICY_REPOSITORY_ID),
          "GITHUB_REPOSITORY_OWNER_ID": str(review.OWNER_ID), "GITHUB_ACTOR_ID": str(review.OWNER_ID),
          "GITHUB_REF": "refs/heads/main", "GITHUB_RUN_ATTEMPT": "1",
          "GITHUB_WORKFLOW_REF": review.WORKFLOW_REF, "GITHUB_WORKFLOW_SHA": POLICY_SHA,
          "GITHUB_RUN_ID": "123"}


def public_fetch(repository=None, pr=None):
    repository = {"id": 123, "full_name": REPO, "private": False} if repository is None else repository
    pr = metadata(head={"sha": HEAD, "repo": {"id": 124, "private": False}},
                  base={"sha": BASE, "repo": {**repository}},
                  user={"id": review.OWNER_ID, "type": "User"}) if pr is None else pr
    return lambda path: repository if path == f"repos/{REPO}" else pr


def central_snapshot():
    target_identity = {
        "repository": REPO, "repository_id": 123, "author_id": review.OWNER_ID,
        "changed_files": 1, "head_repository_id": 124, "head": HEAD,
        "base_repository_id": 123, "base": BASE,
    }
    return snapshot(
        snapshot_kind=review.MODE, publication_capability="report_only",
        caller_repository=review.POLICY_REPOSITORY,
        caller_repository_id=review.POLICY_REPOSITORY_ID,
        repository_id=123,
        caller={"workflow_ref": review.WORKFLOW_REF, "workflow_sha": POLICY_SHA, "run_id": "123"},
        target_identity=target_identity,
    )


def dummy_prompts(*_args):
    return {model: [("system", "context")] for model in review.MODELS}


class PublicLiveVerificationTests(unittest.TestCase):
    def test_url_accepts_only_bounded_ascii_github_prs(self):
        self.assertEqual(review.parse_public_url(URL), (REPO, PR))
        self.assertEqual(review.parse_public_url("https://github.com/a/r.e-p_o/pull/2147483647"),
                         ("a/r.e-p_o", 2147483647))
        for url in (None, "x" * 513, URL + "/", URL + "?x=1", URL + "#x", URL.replace("github.com", "github.com:443"),
                    URL.replace("github.com", "x@github.com"), URL.replace("github.com", "api.github.com"),
                    "https://github.com/a/../pull/1", "https://github.com/a/./pull/1",
                    "https://github.com/a/r/pull/0", "https://github.com/a/r/pull/01",
                    "https://github.com/a/r/pull/2147483648", "https://github.com/a/r/pull/+1",
                    "https://github.com/-a/r/pull/1", "https://github.com/a-/r/pull/1",
                    "https://github.com/a/r%2f/pull/1", "https://github.com/a/r\\z/pull/1",
                    "https://github.com/ä/r/pull/1", URL + "\n"):
            with self.subTest(url=url), self.assertRaisesRegex(review.ReviewError, "invalid_public_pr_url"):
                review.parse_public_url(url)

    def test_dispatch_identity_and_anonymous_fetch(self):
        with mock.patch.dict(os.environ, CALLER):
            self.assertEqual(review.caller_context()["workflow_sha"], POLICY_SHA)
            for field in CALLER:
                with mock.patch.dict(os.environ, {field: "invalid"}), self.subTest(field=field), \
                        self.assertRaises(review.ReviewError):
                    review.caller_context()
        with mock.patch.object(review, "request_json", return_value={}) as send, \
                mock.patch.dict(os.environ, {"GH_TOKEN": "synthetic-token-must-not-be-used"}):  # nosec B105: fabricated sentinel
            review.anonymous("repos/example/repository")
            send.assert_called_once_with("https://api.github.com/repos/example/repository", "")

    def test_public_identity_rejects_private_wrong_author_and_mismatched_repos(self):
        valid = public_fetch()(f"repos/{REPO}/pulls/{PR}")
        cases = []
        for field, value in (("private", True), ("id", review.POLICY_REPOSITORY_ID), ("id", True),
                             ("id", 0), ("full_name", "other/repository")):
            repo = {"id": 123, "full_name": REPO, "private": False, field: value}
            cases.append(public_fetch(repo))
        for field, value in (("state", "closed"), ("draft", True), ("number", PR + 1),
                             ("changed_files", 3001), ("changed_files", 0), ("changed_files", True),
                             ("user", {"id": 1, "type": "User"}),
                             ("user", {"id": True, "type": "User"}),
                             ("user", {"id": review.OWNER_ID, "type": "Bot"})):
            cases.append(public_fetch(pr={**valid, field: value}))
        for side in ("head", "base"):
            for repository in (None, {"private": True, "id": 124}, {"private": False, "id": True},
                               {"private": False, "id": 0}, {"private": False, "id": 456, "full_name": REPO}):
                if side == "head" and repository and repository["id"] == 456:
                    continue
                candidate = copy.deepcopy(valid)
                candidate[side]["repo"] = repository
                cases.append(public_fetch(pr=candidate))
        for implementation in cases:
            with self.assertRaises((review.ReviewError, TypeError, KeyError)):
                review.public_identity(implementation, REPO, PR)

    def test_verify_live_rechecks_central_identity_before_inference(self):
        snap = central_snapshot()
        with mock.patch.dict(os.environ, CALLER):
            review.verify_live(snap, POLICY, POLICY_SHA, public_fetch())
            changed = public_fetch()(f"repos/{REPO}/pulls/{PR}")
            changed["head"]["repo"]["id"] += 1
            with self.assertRaisesRegex(review.ReviewError, "identity_changed"):
                review.verify_live(snap, POLICY, POLICY_SHA, public_fetch(pr=changed))
            with mock.patch.dict(os.environ, {"GITHUB_RUN_ID": "124"}), \
                    self.assertRaisesRegex(review.ReviewError, "caller_changed"):
                review.verify_live(snap, POLICY, POLICY_SHA, public_fetch())
            with self.assertRaisesRegex(review.ReviewError, "central_report_capability_required"):
                review.verify_live({**snap, "snapshot_kind": "unknown"}, POLICY, POLICY_SHA, public_fetch())
            with mock.patch.object(agent, "verify_live", side_effect=review.ReviewError("stale")) as live, \
                    mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}):
                send = mock.Mock(return_value={"input_tokens": 1})
                with self.assertRaisesRegex(review.ReviewError, "stale"):
                    agent.review_snapshot(snap, POLICY, send, dummy_prompts)
                live.assert_called_once()
                send.assert_not_called()


class ReceiptTests(unittest.TestCase):
    def test_public_serialisation_rejects_raw_ids_and_invalid_digest_or_usage(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            report = model_report()
            review.write_report(path, report)
            prior = path.read_bytes()
            cases = [{**report, "schema": 1}, {**report, "generation_id": "msg_private-canary"}]
            candidate = copy.deepcopy(report)
            candidate["reviews"][0]["generation_id"] = "msg_private-canary"
            cases.append(candidate)
            for field, value in (("id", "msg_private-canary"), ("generation_id_sha256", None),
                                 ("generation_id_sha256", "msg_private-canary"), ("stop_reason", "max_tokens")):
                candidate = copy.deepcopy(report)
                candidate["reviews"][0]["generations"][0][field] = value
                cases.append(candidate)
            for field, value in (("provider", "Novita"), ("spending_mode", "payg")):
                candidate = copy.deepcopy(report)
                candidate["reviews"][0][field] = value
                cases.append(candidate)
                cases.append({**report, field: value})
            for changes in ({"raw_id": "msg_private-canary"}, {"input_tokens": True},
                            {"output_tokens": 0}, {"cost": "0"}, {"cost": float("inf")}, {"cost": -1},
                            {"prompt_tokens": 100}):
                candidate = copy.deepcopy(report)
                candidate["reviews"][0]["generations"][0]["usage"].update(changes)
                cases.append(candidate)
            for candidate in cases:
                with self.assertRaises(review.ReviewError):
                    review.write_report(path, candidate)
                self.assertEqual(path.read_bytes(), prior)
            journal_path = Path(directory) / "receipts.json"
            snap = snapshot()
            journal = receipts.ReceiptJournal(journal_path, snap, review.chunks(snap, POLICY), 1)
            with self.assertRaisesRegex(review.ReviewError, "invalid_receipt_fields"):
                journal.update(0, generation_id="msg_private-canary")
            self.assertNotIn("msg_private-canary", journal_path.read_text())

    def test_digest_is_exact_ascii_and_raw_response_id_cannot_escape_report(self):
        identifier = "msg_AsCiICanary09"
        data = receipts.metadata(completion(review.MODELS[0], id=identifier), review.MODELS[0], PRICES[review.MODELS[0]])
        self.assertEqual(data["generation_id_sha256"], review.hashlib.sha256(identifier.encode("ascii")).hexdigest())
        self.assertTrue(data["generation_id_valid"])
        self.assertNotIn(identifier, json.dumps(data))
        self.assertIsNone(receipts.metadata(completion(review.MODELS[0], id=identifier + " "),
                                            review.MODELS[0], PRICES[review.MODELS[0]])["generation_id_sha256"])

        def paid(url, key, body=None, **kwargs):
            result = clean_result()
            result["key_issues_to_review"] = [{**finding(), "issue_content": identifier}]
            return completion(body["model"], id=identifier if body["model"] == review.MODELS[0] else "msg_other",
                              content=[{"type": "text", "text": json.dumps({"review": result})}])

        send = counted(paid)
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}):
            path = Path(directory) / "receipts.json"
            with self.assertRaisesRegex(review.ReviewError, "raw_generation_id_in_report"):
                agent.review_snapshot(snapshot(), POLICY, send, dummy_prompts,
                                      lambda text: json.loads(text)["review"], receipt_path=path)
            self.assertNotIn(identifier, path.read_text())
            self.assertFalse(review.read_json(path)["finished"])

    def test_malformed_envelope_and_http_errors_retain_observed_unknown_receipt(self):
        from urllib.error import HTTPError

        for envelope in (b"malformed private body", b'{"cost":0,"cost":1}',
                         b'{"cost":NaN}', b"x" * (review.MAX_RESPONSE_BYTES + 1),
                         HTTPError("url", 500, "private error", {}, None)):
            count_response = mock.MagicMock()
            count_response.__enter__.return_value.read.return_value = b'{"input_tokens":1}'
            paid_response = mock.MagicMock()
            paid_response.__enter__.return_value.read.return_value = envelope
            opener = mock.Mock()
            opener.open.side_effect = [count_response, count_response,
                                       envelope if isinstance(envelope, HTTPError) else paid_response]
            with tempfile.TemporaryDirectory() as directory, \
                    mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}), \
                    mock.patch.object(review, "build_opener", return_value=opener):
                path = Path(directory) / "receipts.json"
                with self.assertRaises(review.ReviewError):
                    agent.review_snapshot(snapshot(), POLICY, prompt_builder=dummy_prompts, receipt_path=path)
                data = review.read_json(path)
                self.assertEqual(data["calls"][0]["transport_state"], "response_observed")
                self.assertIsNone(data["calls"][0]["generation_id_sha256"])
                self.assertIsNone(data["calls"][0]["usage"]["cost"])
                self.assertEqual(data["calls"][1]["transport_state"], "not_started")
                self.assertFalse(data["finished"])
                self.assertNotIn("private", path.read_text())
                self.assertEqual(opener.open.call_count, 3)

    def test_final_journal_write_failure_vetoes_cli_report(self):
        original_save = receipts.ReceiptJournal.save
        original_review = agent.review_snapshot

        def failing_save(journal):
            if journal.data["finished"]:
                raise OSError("private disk error")
            original_save(journal)

        send = counted()

        def run(snap, policy, *, receipt_path=None):
            return original_review(snap, policy, send, dummy_prompts,
                                   lambda text: clean_result(), receipt_path=receipt_path)

        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic", "GITHUB_RUN_ATTEMPT": "1"}), \
                mock.patch.object(receipts.ReceiptJournal, "save", failing_save), \
                mock.patch.object(agent, "review_snapshot", side_effect=run), redirect_stderr(io.StringIO()) as errors:
            root = Path(directory)
            policy, snap, report = (root / name for name in ("policy.json", "snapshot.json", "review.json"))
            review.write_json(policy, POLICY)
            review.write_json(snap, snapshot())
            self.assertEqual(agent.main(["review", "--policy", str(policy), "--policy-sha", POLICY_SHA,
                                         "--snapshot", str(snap), "--report", str(report)]), 1)
            self.assertFalse(report.exists())
            data = review.read_json(report.with_suffix(".receipts.json"))
            self.assertFalse(data["finished"])
            self.assertEqual([call["output_state"] for call in data["calls"]], ["valid", "valid"])
            self.assertNotIn("private disk", errors.getvalue())

    def test_metadata_whitelists_bounded_numbers_ids_and_enum_values(self):
        model = review.MODELS[0]
        prices = PRICES[model]
        data = receipts.metadata(completion(model), model, prices)
        self.assertEqual(data["usage"], {"input_tokens": 100, "output_tokens": 100, "thinking_tokens": None,
                                         "cost": COST[model]})
        self.assertEqual((data["stop_reason"], data["model_matches"]), ("end_turn", True))
        for value in (None, [], {"stop_reason": []}, {"stop_reason": "private-canary"}):
            self.assertIsNone(receipts.metadata(value, model, prices)["stop_reason"])
        self.assertIsNone(receipts.metadata(None, model, prices)["model_matches"])
        for usage in ({"input_tokens": True, "output_tokens": 100}, {"input_tokens": 100, "output_tokens": -1},
                      {"input_tokens": 100, "output_tokens": 1_000_000_001}, {"input_tokens": "100", "output_tokens": 100},
                      {"input_tokens": 100}, {"output_tokens": 100}, [],
                      {"input_tokens": 100, "output_tokens": 100, "cache_read_input_tokens": 50},
                      {"input_tokens": 100, "output_tokens": 100, "cache_creation_input_tokens": 50},
                      {"input_tokens": 100, "output_tokens": 100, "speed": "fast"},
                      {"input_tokens": 100, "output_tokens": 100, "service_tier": "priority"}):
            with self.subTest(usage=usage):
                self.assertIsNone(receipts.metadata(completion(model, usage=usage), model, prices)["usage"]["cost"])
        self.assertEqual(receipts.metadata(completion(model, usage={"input_tokens": 0, "output_tokens": 0}),
                                           model, prices)["usage"]["cost"], 0)
        for identifier in (None, "raw body", "msg_" + "a" * 125, "msg_sk-secret", "msg_ü", "msg_line\nbreak",
                           "gen-123", "msg_"):
            self.assertIsNone(receipts.generation_id(identifier))
        self.assertEqual(receipts.generation_id("msg_" + "a" * 124), "msg_" + "a" * 124)
        data = receipts.metadata(completion(model, model="hostile-model", error="private-body", id="generation-123"),
                                 model, prices)
        self.assertFalse(data["generation_id_valid"])
        self.assertIsNone(data["generation_id_sha256"])
        self.assertFalse(data["model_matches"])
        self.assertNotIn("hostile", json.dumps(data))
        self.assertNotIn("private-body", json.dumps(data))

    def test_thinking_usage_is_bounded_numeric_metadata_from_one_path(self):
        model = review.MODELS[0]
        prices = PRICES[model]
        for value in (0, 37, 100):
            response = completion(model, usage={"input_tokens": 100, "output_tokens": 100,
                                               "output_tokens_details": {"thinking_tokens": value,
                                                                         "text": "private-canary"}})
            data = receipts.metadata(response, model, prices, output_tokens=100)
            self.assertEqual(data["usage"]["thinking_tokens"], value)
            self.assertNotIn("private-canary", json.dumps(data))
        for details in (None, [], "private-canary", {}, {"thinking_tokens": None},
                        *({"thinking_tokens": value} for value in
                          (True, False, -1, 0.5, "37", 101, 10**100, float("nan"), float("inf")))):
            response = completion(model, usage={"input_tokens": 100, "output_tokens": 100,
                                               "output_tokens_details": details, "thinking_tokens": 37})
            with self.subTest(details=details):
                self.assertIsNone(receipts.metadata(response, model, prices,
                                                    output_tokens=100)["usage"]["thinking_tokens"])
        response = completion(model, usage={"input_tokens": 100, "output_tokens": 100,
                                            "output_tokens_details": {"thinking_tokens": 38}})
        self.assertIsNone(receipts.metadata(response, model, prices,
                                            output_tokens=37)["usage"]["thinking_tokens"])
        self.assertIsNone(receipts.metadata(response, model, prices)["usage"]["thinking_tokens"])
        response["usage"]["output_tokens"] = None
        self.assertIsNone(receipts.metadata(response, model, prices,
                                            output_tokens=100)["usage"]["thinking_tokens"])

    def test_thinking_metadata_never_changes_reservation_acceptance_or_report(self):
        reports = []
        for value in (None, 0, 100, "private-canary"):
            with tempfile.TemporaryDirectory() as directory, \
                    mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}):
                path = Path(directory) / "receipts.json"

                def paid(url, key, body=None, **kwargs):
                    response = completion(body["model"])
                    response["usage"]["output_tokens_details"] = {"thinking_tokens": value}
                    return response

                send = counted(paid)
                reports.append(agent.review_snapshot(snapshot(), POLICY, send, dummy_prompts,
                                                     lambda text: clean_result(), receipt_path=path))
                data = review.read_json(path)
                self.assertEqual(data["schema"], "receipt_journal_v5")
                self.assertTrue(data["finished"])
                self.assertNotIn("private-canary", path.read_text())
                self.assertEqual([call["usage"]["thinking_tokens"] for call in data["calls"]],
                                 [value, value] if isinstance(value, int) else [None, None])
        self.assertTrue(all(report == reports[0] for report in reports))

    def test_max_tokens_failure_retains_thinking_count_and_stops_later_calls(self):
        model = review.MODELS[0]
        usage = {"input_tokens": 100, "output_tokens": POLICY["output_tokens"],
                 "output_tokens_details": {"thinking_tokens": POLICY["output_tokens"]}}
        response = completion(model, stop_reason="max_tokens",
                              content=[{"type": "text", "text": "private-canary"}], usage=usage)
        send = mock.Mock(side_effect=[{"input_tokens": 1}, {"input_tokens": 1}, response])
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}):
            path = Path(directory) / "receipts.json"
            with self.assertRaisesRegex(review.ReviewError, "incomplete_completion"):
                agent.review_snapshot(snapshot(), POLICY, send, dummy_prompts,
                                      lambda text: clean_result(), receipt_path=path)
            data = review.read_json(path)
            self.assertFalse(data["finished"])
            self.assertEqual(data["calls"][0]["usage"]["thinking_tokens"], POLICY["output_tokens"])
            self.assertEqual(data["calls"][0]["stop_reason"], "max_tokens")
            self.assertEqual(data["calls"][0]["usage"]["cost"], review.guard_amount(review.Decimal("0.3204")))
            self.assertEqual(data["calls"][1]["transport_state"], "not_started")
            self.assertNotIn("private-canary", path.read_text())
            self.assertEqual(send.call_count, 3)

    def test_partial_failure_retains_each_known_bill_without_complete_report(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}):
            path = Path(directory) / "receipts.json"
            prompts = {model: [("system", "identical private context")] for model in review.MODELS}
            paid = []

            def charge(url, key, body=None, **kwargs):
                paid.append(body["model"])
                response = completion(body["model"])
                if len(paid) == 2:
                    response["content"][-1]["text"] = "private malformed response"
                return response

            send = counted(charge)
            native = SimpleNamespace(PRReview=SimpleNamespace(model_validate=mock.Mock()))
            with mock.patch.dict(sys.modules, {"pr_agent.algo.output_models": native,
                                               "pydantic": SimpleNamespace(ValidationError=SchemaRejection)}), \
                    self.assertRaisesRegex(review.ReviewError, "invalid_review_json"):
                agent.review_snapshot(snapshot(), POLICY, send, lambda *args: prompts,
                                      receipt_path=path)
            data = review.read_json(path)
            self.assertEqual(data["schema"], "receipt_journal_v5")
            self.assertFalse(data["finished"])
            self.assertEqual([call["output_state"] for call in data["calls"]], ["valid", "invalid"])
            self.assertEqual([call["diagnostic_category"] for call in data["calls"]], [None, "json_syntax"])
            self.assertEqual([call["usage"]["cost"] for call in data["calls"]], [COST[model] for model in review.MODELS])
            self.assertEqual(len(paid), 2)
            self.assertNotIn("private", path.read_text())
            self.assertEqual(list(Path(directory).iterdir()), [path])
            os.environ["ANTHROPIC_API_KEY"] = "synthetic"
            report = agent.review_snapshot(snapshot(), POLICY, counted(),
                                           lambda *args: prompts, lambda text: clean_result(), receipt_path=path)
            self.assertTrue(report["complete"])
            self.assertTrue(review.read_json(path)["finished"])

    def test_diagnostic_receipts_require_closed_categories_and_matching_states(self):
        snap = snapshot()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipts.json"
            journal = receipts.ReceiptJournal(path, snap, review.chunks(snap, POLICY), 1)
            initial = copy.deepcopy(journal.data)
            allowed = {"model", "chunk_hash", "transport_state", "output_state",
                       "diagnostic_category", "generation_id_sha256", "generation_id_valid",
                       "model_matches", "stop_reason", "usage"}
            self.assertEqual(set(initial["calls"][0]), allowed)
            for category in ("completion_contract", "json_syntax", "duplicate_keys", "root_or_nesting", "strict_schema"):
                journal.update(0, transport_state="response_received", output_state="invalid",
                               diagnostic_category=category)
                self.assertEqual(review.read_json(path)["calls"][0]["diagnostic_category"], category)
            journal.update(0, output_state="indeterminate", diagnostic_category="unexpected_runtime")
            prior = path.read_bytes()
            for changes in ({"diagnostic_category": None}, {"diagnostic_category": True},
                            {"diagnostic_category": 1}, {"diagnostic_category": []},
                            {"diagnostic_category": {}}, {"diagnostic_category": "private-canary"},
                            {"output_state": "invalid", "diagnostic_category": "unexpected_runtime"},
                            {"output_state": "valid", "diagnostic_category": "strict_schema"},
                            {"output_state": "not_checked", "diagnostic_category": "strict_schema"},
                            {"output_state": "unknown", "diagnostic_category": None},
                            {"transport_state": "request_intended", "output_state": "invalid",
                             "diagnostic_category": "json_syntax"}):
                journal.data = copy.deepcopy(initial)
                journal.data["calls"][0].update(transport_state="response_received", output_state="invalid",
                                                diagnostic_category="json_syntax")
                with self.assertRaisesRegex(review.ReviewError, "invalid_receipt_diagnostic"):
                    journal.update(0, **changes)
                self.assertEqual(path.read_bytes(), prior)
            journal.data = copy.deepcopy(initial)
            with self.assertRaisesRegex(review.ReviewError, "invalid_receipt_fields"):
                journal.update(0, message="private-canary")
            self.assertNotIn("private", path.read_text())

    def test_runtime_failure_is_indeterminate_and_never_exposes_exception_data(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}):
            path = Path(directory) / "receipts.json"
            send = mock.Mock(side_effect=[{"input_tokens": 1}, {"input_tokens": 1}, completion(review.MODELS[0])])

            def parser(content):
                call = review.read_json(path)["calls"][0]
                self.assertEqual(call["transport_state"], "response_received")
                self.assertEqual(call["output_state"], "not_checked")
                self.assertIsNone(call["diagnostic_category"])
                raise RuntimeError("private-message private-value private-field-path private-source")

            with self.assertRaisesRegex(review.ReviewError, "^invalid_model_output$"):
                agent.review_snapshot(snapshot(), POLICY, send, dummy_prompts, parser, receipt_path=path)
            call = review.read_json(path)["calls"][0]
            self.assertEqual(call["output_state"], "indeterminate")
            self.assertEqual(call["diagnostic_category"], "unexpected_runtime")
            self.assertEqual(call["usage"]["cost"], COST[review.MODELS[0]])
            self.assertEqual(send.call_count, 3)
            self.assertNotIn("private", path.read_text())

    def test_native_value_error_is_runtime_and_typed_rejection_is_invalid(self):
        for rejected_model in review.MODELS:
            for error, state, category in ((ValueError("private-value"), "indeterminate", "unexpected_runtime"),
                                           (SchemaRejection("private-field-path"), "invalid", "strict_schema")):
                with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}):
                    path = Path(directory) / "receipts.json"
                    paid = []

                    def charge(url, key, body=None, **kwargs):
                        paid.append(body["model"])
                        return completion(body["model"])

                    send = counted(charge)

                    def validate(data, strict):
                        self.assertTrue(strict)
                        call = review.read_json(path)["calls"][len(paid) - 1]
                        self.assertEqual(call["transport_state"], "response_received")
                        if paid[-1] == rejected_model:
                            raise error

                    native = SimpleNamespace(PRReview=SimpleNamespace(model_validate=validate))
                    with mock.patch.dict(sys.modules, {"pr_agent.algo.output_models": native,
                                                       "pydantic": SimpleNamespace(ValidationError=SchemaRejection)}), \
                            self.assertRaises(review.ReviewError) as caught:
                        agent.review_snapshot(snapshot(), POLICY, send, dummy_prompts, receipt_path=path)
                    self.assertNotIn("private", str(caught.exception))
                    journal = review.read_json(path)
                    self.assertFalse(journal["finished"])
                    call = journal["calls"][len(paid) - 1]
                    self.assertEqual(call["output_state"], state)
                    self.assertEqual(call["diagnostic_category"], category)
                    self.assertEqual(call["usage"]["cost"], COST[rejected_model])
                    self.assertEqual(paid, list(review.MODELS[:review.MODELS.index(rejected_model) + 1]))
                    self.assertNotIn("private", path.read_text())

    def test_unknown_transport_duplicate_ids_and_disk_failure_stop_later_calls(self):
        count = {"input_tokens": 1}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipts.json"
            send = mock.Mock(side_effect=[count, count, OSError("private")])
            with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}), self.assertRaises(OSError):
                agent.review_snapshot(snapshot(), POLICY, send, dummy_prompts, receipt_path=path)
            data = review.read_json(path)
            self.assertEqual(data["calls"][0]["transport_state"], "request_intended")
            self.assertIsNone(data["calls"][0]["generation_id_sha256"])
            self.assertIsNone(data["calls"][0]["usage"]["cost"])
            self.assertEqual(send.call_count, 3)
            for identifier in ("generation-123", "msg_duplicate"):
                send = mock.Mock(side_effect=[count, count,
                                              completion(review.MODELS[0], id=identifier),
                                              completion(review.MODELS[1], id=identifier)])
                with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}), \
                        self.assertRaisesRegex(review.ReviewError, "unusable_or_duplicate_generation_id"):
                    agent.review_snapshot(snapshot(), POLICY, send, dummy_prompts,
                                          lambda text: clean_result(), receipt_path=path)
            send = mock.Mock(return_value=count)
            with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}), \
                    mock.patch.object(receipts.os, "replace", side_effect=OSError("disk failure")), \
                    self.assertRaises(OSError):
                agent.review_snapshot(snapshot(), POLICY, send, dummy_prompts, receipt_path=path)
            self.assertEqual([call.args[0] for call in send.call_args_list],
                             [review.ANTHROPIC_API + "messages/count_tokens"] * 2)
            self.assertFalse(any(item.name.startswith(".receipt-") for item in Path(directory).iterdir()))

    def test_journal_atomic_replacement_size_bounds_and_linux_directory_sync(self):
        snap = snapshot()
        groups = review.chunks(snap, POLICY)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipts.json"
            journal = receipts.ReceiptJournal(path, snap, groups, 1)
            journal.update(0, transport_state="request_intended")
            windows_os = SimpleNamespace(fdopen=os.fdopen, fsync=os.fsync, replace=os.replace)
            with mock.patch.object(receipts, "os", windows_os):
                journal.save()
            self.assertEqual(review.read_json(path), journal.data)
            prior = path.read_bytes()
            with mock.patch.object(receipts.os, "replace", side_effect=OSError), self.assertRaises(OSError):
                journal.update(0, transport_state="response_received")
            self.assertEqual(path.read_bytes(), prior)
            with mock.patch.object(receipts, "MAX_JOURNAL_BYTES", 1), self.assertRaisesRegex(review.ReviewError, "plan_too_large"):
                receipts.ReceiptJournal(path, snap, groups, 1)
            with mock.patch.object(receipts, "MAX_JOURNAL_BYTES", 1), self.assertRaisesRegex(review.ReviewError, "journal_too_large"):
                journal.save()
            descriptor, name = tempfile.mkstemp(dir=directory)
            with mock.patch.object(receipts.tempfile, "mkstemp", return_value=(descriptor, name)), \
                    mock.patch.object(receipts.os, "O_DIRECTORY", 0, create=True), \
                    mock.patch.object(receipts.os, "open", return_value=9999), \
                    mock.patch.object(receipts.os, "fsync", side_effect=[None, OSError("directory sync")]), \
                    mock.patch.object(receipts.os, "close") as close, self.assertRaises(OSError):
                journal.save()
            close.assert_called_once_with(9999)
            self.assertEqual(review.read_json(path)["calls"][0]["transport_state"], "response_received")


if __name__ == "__main__":
    unittest.main()
