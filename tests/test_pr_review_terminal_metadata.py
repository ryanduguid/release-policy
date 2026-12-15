# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_pr_review import (
    POLICY,
    ROOT,
    agent,
    clean_result,
    completion,
    counted,
    review,
    snapshot,
)


class TerminalMetadataTests(unittest.TestCase):
    def test_workflow_skips_before_artifact_download_and_requires_exact_capture_output(self):
        text = (ROOT / ".github/workflows/pr-review.yml").read_text(encoding="utf-8")
        self.assertIn("disposition: ${{ steps.capture_context.outputs.capture_disposition }}", text)
        self.assertIn("needs.capture.outputs.disposition == 'captured'", text)
        self.assertIn("!(needs.capture.result == 'success' && needs.capture.outputs.disposition == 'closed_before_admission')", text)
        self.assertIn('run: test "$CAPTURE_DISPOSITION" = captured', text)
        self.assertIn("steps.capture_context.outputs.capture_disposition != 'closed_before_admission'", text)

    def test_missing_usage_leaves_cost_unknown_and_journal_incomplete(self):
        prompts = {model: [("system", "context")] for model in review.MODELS}
        send = counted(lambda url, key, body=None, **kwargs: completion(body["model"], usage={"input_tokens": 100}))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipts.json"
            with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "synthetic"}), \
                    self.assertRaisesRegex(review.ReviewError, "missing_usage"):
                agent.review_snapshot(snapshot(), POLICY, send, lambda *args: prompts,
                                      lambda text: clean_result(), receipt_path=path)
            data = review.read_json(path)
            self.assertEqual(data["schema"], "receipt_journal_v5")
            self.assertFalse(data["finished"])
            self.assertEqual(data["calls"][0]["output_state"], "invalid")
            self.assertEqual(data["calls"][0]["diagnostic_category"], "completion_contract")
            self.assertIsNone(data["calls"][0]["usage"]["cost"])
            self.assertEqual(data["calls"][1]["transport_state"], "not_started")
            self.assertNotIn("msg_1-0", path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
