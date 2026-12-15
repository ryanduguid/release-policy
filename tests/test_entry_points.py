# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Command entry points and short-circuit branches the module tests do not reach."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

import test_pr_review as review_fixtures


class EntryPointTests(unittest.TestCase):
    def test_local_review_entry_point_accepts_unset_attempt_outside_actions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy_path = root / "policy.json"
            snap_path = root / "snapshot.json"
            report_path = root / "review.json"
            review_fixtures.review.write_json(policy_path, review_fixtures.POLICY)
            review_fixtures.review.write_json(snap_path, review_fixtures.snapshot())
            env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_ACTIONS", "GITHUB_RUN_ATTEMPT")}
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(review_fixtures.agent, "review_snapshot",
                                      return_value=review_fixtures.model_report()), \
                    redirect_stderr(io.StringIO()):
                code = review_fixtures.agent.main([
                    "review", "--policy", str(policy_path),
                    "--policy-sha", review_fixtures.POLICY_SHA,
                    "--snapshot", str(snap_path), "--report", str(report_path),
                ])
            self.assertEqual(code, 0)
            self.assertTrue(report_path.is_file())


if __name__ == "__main__":
    unittest.main()
