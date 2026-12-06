# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0

"""Command entry points and short-circuit branches the module tests do not reach."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import test_pr_review as review_fixtures  # noqa: E402


class EntryPointTests(unittest.TestCase):
    def test_a_failed_job_or_missing_report_is_a_failed_review(self) -> None:
        snapshot = review_fixtures.snapshot()
        for report, jobs_ok in ((None, True), ({"schema": 2}, False)):
            with self.subTest(jobs_ok=jobs_ok):
                self.assertEqual(
                    review_fixtures.review.assess_report(
                        snapshot, report, review_fixtures.POLICY, review_fixtures.POLICY_SHA,
                        review_fixtures.fake_fetch(), jobs_ok,
                    ),
                    "failure",
                )


if __name__ == "__main__":
    unittest.main()
