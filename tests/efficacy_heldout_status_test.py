#!/usr/bin/env python3
"""Self-test for the held-out status classification (issue #330).

Runs without Docker: the pure classification the efficacy harness's held-out
phase uses is exercised directly, including the unresolved verdict a 5xx
response must produce and the per-set failure decision.

Run with: python3 tests/efficacy_heldout_status_test.py
(the Go wrapper tests/efficacy_heldout_status_test.go runs this through go test).
"""

import importlib.util
import sys
import unittest
from pathlib import Path

MODULE = Path(__file__).with_name("efficacy_heldout_status.py")
spec = importlib.util.spec_from_file_location("efficacy_heldout_status", MODULE)
assert spec is not None and spec.loader is not None
status = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = status
spec.loader.exec_module(status)


class ClassificationTest(unittest.TestCase):
    def test_block_statuses(self):
        for code in (400, 403, 413):
            self.assertEqual(status.heldout_status_class(code), "blocked", code)

    def test_allow_statuses(self):
        for code in (200, 201, 204, 301, 302, 307, 308):
            self.assertEqual(status.heldout_status_class(code), "allowed", code)

    def test_unresolved_statuses(self):
        for code in (500, 502, 503, 504, 429, 401, 404, 418):
            self.assertEqual(status.heldout_status_class(code), "unresolved", code)

    def test_missing_status_is_unresolved(self):
        self.assertEqual(status.heldout_status_class(None), "unresolved")


class SetSummaryTest(unittest.TestCase):
    def row(self, expect, code):
        return {"expect": expect, "status": code}

    def test_counts_unchanged_without_server_errors(self):
        rows = [self.row("block", 403), self.row("block", 403),
                self.row("allow", 200), self.row("allow", 403)]
        summary = status.summarize_heldout_rows(rows)
        self.assertEqual(summary, {"attack_total": 2, "attack_blocked": 2,
                                   "benign_total": 2, "benign_blocked": 1,
                                   "unresolved": 0, "unresolved_ids": []})

    def test_server_error_is_unresolved_not_a_miss_or_allow(self):
        rows = [self.row("block", 503), self.row("allow", 503)]
        summary = status.summarize_heldout_rows(rows)
        self.assertEqual(summary["unresolved"], 2)
        self.assertEqual(summary["attack_blocked"], 0)
        self.assertEqual(summary["benign_blocked"], 0)
        self.assertEqual(summary["unresolved_ids"], ["row-0", "row-1"])

    def test_rows_need_ids_for_the_unresolved_report(self):
        rows = [{"id": "case-a", "expect": "block", "status": 500},
                {"id": "case-b", "expect": "allow", "status": 200}]
        summary = status.summarize_heldout_rows(rows)
        self.assertEqual(summary["unresolved_ids"], ["case-a"])

    def test_rows_without_ids_fall_back_to_position(self):
        rows = [self.row("block", 503)]
        summary = status.summarize_heldout_rows(rows)
        self.assertEqual(summary["unresolved_ids"], ["row-0"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
