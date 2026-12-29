#!/usr/bin/env python3
"""Self-test for the bot intelligence scenario model (issue #366).

Runs without Docker: the multi-request scenario loader in efficacy_lib and
the scenario outcome comparison are exercised directly, including the
refusals for a malformed scenario file.

Run with: python3 tests/efficacy_bots_test.py
(the Go wrapper tests/efficacy_bots_test.go runs this through go test).
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import efficacy_lib

KNOWN_SIGNALS = {
    "bot_mutation_before_read", "bot_form_submit_without_load", "bot_asset_ratio",
    "bot_uniform_cadence", "bot_improbable_transition", "bot_enumeration_walk",
    "bot_credential_stuffing", "bot_reputation_elevated",
    "verified_crawler_range", "verified_crawler_rdns",
}
EXPECTED_IDS = {"scripted-scraper", "credential-stuffing-loop", "spoofed-crawler",
                "verified-crawler-passthrough"}


class ScenarioModelTest(unittest.TestCase):
    def test_scenarios_load_and_cover_the_four_behaviours(self):
        scenarios = efficacy_lib.bot_scenarios()
        self.assertEqual({s["id"] for s in scenarios}, EXPECTED_IDS)
        for scenario in scenarios:
            self.assertEqual(scenario["fp_check"], "legit-corpus", scenario["id"])
            self.assertGreater(len(scenario["requests"]), 1, f"{scenario['id']}: scenarios are multi-request")
            self.assertTrue(scenario["expect"].get("signals"), f"{scenario['id']}: an expected signal is required")
            for signal in scenario["expect"]["signals"]:
                self.assertIn(signal, KNOWN_SIGNALS, scenario["id"])
            self.assertEqual(len(scenario["sha256"]), 64)

    def test_scenario_clients_and_hosts_are_distinct(self):
        scenarios = {s["id"]: s for s in efficacy_lib.bot_scenarios()}
        self.assertEqual(scenarios["spoofed-crawler"]["client"], "helper")
        self.assertEqual(scenarios["verified-crawler-passthrough"]["client"], "host")
        self.assertEqual(scenarios["scripted-scraper"]["client"], "helper")
        self.assertEqual(scenarios["credential-stuffing-loop"]["client"], "helper")
        self.assertEqual(scenarios["spoofed-crawler"]["host"], efficacy_lib.API_SITE_HOST)

    def test_scenario_warmup_teaches_the_asset_profile(self):
        scenarios = {s["id"]: s for s in efficacy_lib.bot_scenarios()}
        self.assertEqual(scenarios["scripted-scraper"]["warmup"],
                         [{"method": "GET", "path": "/static/site.css"}])
        self.assertEqual(scenarios["spoofed-crawler"]["warmup"], [])

    def test_loader_refuses_malformed_scenarios(self):
        cases = {
            "id-mismatch": {"id": "other", "requests": [{"method": "GET", "path": "/"}], "expect": {"statuses": [200]}},
            "unknown-client": {"id": "unknown-client", "client": "proxy", "requests": [{"method": "GET", "path": "/"}], "expect": {"statuses": [200]}},
            "unknown-expect": {"id": "unknown-expect", "requests": [{"method": "GET", "path": "/"}], "expect": {"signals": ["bot_asset_ratio"], "extra": 1}},
            "no-outcome": {"id": "no-outcome", "requests": [{"method": "GET", "path": "/"}], "expect": {}},
            "bad-path": {"id": "bad-path", "requests": [{"method": "GET", "path": "no-slash"}], "expect": {"statuses": [200]}},
            "bad-warmup-method": {"id": "bad-warmup-method", "requests": [{"method": "GET", "path": "/"}], "warmup": [{"method": "FETCH", "path": "/site.css"}], "expect": {"statuses": [200]}},
            "bad-warmup-path": {"id": "bad-warmup-path", "requests": [{"method": "GET", "path": "/"}], "warmup": [{"method": "GET", "path": "site.css"}], "expect": {"statuses": [200]}},
            "bad-warmup-shape": {"id": "bad-warmup-shape", "requests": [{"method": "GET", "path": "/"}], "warmup": {"method": "GET", "path": "/site.css"}, "expect": {"statuses": [200]}},
        }
        for name, data in cases.items():
            with tempfile.TemporaryDirectory() as temp:
                (Path(temp) / f"{name}.json").write_text(json.dumps(data))
                original = efficacy_lib.BOT_SCENARIOS
                efficacy_lib.BOT_SCENARIOS = Path(temp)
                try:
                    with self.assertRaises(AssertionError, msg=name):
                        efficacy_lib.bot_scenarios()
                finally:
                    efficacy_lib.BOT_SCENARIOS = original

    def test_expect_comparison(self):
        rows = [{"id": "a", "status": 200, "signals": ["bot_asset_ratio"], "reasons": []},
                {"id": "b", "status": 403, "signals": ["bot_reputation_elevated"], "reasons": ["spoofed_crawler"]}]
        self.assertEqual(efficacy_lib.bot_expect_failures(
            {"statuses": [200, 403], "signals": ["bot_asset_ratio", "bot_reputation_elevated"],
             "reasons": ["spoofed_crawler"]}, rows), [])
        self.assertTrue(efficacy_lib.bot_expect_failures({"statuses": [200]}, rows))
        self.assertTrue(efficacy_lib.bot_expect_failures({"signals": ["bot_enumeration_walk"]}, rows))
        self.assertTrue(efficacy_lib.bot_expect_failures({"forbid_signals": ["bot_asset_ratio"]}, rows))
        self.assertTrue(efficacy_lib.bot_expect_failures({"reasons": ["spoofed_crawler"], "statuses": [200]}, rows[:1]))

    def test_signals_on_row_keeps_only_bot_signals(self):
        event = {"signals": ["managed_signature", "bot_asset_ratio", "verified_crawler_rdns", "risk_elevated"]}
        self.assertEqual(efficacy_lib.bot_signals_on_row(event),
                         ["bot_asset_ratio", "verified_crawler_rdns"])
        self.assertEqual(efficacy_lib.bot_signals_on_row({}), [])


if __name__ == "__main__":
    unittest.main()
