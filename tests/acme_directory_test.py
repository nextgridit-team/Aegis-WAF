#!/usr/bin/env python3
"""Self-test for the image check's ACME staging directory probe (issue #1155).

Runs without Docker: the probe helper is driven with a fake fetch and a fake
sleep. Run with: python3 tests/acme_directory_test.py
(the Go wrapper tests/acme_directory_test.go runs this through go test).
"""
import unittest
from pathlib import Path

import acme_directory

ROOT = Path(__file__).resolve().parent.parent
SMOKE = ROOT / "tests" / "container-smoke.py"
TERMS = {
    "terms_url": "https://acme-staging-v02.api.letsencrypt.org/documents/LE-SA-v1.5-August-22-2025.pdf"
}
REASON = (
    "directory discovery failed (ACME HTTP 400); check the selected challenge "
    "method, DNS permissions/reachability and CA policy"
)


class StagingDirectoryProbeTest(unittest.TestCase):
    def test_short_outage_is_retried_until_the_server_answers(self):
        calls = []
        sleeps = []

        def fetch(path):
            calls.append(path)
            if len(calls) < 3:
                raise AssertionError(acme_directory.api_failure(path, 400, 200, {"error": REASON}))
            return TERMS

        result = acme_directory.fetch_staging_terms(fetch, sleeps.append)
        self.assertEqual(result, TERMS)
        self.assertEqual(calls, [acme_directory.STAGING_PATH] * 3)
        self.assertEqual(sleeps, [acme_directory.RETRY_DELAY_SECONDS] * 2)

    def test_persistent_failure_names_the_outside_server_and_aegis_reason(self):
        calls = []
        sleeps = []

        def fetch(path):
            calls.append(path)
            raise AssertionError(acme_directory.api_failure(path, 400, 200, {"error": REASON}))

        with self.assertRaises(AssertionError) as caught:
            acme_directory.fetch_staging_terms(fetch, sleeps.append)
        message = str(caught.exception)
        self.assertIn("outside Let's Encrypt staging directory did not answer", message)
        self.assertIn(REASON, message)
        self.assertEqual(len(calls), acme_directory.ATTEMPTS)
        self.assertEqual(len(sleeps), acme_directory.ATTEMPTS - 1)
        self.assertGreaterEqual(sum(sleeps), 60)
        self.assertLessEqual(sum(sleeps), 75)

    def test_success_answers_once_without_waiting(self):
        calls = []
        sleeps = []

        def fetch(path):
            calls.append(path)
            return TERMS

        result = acme_directory.fetch_staging_terms(fetch, sleeps.append)
        self.assertEqual(result, TERMS)
        self.assertEqual(calls, [acme_directory.STAGING_PATH])
        self.assertEqual(sleeps, [])

    def test_api_failure_message_includes_the_aegis_reason(self):
        message = acme_directory.api_failure(
            acme_directory.STAGING_PATH, 400, 200, {"error": REASON, "operator_message": True}
        )
        self.assertTrue(message.startswith(acme_directory.STAGING_PATH))
        self.assertIn("HTTP 400", message)
        self.assertIn(REASON, message)

    def test_api_failure_message_without_a_reason_keeps_the_status(self):
        self.assertEqual(
            acme_directory.api_failure("/api/me", 500, 200, None),
            "/api/me: HTTP 500, expected 200",
        )

    def test_image_check_uses_the_probe_helpers_and_keeps_the_terms_check(self):
        text = SMOKE.read_text(encoding="utf-8")
        self.assertIn("fetch_staging_terms(", text)
        self.assertIn("api_failure(", text)
        self.assertNotIn('api("app", "/api/acme/directory?url=staging")', text)
        self.assertIn('assert terms["terms_url"].startswith("https://")', text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
