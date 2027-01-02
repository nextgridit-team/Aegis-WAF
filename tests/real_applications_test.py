#!/usr/bin/env python3
"""Self-test for the real-applications false-alarm harness (issue #1444).

Runs without Docker or a browser: the request sanitiser, the access-log join
and the cause grouping are exercised directly, and the saved recorded-request
test set is checked to exist without secrets.  The browser stacks themselves
are a measurement tool and run through tests/real_applications.py.

Run with: python3 tests/real_applications_test.py
(the Go wrapper tests/real_applications_test.go runs this through go test).
"""
from __future__ import annotations

import base64
import importlib.util
import json
import ssl
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import real_applications_lib as lib  # noqa: E402

DEPENDENCIES = ["real_applications_lib"]


def load_harness() -> object:
    """Load tests/real_applications.py without running its CLI."""
    spec = importlib.util.spec_from_file_location("real_applications", HERE / "real_applications.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


harness = load_harness()


class SanitiseTest(unittest.TestCase):
    def test_json_credentials_are_replaced(self):
        body = json.dumps({"login": "example-admin", "password": "a-secret-value", "items": [{"token": "abc"}]})
        cleaned = lib.sanitize_body("application/json", body.encode())
        self.assertEqual(cleaned["body_json"]["password"], "example-value")
        self.assertEqual(cleaned["body_json"]["items"][0]["token"], "example-value")
        self.assertEqual(cleaned["body_json"]["login"], "example-admin")

    def test_form_credentials_are_replaced(self):
        cleaned = lib.sanitize_body("application/x-www-form-urlencoded",
                                    b"user=example-admin&pass=secret&_wpnonce=abc&action=edit")
        self.assertEqual(cleaned["body"], "user=example-admin&pass=example-value&_wpnonce=example-value&action=edit")

    def test_multipart_file_bytes_stay_base64_and_secret_names_are_replaced(self):
        raw = (b"--BOUND\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n"
               b"--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"photo.png\"\r\n"
               b"Content-Type: image/png\r\n\r\n\x89PNG\r\n\r\n--BOUND--\r\n")
        cleaned = lib.sanitize_body("multipart/form-data; boundary=BOUND", raw)
        parts = {part["name"]: part for part in cleaned["multipart"]}
        self.assertEqual(parts["password"]["content"], "example-value")
        self.assertIn("content_b64", parts["file"])
        self.assertEqual(base64.b64decode(parts["file"]["content_b64"])[:4], b"\x89PNG")

    def test_text_body_is_kept(self):
        self.assertEqual(lib.sanitize_body("text/plain", b"ordinary note")["body"], "ordinary note")


class TlsContextTest(unittest.TestCase):
    def test_readiness_context_refuses_tls_below_1_2(self):
        context = lib.unverified_tls_context()
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(context.verify_mode, ssl.CERT_NONE)
        self.assertFalse(context.check_hostname)


class HeadersTest(unittest.TestCase):
    def test_credentials_and_evidence_header_names(self):
        headers = {"Cookie": "session=1", "Authorization": "Basic abc", "X-Wp-Nonce": "n1",
                   "User-Agent": "Example/1.0", "Content-Type": "application/json"}
        kept = lib.safe_headers(headers, {"942450": ["REQUEST_HEADERS_NAMES:X-Wp-Nonce",
                                                    "REQUEST_HEADERS_NAMES:Host"]})
        self.assertNotIn("Cookie", kept)
        self.assertNotIn("Authorization", kept)
        self.assertNotIn("X-Wp-Nonce", kept)
        self.assertEqual(kept.get("User-Agent"), "Example/1.0")


class JoinTest(unittest.TestCase):
    def row(self, request_id: str, rules: list[int] | None = None,
            targets: dict[str, list[str]] | None = None) -> dict:
        return {"request_id": request_id, "blocked": False, "method": "POST",
                "managed_signatures": json.dumps({"rule_ids": rules or [], "targets": targets or {}})}

    def blocked_row(self, request_id: str) -> dict:
        return {"request_id": request_id, "blocked": True, "method": "POST", "managed_signatures": "{}"}

    def response(self, request_id: str, action: str = "save", status: int = 200) -> dict:
        body = b"user=example-admin&pass=secret"
        return {"action": action, "method": "POST", "url": "https://example.com/wp-login.php?x=1",
                "status": status, "request_id": request_id,
                "headers": {"content-type": "application/x-www-form-urlencoded",
                            "cookie": "session=abc", "accept": "*/*"},
                "post_data": body.decode(), "post_data_b64": None, "resource_type": "fetch"}

    def test_allowed_and_matched_is_a_watch_mode_false_alarm(self):
        rows = [self.row("r1", rules=[920450, 949110],
                         targets={"920450": ["TX:header_name_920450_x-http-method-override"]})]
        alarms = harness.join_false_alarms("WordPress", {"responses": [self.response("r1")]}, rows)
        self.assertEqual(len(alarms), 1)
        alarm = alarms[0]
        self.assertFalse(alarm["blocked"])
        self.assertTrue(alarm["observed"])
        self.assertEqual(alarm["rules"], [920450, 949110])
        self.assertEqual(alarm["parts"], ["TX:header_name_920450_x-http-method-override"])
        self.assertNotIn("session=abc", json.dumps(alarm))

    def test_blocked_request_is_a_false_alarm(self):
        rows = [self.blocked_row("r1")]
        alarms = harness.join_false_alarms("WordPress", {"responses": [self.response("r1")]}, rows)
        self.assertEqual(len(alarms), 1)
        self.assertTrue(alarms[0]["blocked"])

    def test_allowed_without_rule_is_not_an_alarm(self):
        rows = [self.row("r1")]
        self.assertEqual(harness.join_false_alarms("WordPress", {"responses": [self.response("r1")]}, rows), [])

    def test_missing_row_is_not_counted(self):
        self.assertEqual(harness.join_false_alarms("WordPress", {"responses": [self.response("r9")]}, []), [])

    def test_corpus_entry_carries_no_secrets_and_no_scoring_rule_names(self):
        rows = [self.row("r1", rules=[920450, 949110],
                         targets={"920450": ["TX:header_name_920450_x-http-method-override"],
                                  "949110": ["TX:inbound_anomaly_score_threshold"]})]
        alarm = harness.join_false_alarms("WordPress", {"responses": [self.response("r1")]}, rows)[0]
        entry = lib.corpus_entry("wordpress", 1, "WordPress", alarm)
        text = json.dumps(entry)
        self.assertNotIn("secret", text)
        self.assertNotIn("session=abc", text)
        self.assertEqual(entry["id"], "real-wordpress-001")
        self.assertEqual(entry["category"], "Real applications: WordPress")
        self.assertIn("920450", entry["note"])
        self.assertNotIn("949110", entry["note"])


class CauseTest(unittest.TestCase):
    def alarm(self, app: str, action: str, rules: list[int], parts: list[str]) -> dict:
        return {"application": app, "action": action, "rules": rules, "parts": parts,
                "cause": [str(rule) for rule in rules if not lib.scoring_rule(rule)] + parts}

    def test_groups_largest_first_and_merges_applications(self):
        alarms = [self.alarm("WordPress", "write", [920450, 949110], ["TX:a"]),
                  self.alarm("WordPress", "comment", [920450, 949110], ["TX:a"]),
                  self.alarm("Gitea", "search", [942100], ["ARGS:q"])]
        groups = lib.group_alarms(alarms)
        self.assertEqual(groups[0]["count"], 2)
        self.assertEqual(groups[0]["applications"], ["WordPress"])
        self.assertEqual(groups[0]["rules"], [920450, 949110])
        self.assertEqual(groups[1]["count"], 1)

    def test_scoring_helpers_do_not_split_a_cause(self):
        rows = {"r1": {"request_id": "r1", "blocked": False,
                       "managed_signatures": {"rule_ids": [920450, 949110],
                                              "targets": {"920450": ["TX:x"], "949110": ["TX:score"]}}}}
        row = rows["r1"]
        self.assertEqual(lib.cause_key(row), ("920450", "TX:x"))


class SavedTestSetTest(unittest.TestCase):
    SET = HERE / "efficacy" / "legit" / "real-applications.json"

    def test_saved_set_exists_and_has_unique_ids(self):
        data = json.loads(self.SET.read_text(encoding="utf-8"))
        ids = [entry["id"] for entry in data["requests"]]
        self.assertTrue(ids, "the recorded-request test set is empty")
        self.assertEqual(len(ids), len(set(ids)), "recorded-request ids must stay unique")
        self.assertTrue(data["description"].startswith("Recorded traffic"))

    def test_saved_set_holds_no_credentials(self):
        raw = self.SET.read_text(encoding="utf-8").lower()
        for forbidden in ("hunter2", "set-cookie", "authorization", "x-wp-nonce", "csrftoken"):
            self.assertNotIn(forbidden, raw, forbidden)
        data = json.loads(raw)
        for entry in data["requests"]:
            for header in entry.get("headers") or {}:
                self.assertNotIn(header.lower(), {"cookie", "authorization", "x-wp-nonce"})
            self.assertRegex(entry["id"], r"^real-[a-z0-9-]+-\d{3}$")


if __name__ == "__main__":
    unittest.main(verbosity=2)
