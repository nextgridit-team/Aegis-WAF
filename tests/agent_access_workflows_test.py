#!/usr/bin/env python3
"""Self-test for the MCP-only agent management workflow suite (issue #1391).

Runs without Docker: the refusal parser, key-body helpers, record
construction, summary rendering, scenario contracts and the Pebble overlay
document are exercised directly. The end-to-end scenarios run through
tests/agent-access-workflows.py, which needs a Docker daemon.

Run with: python3 tests/agent_access_workflows_test.py
(the Go wrapper tests/agent_access_workflows_test.go runs this through go test).
"""

import json
import socket
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent_access import (lib, pebble, scenario_application_create, scenario_blocked_request,
    scenario_certificate, scenario_false_positive, scenario_multi_application,
    scenario_receipt_evidence, scenario_single_application, scenario_tighten_only)

SCENARIOS = [scenario_blocked_request, scenario_false_positive, scenario_application_create,
    scenario_certificate, scenario_single_application, scenario_multi_application,
    scenario_tighten_only, scenario_receipt_evidence]


class RefusalFieldsTest(unittest.TestCase):
    def test_structured_refusal_parses_after_the_client_prefix(self):
        text = 'MCP tool get_policy failed: {"error": "policy is outside", "code": "out_of_scope", "field": "input.applications"}'
        fields = lib.refusal_fields(text)
        self.assertEqual(fields["code"], "out_of_scope")
        self.assertEqual(fields["field"], "input.applications")
        self.assertIn("outside", fields["error"])

    def test_plain_sentence_refusal_keeps_its_text(self):
        fields = lib.refusal_fields("MCP tool list_access_logs failed: permission denied")
        self.assertIn("permission denied", fields["error"])
        self.assertIsNone(fields.get("code"))

    def test_unparseable_json_falls_back_to_text(self):
        fields = lib.refusal_fields('MCP tool x failed: {"error": broken')
        self.assertIn("broken", fields["error"])


class KeyPermissionsTest(unittest.TestCase):
    def test_workspace_wide_key_omits_optional_boundaries(self):
        body = lib.key_body("wide", ["read"], 7)
        self.assertNotIn("application_scope", body)
        self.assertNotIn("tighten_only", body)
        self.assertNotIn("caps", body)
        self.assertEqual(body["allowed_addresses"], {"object_ids": [7], "group_ids": []})
        self.assertEqual(body["expires_in_days"], 1)

    def test_constrained_key_carries_scope_tighten_only_and_caps(self):
        body = lib.key_body("tight", ["read", "enforce"], 3, application_scope=[4, 5],
            tighten_only=True, caps={"max_active_blocks": 1})
        self.assertEqual(body["application_scope"], [4, 5])
        self.assertTrue(body["tighten_only"])
        self.assertEqual(body["caps"], {"max_active_blocks": 1})

    def test_record_permissions_never_include_a_secret(self):
        record = {"label": "tight", "scopes": ["read"], "application_scope": [4],
            "tighten_only": True, "caps": {"max_active_blocks": 1}, "api_key": "aegis_mcp_secret"}
        permissions = lib.key_permissions(record)
        self.assertNotIn("api_key", permissions)
        self.assertNotIn("aegis_mcp_secret", json.dumps(permissions))
        self.assertEqual(permissions["application_scope"], [4])

    def test_managed_and_custom_rule_ids(self):
        row = {"managed_signatures": {"rule_ids": [942190, "949110"]},
            "rule_results": [{"rule_id": 101}, {"rule_id": 942190}, {}]}
        self.assertEqual(lib.managed_rule_ids(row), [101, 942190, 949110])
        self.assertEqual(lib.custom_rule_ids(row), [101, 942190])


class FakeSession:
    def __init__(self, refused=True, fields=None):
        self.refused = refused
        self.fields = fields or {"error": "outside this key's application scope",
            "code": "out_of_scope"}
        self.steps = []

    def refuse(self, tool, args=None):
        return self.refused, self.fields


def bare_context():
    ctx = lib.Context.__new__(lib.Context)
    ctx.sessions = []
    ctx.keys = []
    ctx.fixtures = []
    ctx.observed = {}
    ctx.readback = {}
    ctx.checks = []
    ctx.gaps = []
    return ctx


class ExpectationTest(unittest.TestCase):
    def test_expect_refusal_passes_on_matching_refusal(self):
        ctx = bare_context()
        fields = ctx.expect_refusal("denied", FakeSession(), "get_policy", {"id": 2},
            contains=["outside this key's application scope"], code="out_of_scope")
        self.assertTrue(ctx.checks[0]["pass"])
        self.assertEqual(fields["code"], "out_of_scope")
        self.assertTrue(ctx.observed["denied"]["refused"])

    def test_expect_refusal_fails_when_call_was_accepted(self):
        ctx = bare_context()
        ctx.expect_refusal("accepted", FakeSession(refused=False), "get_policy", {}, code="out_of_scope")
        self.assertFalse(ctx.checks[0]["pass"])

    def test_expect_refusal_fails_on_wrong_code(self):
        ctx = bare_context()
        ctx.expect_refusal("wrong", FakeSession(fields={"error": "x", "code": "permission_denied"}),
            "get_policy", {}, code="out_of_scope")
        self.assertFalse(ctx.checks[0]["pass"])


class RecordTest(unittest.TestCase):
    def module(self):
        return types.SimpleNamespace(NAME="demo", TITLE="Demo", GOAL="A goal", REFERENCE="ref",
            EXPECTED=["one"])

    def test_build_record_carries_every_required_field(self):
        ctx = bare_context()
        ctx.expect("one", True, "detail")
        ctx.observe("k", 1)
        ctx.readback_value("r", 2)
        ctx.fixture("administrator enabled agent access")
        ctx.keys.append({"label": "wide", "scopes": ["read"], "application_scope": "workspace-wide",
            "tighten_only": False, "caps": {}})
        record = lib.build_record(self.module(), ctx)
        for field in ("documented_goal", "documented_reference", "key_permissions",
                "fixture_dependencies", "expected", "observed", "readback", "checks", "gaps",
                "steps", "reproduce", "outcome"):
            self.assertIn(field, record)
        self.assertEqual(record["outcome"], "pass")
        self.assertTrue(record["deterministic"])
        self.assertFalse(record["model_dependent"])
        self.assertIn("--scenario demo", record["reproduce"])

    def test_build_record_marks_failed_expectation(self):
        ctx = bare_context()
        ctx.expect("one", False, "observed something else")
        record = lib.build_record(self.module(), ctx)
        self.assertTrue(record["outcome"].startswith("failed: expectations not met: one"))

    def test_build_record_requires_every_expected_check(self):
        ctx = bare_context()
        with self.assertRaises(lib.DrillError):
            lib.build_record(self.module(), ctx)

    def test_failed_result_reports_the_error(self):
        result = lib.failed_result(self.module(), "DrillError: boom", bare_context())
        self.assertEqual(result["outcome"], "failed: DrillError: boom")
        self.assertEqual(result["scenario"], "demo")


class SummaryTest(unittest.TestCase):
    def test_summarize_and_format(self):
        results = [{"scenario": "demo", "key_permissions": [{"label": "wide"}],
            "checks": [{"pass": True}, {"pass": False}], "tool_calls": 4, "mcp_bytes": 321,
            "gaps": [{"gap": "g"}], "outcome": "failed: one"}]
        rows = lib.summarize(results)
        self.assertEqual(rows[0]["checks_passed"], 1)
        self.assertEqual(rows[0]["checks_total"], 2)
        table = lib.format_summary(rows)
        self.assertIn("| Scenario | Key | Checks |", table)
        self.assertIn("| demo | wide | 1/2 | 4 | 321 | 1 | failed: one |", table)
        self.assertIn("| - | 0/0 |", lib.format_summary(lib.summarize([{"scenario": "x"}])))


class ScenarioContractTest(unittest.TestCase):
    def test_every_scenario_declares_its_record_contract(self):
        names = set()
        for module in SCENARIOS:
            self.assertTrue(module.NAME)
            self.assertNotIn(module.NAME, names)
            names.add(module.NAME)
            self.assertTrue(module.TITLE)
            self.assertTrue(module.GOAL)
            self.assertTrue(module.REFERENCE)
            self.assertTrue(callable(module.run))
            self.assertTrue(module.EXPECTED)

    def test_expected_names_are_unique_and_appear_in_the_scenario_source(self):
        for module in SCENARIOS:
            source = Path(module.__file__).read_text()
            self.assertEqual(len(module.EXPECTED), len(set(module.EXPECTED)), module.NAME)
            for name in module.EXPECTED:
                self.assertRegex(name, r"^[a-z0-9_]+$")
                self.assertIn(f'"{name}"', source, f"{module.NAME} expected name {name} not in source")

    def test_certificate_scenario_uses_the_pebble_stack(self):
        self.assertIs(scenario_certificate.STACK_CLASS, pebble.Stack)
        self.assertEqual(pebble.certificate_host(), scenario_certificate.HOST)

    def test_hostname_mcp_url_keeps_the_port(self):
        url = pebble.hostname_mcp_url({"mcp_url": "https://127.0.0.1:9443/mcp",
            "hostname": "trial.example.com"})
        self.assertEqual(url, "https://trial.example.com:9443/mcp")

    def test_hostname_resolution_maps_one_name_and_restores_the_resolver(self):
        calls = []

        def fake(host, port, *args, **kwargs):
            calls.append(host)
            return ["resolved"]

        original = socket.getaddrinfo
        socket.getaddrinfo = fake
        try:
            with pebble.HostNameResolution("trial.example.com"):
                self.assertEqual(socket.getaddrinfo("trial.example.com", 443), ["resolved"])
                self.assertEqual(socket.getaddrinfo("other.example.com", 443), ["resolved"])
            self.assertIs(socket.getaddrinfo, fake)
        finally:
            socket.getaddrinfo = original
        self.assertEqual(calls, ["127.0.0.1", "other.example.com"])


class PebbleOverlayTest(unittest.TestCase):
    def test_overlay_adds_pebble_trust_and_the_application_alias(self):
        with tempfile.TemporaryDirectory(prefix="pebble-overlay-") as tmp:
            state = Path(tmp)
            secret_dir = state / "secrets"
            secret_dir.mkdir()
            harness = types.SimpleNamespace(SAMPLE_APP="/tmp/sample-app.js", HOSTNAME="trial.example.com")
            doc = pebble.Stack._overlay_document("aegis-test:tag", "198.51.100.0/24", secret_dir, harness)
        pebble_service = doc["services"]["pebble"]
        self.assertEqual(pebble_service["command"], ["-config", "/test/pebble.json", "-strict=false"])
        self.assertEqual(pebble_service["environment"]["PEBBLE_VA_NOSLEEP"], "1")
        app = doc["services"]["app"]
        self.assertEqual(app["environment"]["SSL_CERT_FILE"], "/test-trust/pebble.pem")
        self.assertEqual(app["networks"]["default"]["aliases"], [pebble.certificate_host()])
        self.assertEqual(doc["services"]["app_mgmt"]["environment"]["SSL_CERT_FILE"],
            "/test-trust/pebble.pem")
        self.assertIn("MANAGEMENT_TLS", doc["services"]["app_mgmt"]["environment"])
        self.assertEqual(pebble.PEBBLE_CONFIG["pebble"]["httpPort"], 8080)
        self.assertTrue(doc["services"]["app"]["volumes"])


if __name__ == "__main__":
    unittest.main()
