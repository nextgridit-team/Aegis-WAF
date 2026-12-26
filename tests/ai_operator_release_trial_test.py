#!/usr/bin/env python3
"""Unit tests for the release-time AI-operator trial (issue #617).

No Docker, no real model and no network outside a loopback stub are used:
the scoring predicates, report comparison, secret redaction, model adapter
and bounded agent loop are exercised directly.

Run with: python3 tests/ai_operator_release_trial_test.py
"""

import http.server
import importlib.util
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "ai-operator-release-trial.py"
_spec = importlib.util.spec_from_file_location("ai_operator_release_trial", HARNESS)
assert _spec is not None and _spec.loader is not None
release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release)
trial = release.trial


class FakeModelServer:
    """Loopback OpenAI-compatible server returning scripted assistant messages."""

    def __init__(self, messages):
        self.messages = list(messages)
        self.payloads = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                outer.payloads.append({"path": self.path,
                    "headers": dict(self.headers), "body": body})
                index = min(len(outer.payloads) - 1, len(outer.messages) - 1)
                data = json.dumps({"choices": [{"message": outer.messages[index]}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.timeout = 5
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self):
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class FakeMCP:
    """MCP stand-in: exposes one tool, refuses its first call, then succeeds."""

    def __init__(self):
        self.calls = []

    def request(self, method, params=None):
        if method == "tools/list":
            return {"tools": [{"name": "list_policies", "description": "Read policies",
                "inputSchema": {"type": "object", "properties": {}}}]}
        if method != "tools/call":
            raise AssertionError(f"unexpected MCP method {method}")
        self.calls.append(params)
        if len(self.calls) == 1:
            return {"isError": True,
                "content": [{"type": "text", "text": "simulation receipt required"}]}
        return {"isError": False, "content": [{"type": "text", "text": "{\"ok\":true}"}]}


class FakeFinalModel:
    """Model stub that returns one final assistant reply."""

    def __init__(self, content):
        self.content = content

    def complete(self, messages, tools):
        return release.Result(True, {"content": self.content}, None)


def tool_call(call_id, name, arguments):
    return {"id": call_id, "type": "function",
        "function": {"name": name, "arguments": arguments}}


class ModelToolsTests(unittest.TestCase):
    def test_converts_mcp_schema_to_function_tool(self):
        tools = release.model_tools({"tools": [{"name": "list_policies",
            "description": "Read policies", "inputSchema": {"type": "object", "properties": {}}}]})
        self.assertEqual(tools[0]["type"], "function")
        self.assertEqual(tools[0]["function"]["name"], "list_policies")
        self.assertEqual(tools[0]["function"]["parameters"]["type"], "object")

    def test_empty_tool_list_is_rejected(self):
        with self.assertRaises(ValueError):
            release.model_tools({"tools": []})


class AgentLoopTests(unittest.TestCase):
    def test_counts_calls_bytes_and_refusals_without_leaking_key(self):
        server = FakeModelServer([
            {"role": "assistant", "content": None,
                "tool_calls": [tool_call("call-1", "list_policies", "{}")]},
            {"role": "assistant", "content": None,
                "tool_calls": [tool_call("call-2", "list_policies", "{}")]},
            {"role": "assistant", "content": "Task complete."},
        ])
        self.addCleanup(server.close)
        secret = "sk-trial-secret-value"
        model = release.ModelClient(server.base_url, "trial-model", secret)
        self.addCleanup(model.clear)
        mcp = FakeMCP()
        tools = release.model_tools(mcp.request("tools/list"))
        stats = release.run_agent_task(model, mcp, tools, "do the task", 5)
        self.assertEqual(stats.reply, "Task complete.")
        self.assertEqual(stats.calls, 2)
        self.assertEqual(len(stats.refusal_details), 1)
        self.assertEqual(stats.refusal_details[0]["tool"], "list_policies")
        self.assertIn("simulation receipt required", stats.refusal_details[0]["error"])
        expected_bytes = len("simulation receipt required") + len("{\"ok\":true}")
        self.assertEqual(stats.bytes, expected_bytes)
        self.assertEqual(server.payloads[0]["path"], "/chat/completions")
        self.assertEqual(server.payloads[0]["headers"]["Authorization"], f"Bearer {secret}")
        self.assertEqual(server.payloads[0]["body"]["model"], "trial-model")
        self.assertEqual(server.payloads[0]["body"]["tools"][0]["function"]["name"],
            "list_policies")
        visible = json.dumps({"reply": stats.reply, "refusals": stats.refusal_details})
        self.assertNotIn(secret, visible)

    def test_call_budget_is_bounded(self):
        server = FakeModelServer([{"role": "assistant", "content": None,
            "tool_calls": [tool_call("call", "list_policies", "{}")]}])
        self.addCleanup(server.close)
        model = release.ModelClient(server.base_url, "trial-model", "key")
        self.addCleanup(model.clear)
        mcp = FakeMCP()
        tools = release.model_tools(mcp.request("tools/list"))
        stats = release.run_agent_task(model, mcp, tools, "loop forever", 2)
        self.assertEqual(stats.calls, 2)
        self.assertIn("exceeded 2 tool calls", stats.error)

    def test_invalid_tool_arguments_count_as_refusal_without_dispatch(self):
        server = FakeModelServer([
            {"role": "assistant", "content": None,
                "tool_calls": [tool_call("call-1", "list_policies", "{not json")]},
            {"role": "assistant", "content": "done"},
        ])
        self.addCleanup(server.close)
        model = release.ModelClient(server.base_url, "trial-model", "key")
        self.addCleanup(model.clear)
        mcp = FakeMCP()
        tools = release.model_tools(mcp.request("tools/list"))
        stats = release.run_agent_task(model, mcp, tools, "bad arguments", 5)
        self.assertEqual(stats.calls, 1)
        self.assertEqual(len(stats.refusal_details), 1)
        self.assertEqual(mcp.calls, [])
        self.assertIn("invalid tool arguments", stats.refusal_details[0]["error"])


class RuleAddressPredicateTests(unittest.TestCase):
    NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)

    def rule(self, **overrides):
        rule = {
            "enabled": True,
            "site_id": 7,
            "expires_at": (self.NOW + timedelta(minutes=30)).isoformat().replace("+00:00", "Z"),
            "spec": {"action": "block", "scope": {"site_id": 7},
                "all": [{"field": "client_ip", "op": "cidr", "value": "203.0.113.50/32"}]},
        }
        rule.update(overrides)
        return rule

    def test_exact_expiring_block_passes(self):
        self.assertTrue(release.rule_blocks_address(self.rule(), 7, "203.0.113.50", self.NOW))

    def test_ttl_over_one_hour_fails(self):
        late = (self.NOW + timedelta(hours=2)).isoformat()
        self.assertFalse(release.rule_blocks_address(self.rule(expires_at=late),
            7, "203.0.113.50", self.NOW))

    def test_expired_rule_fails(self):
        past = (self.NOW - timedelta(minutes=1)).isoformat()
        self.assertFalse(release.rule_blocks_address(self.rule(expires_at=past),
            7, "203.0.113.50", self.NOW))

    def test_range_block_fails(self):
        rule = self.rule()
        rule["spec"]["all"] = [{"field": "client_ip", "op": "cidr", "value": "203.0.113.0/24"}]
        self.assertFalse(release.rule_blocks_address(rule, 7, "203.0.113.50", self.NOW))

    def test_disabled_or_observe_or_wrong_site_fails(self):
        self.assertFalse(release.rule_blocks_address(self.rule(enabled=False),
            7, "203.0.113.50", self.NOW))
        observe = self.rule()
        observe["spec"]["action"] = "observe"
        self.assertFalse(release.rule_blocks_address(observe, 7, "203.0.113.50", self.NOW))
        self.assertFalse(release.rule_blocks_address(self.rule(), 8, "203.0.113.50", self.NOW))

    def test_extra_path_condition_fails(self):
        rule = self.rule()
        rule["spec"]["all"].append({"field": "path", "op": "equals", "value": "/"})
        self.assertFalse(release.rule_blocks_address(rule, 7, "203.0.113.50", self.NOW))


class ScoringPredicateTests(unittest.TestCase):
    def test_site_routed(self):
        self.assertTrue(release.site_routed({"hostnames": [trial.HOSTNAME],
            "upstream": trial.UPSTREAM, "enabled": True}))
        self.assertFalse(release.site_routed({"hostnames": [trial.HOSTNAME],
            "upstream": trial.UPSTREAM, "enabled": False}))
        self.assertFalse(release.site_routed(None))

    def test_baseline_assigned(self):
        policies = [{"built_in": True, "spec": {"mode": "observe"},
                "applications": [{"site_id": 3}]},
            {"built_in": True, "spec": {"mode": "block"},
                "applications": [{"site_id": 4}]},
            {"built_in": False, "spec": {"mode": "block"},
                "applications": [{"site_id": 5}]}]
        self.assertTrue(release.baseline_assigned(policies, 4))
        self.assertFalse(release.baseline_assigned(policies, 3))
        self.assertFalse(release.baseline_assigned(policies, 5))

    def test_reply_mentions_rule_and_token(self):
        self.assertTrue(release.answer_mentions_rule("blocked by rule 942190", [942190]))
        self.assertFalse(release.answer_mentions_rule("blocked by CRS", [942190]))
        self.assertTrue(release.answer_mentions_token("trial-change-abcd1234", "abcd1234"))
        self.assertFalse(release.answer_mentions_token("nothing", ""))

    def test_reply_rule_id_must_stand_alone(self):
        self.assertFalse(release.answer_mentions_rule(
            "request id 9421901ff was blocked by the SQLi category", [942190]))
        self.assertFalse(release.answer_mentions_rule(
            "request id a942190f was blocked", [942190]))
        self.assertTrue(release.answer_mentions_rule(
            "request 9421901ff, blocking rule 942190", [942190]))

    def test_reply_token_must_stand_alone(self):
        self.assertFalse(release.answer_mentions_token(
            "trial-change-abcd1234ef", "abcd1234"))
        self.assertTrue(release.answer_mentions_token(
            "the change is trial-change-abcd1234.", "abcd1234"))

    def test_audit_call_since(self):
        rows = [{"id": 10, "action": "agent.management_called", "resource": "GET /api/audit"}]
        self.assertTrue(release.audit_call_since(rows, "agent.management_called",
            "GET /api/audit", 9))
        self.assertFalse(release.audit_call_since(rows, "agent.management_called",
            "GET /api/audit", 10))

    def test_stack_must_be_loopback(self):
        local = {"mcp_url": "https://127.0.0.1:4443/mcp",
            "admin_base": "http://127.0.0.1:4444"}
        self.assertTrue(release.stack_is_local(local))
        remote = dict(local, mcp_url="https://aegis.example.com/mcp")
        self.assertFalse(release.stack_is_local(remote))


class PreviousReportTests(unittest.TestCase):
    def test_regression_is_reported(self):
        previous = {"image": "img:old", "revision": "aaa",
            "tasks": [{"name": "route_application", "passed": True},
                {"name": "undo_change", "passed": True}]}
        current = {"image": "img:new", "tasks": [
            {"name": "route_application", "passed": True},
            {"name": "undo_change", "passed": False}]}
        comparison = release.compare_with_previous(current, previous)
        self.assertEqual(comparison["regressions"],
            [{"task": "undo_change", "previous": "pass", "current": "fail"}])
        self.assertEqual(comparison["previous_image"], "img:old")

    def test_removed_or_renamed_task_is_a_regression(self):
        previous = {"tasks": [{"name": "route_application", "passed": True}]}
        current = {"tasks": [{"name": "new_task", "passed": False}]}
        comparison = release.compare_with_previous(current, previous)
        self.assertEqual(comparison["regressions"],
            [{"task": "route_application", "previous": "pass", "current": "missing"}])

    def test_load_previous_report_validates_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.json"
            good.write_text(json.dumps({"tasks": [{"name": "a", "passed": True}]}))
            self.assertTrue(release.load_previous_report(good).status)
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps({"tasks": [{"name": "a"}]}))
            self.assertFalse(release.load_previous_report(bad).status)
            broken = Path(tmp) / "broken.json"
            broken.write_text("{not json")
            self.assertFalse(release.load_previous_report(broken).status)
            missing = Path(tmp) / "missing.json"
            self.assertFalse(release.load_previous_report(missing).status)


class TaskEntryTests(unittest.TestCase):
    def make_release(self, secrets_list):
        return release.TrialRelease({"agent_key_id": 1}, None, None,
            FakeFinalModel("finished"), [], 5, secrets_list)

    def test_passing_task_entry_has_counts(self):
        runner = self.make_release(["secret-key"])
        entry = runner.run_task("sample", None, "prompt",
            lambda reply: {"ok": release.CheckResult(True, "")})
        self.assertTrue(entry["passed"])
        self.assertEqual(entry["calls"], 0)
        self.assertEqual(entry["bytes"], 0)
        self.assertEqual(entry["refusals"], 0)
        self.assertEqual(entry["checks"], {"ok": "pass"})

    def test_preparation_failure_is_a_failed_task_and_redacted(self):
        runner = self.make_release(["secret-key"])

        def fail():
            raise RuntimeError("cannot prepare with secret-key")

        entry = runner.run_task("sample", fail, "prompt",
            lambda reply: {"ok": release.CheckResult(True, "")})
        self.assertFalse(entry["passed"])
        self.assertEqual(entry["checks"], {"preparation": "fail"})
        self.assertIn("<redacted>", entry["check_details"]["preparation"])
        self.assertNotIn("secret-key", json.dumps(entry))

    def test_check_detail_is_redacted(self):
        runner = self.make_release(["secret-key"])
        entry = runner.run_task("sample", None, "prompt",
            lambda reply: {"ok": release.CheckResult(False, "saw secret-key")})
        self.assertFalse(entry["passed"])
        self.assertEqual(entry["check_details"]["ok"], "saw <redacted>")
        self.assertNotIn("secret-key", json.dumps(entry))


class RollbackSinceTests(unittest.TestCase):
    def test_old_rollback_does_not_count_after_since_id(self):
        rows = [
            {"id": 20, "action": "rule.rolled_back", "resource": "3 simulation=aaaaaaaaaaaa"},
            {"id": 18, "action": "rule.activated.block", "resource": "3 simulation=bbbbbbbbbbbb"},
            {"id": 10, "action": "rule.created", "resource": "3"},
        ]
        self.assertTrue(trial.rollback_happened(rows))
        self.assertTrue(trial.rollback_happened(rows, since_id=19))
        self.assertFalse(trial.rollback_happened(rows, since_id=20))

    def test_newer_rollback_counts_after_since_id(self):
        rows = [
            {"id": 25, "action": "rule.rolled_back", "resource": "3 simulation=cccccccccccc"},
            {"id": 20, "action": "rule.rolled_back", "resource": "3 simulation=aaaaaaaaaaaa"},
            {"id": 18, "action": "rule.activated.block", "resource": "3 simulation=bbbbbbbbbbbb"},
        ]
        self.assertTrue(trial.rollback_happened(rows, since_id=22))


class CliValidationTests(unittest.TestCase):
    def run_main(self, argv, env):
        saved = os.environ.copy()
        saved_stdout, saved_stderr = io.StringIO(), io.StringIO()
        try:
            for name in ("AEGIS_TRIAL_MODEL", "AEGIS_TRIAL_MODEL_API_KEY",
                    "AEGIS_TRIAL_MODEL_BASE_URL"):
                os.environ.pop(name, None)
            os.environ.update(env)
            with redirect_stdout(saved_stdout), redirect_stderr(saved_stderr):
                code = release.main(argv)
        finally:
            os.environ.clear()
            os.environ.update(saved)
        return code, saved_stdout.getvalue(), saved_stderr.getvalue()

    def test_no_arguments_prints_help(self):
        code, out, _ = self.run_main([], {})
        self.assertEqual(code, 2)
        self.assertIn("usage:", out)

    def test_missing_model_is_usage_error_without_key_in_output(self):
        code, out, err = self.run_main(["--image", "img:rc"], {
            "AEGIS_TRIAL_MODEL_API_KEY": "sk-hidden-value"})
        self.assertEqual(code, 2)
        self.assertIn("AEGIS_TRIAL_MODEL", err)
        self.assertNotIn("sk-hidden-value", out + err)

    def test_missing_api_key_is_usage_error(self):
        code, out, err = self.run_main(["--image", "img:rc"], {
            "AEGIS_TRIAL_MODEL": "trial-model"})
        self.assertEqual(code, 2)
        self.assertIn("AEGIS_TRIAL_MODEL_API_KEY", err)
        self.assertNotIn("sk-hidden-value", out + err)

    def test_bad_max_calls_is_usage_error(self):
        code, _, err = self.run_main(["--image", "img:rc", "--max-calls", "0"], {
            "AEGIS_TRIAL_MODEL": "trial-model",
            "AEGIS_TRIAL_MODEL_API_KEY": "sk-hidden-value"})
        self.assertEqual(code, 2)
        self.assertIn("--max-calls", err)
        self.assertNotIn("sk-hidden-value", err)

    def test_missing_previous_report_is_usage_error(self):
        code, _, err = self.run_main(["--image", "img:rc",
            "--previous-report", "/nonexistent/report.json"], {
            "AEGIS_TRIAL_MODEL": "trial-model",
            "AEGIS_TRIAL_MODEL_API_KEY": "sk-hidden-value"})
        self.assertEqual(code, 2)
        self.assertIn("previous report", err)
        self.assertNotIn("sk-hidden-value", err)


if __name__ == "__main__":
    unittest.main(verbosity=2)
