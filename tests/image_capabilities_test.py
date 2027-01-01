#!/usr/bin/env python3
"""Self-test for image capability probing, merging and left-out planning.

Runs without Docker or network: fake management-API calls imitate a newest
main image and a v1.0.x release image, covering declaration content types and
import_hosts, the API contract enforcement switch, the community selection
field, the policy rule limit and dashboard layouts. Also checks the left-out
plans the efficacy and traffic harnesses build from these documents.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

import image_capabilities  # noqa: E402
import dashboard_assets  # noqa: E402
import efficacy_lib  # noqa: E402
import traffic_benchmark_lib as traffic  # noqa: E402


def _load(name: str, filename: str):
    """Load one repository script module by path."""
    spec = importlib.util.spec_from_file_location(name, TESTS / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


traffic_main = _load("traffic_benchmark_main_capabilities", "traffic-benchmark.py")

HASHED_PAGE = (
    '<div id="app"></div>'
    '<link rel="stylesheet" href="/static/0123456789abcdef/style.css" />'
    '<script type="module" src="/static/0123456789abcdef/app.js"></script>'
)
FLAT_PAGE = (
    '<div id="app"></div>'
    '<link rel="stylesheet" href="/style.css" />'
    '<script type="module" src="/app.js"></script>'
)


def _baseline(follow_rules: int = 100) -> dict:
    """Return a stored baseline policy view with a following community selection."""
    rules = [{"rule_id": 1000 + index, "spec": {}} for index in range(follow_rules)]
    return {"id": 1, "revision": 1, "built_in": True,
            "spec": {"name": "Baseline protection", "mode": "block",
                     "groups": [],
                     "community_mitigations": {"enabled": True, "mode": "inherit",
                                               "update_mode": "follow", "rules": rules},
                     "managed_signatures": {"set_id": "owasp-crs", "mode": "block"}}}


class DeclarationProbeTest(unittest.TestCase):
    """The declaration probe reports supported types and restores saved state."""

    def test_old_release_reports_no_theme_css_and_no_import_hosts(self):
        saved = [{"path_prefix": "/saved", "location": "form", "field_name": "x",
                  "content_type": "rich-text"}]
        state = {"revision": 3, "declarations": saved, "requests": []}
        supported = {"rich-text", "shell", "sql", "code", "markdown"}

        def call(method, path, body=None):
            state["requests"].append((method, path, json.dumps(body) if body else ""))
            if method == "GET":
                return 200, {"revision": state["revision"], "declarations": state["declarations"]}
            declaration = body["declarations"][0]
            if "import_hosts" in declaration or declaration["content_type"] not in supported:
                return 400, {"error": "invalid JSON request: unknown field"}
            state["revision"] += 1
            state["declarations"] = body["declarations"]
            if body["declarations"] == saved:
                return 200, {"saved": True}
            return 200, {"saved": True}

        result = image_capabilities.probe_declarations(call, 7)
        self.assertEqual(result["declaration_content_types"],
                         ["rich-text", "shell", "sql", "code", "markdown"])
        self.assertFalse(result["declaration_import_hosts"])
        restore = json.loads(state["requests"][-1][2])
        self.assertEqual(restore["declarations"], saved)
        self.assertEqual(restore["revision"], 8)

    def test_new_image_supports_theme_css_and_import_hosts(self):
        state = {"revision": 0, "declarations": [], "changed": []}

        def call(method, path, body=None):
            if method == "GET":
                return 200, {"revision": state["revision"], "declarations": state["declarations"]}
            if body["declarations"]:
                declaration = body["declarations"][0]
                if declaration["content_type"] == "theme-css" and "import_hosts" not in declaration:
                    state["changed"].append("theme-css")
                state["declarations"] = body["declarations"]
            else:
                state["declarations"] = []
            state["revision"] += 1
            return 200, {"saved": True}

        result = image_capabilities.probe_declarations(call, 2)
        self.assertIn("theme-css", result["declaration_content_types"])
        self.assertTrue(result["declaration_import_hosts"])
        self.assertEqual(state["revision"], 8)
        self.assertEqual(state["declarations"], [])


class _FakePolicyAPI:
    """Fake management API for policy probe tests."""

    def __init__(self, baseline: dict, selection_allowed: bool, delete_id: int = 9):
        self.baseline = baseline
        self.selection_allowed = selection_allowed
        self.delete_id = delete_id
        self.calls: list[tuple[str, str]] = []
        self.created = 0

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, object]:
        """Answer one management API request."""
        self.calls.append((method, path))
        if method == "GET" and path == "/api/policies":
            return 200, [self.baseline]
        if method == "GET" and path == f"/api/policies/{self.delete_id}":
            return 200, {"id": self.delete_id, "revision": 1}
        if method == "DELETE" and path == f"/api/policies/{self.delete_id}":
            return 200, {"deleted": True}
        if method == "POST" and path == "/api/policies":
            status, data = self._create(body)
            return status, data
        return 500, {"error": "unexpected"}

    def _create(self, body: dict | None) -> tuple[int, object]:
        """Answer a policy creation request like a newest or older image."""
        spec = (body or {}).get("spec") or {}
        settings = spec.get("community_mitigations") or {}
        if "selection" in settings and not self.selection_allowed:
            return 400, {"error": 'invalid JSON request: unknown field "selection"'}
        size = sum(len(group.get("rule_ids") or []) for group in spec.get("groups") or [])
        if size > 100:
            return 400, {"error": "at most 100 rules per policy"}
        self.created += 1
        return 200, {"id": self.delete_id}


class PolicyProbeTest(unittest.TestCase):
    """The policy probe detects the selection field and the rule limit."""

    def test_release_without_selection_reports_follow_count_and_limit(self):
        fake = _FakePolicyAPI(_baseline(100), selection_allowed=False)
        result = image_capabilities.probe_policy(fake.call, fake.baseline)
        self.assertFalse(result["policy_selection"])
        self.assertEqual(result["policy_rule_limit"], 100)
        self.assertEqual(result["community_follow_rules"], 100)
        self.assertEqual(fake.created, 0)

    def test_new_image_accepts_selection_and_probe_policy_is_removed(self):
        fake = _FakePolicyAPI(_baseline(42), selection_allowed=True)
        result = image_capabilities.probe_policy(fake.call, fake.baseline)
        self.assertTrue(result["policy_selection"])
        self.assertEqual(result["policy_rule_limit"], 100)
        self.assertEqual(result["community_follow_rules"], 42)
        self.assertEqual(fake.created, 1)
        self.assertIn(("DELETE", "/api/policies/9"), fake.calls)


class ContractProbeTest(unittest.TestCase):
    """Contract import and enforcement probes distinguish 404 and 200."""

    def test_enforcement_404_is_unsupported(self):
        self.assertFalse(image_capabilities.probe_contract_enforcement(
            lambda method, path, body=None: (404, {"error": "not found"}), 1))

    def test_enforcement_200_is_supported(self):
        self.assertTrue(image_capabilities.probe_contract_enforcement(
            lambda method, path, body=None: (200, {"schema_violations": "observe"}), 1))

    def test_contract_import_statuses(self):
        self.assertTrue(image_capabilities.probe_contract_import(
            lambda method, path, body=None: (201, {}), 1))
        self.assertFalse(image_capabilities.probe_contract_import(
            lambda method, path, body=None: (404, {}), 1))


class CapabilityMergeTest(unittest.TestCase):
    """Merged capabilities intersect booleans and limits for a shared input."""

    def old_image(self) -> dict:
        return image_capabilities.normalize_capabilities({
            "image": "aegis-waf:v1.0.1", "dashboard_layout": "flat",
            "declaration_content_types": ["rich-text", "shell", "sql", "code", "markdown"],
            "declaration_import_hosts": False, "api_contract_import": True,
            "api_contract_enforcement": False, "policy_selection": False,
            "policy_rule_limit": 100, "community_follow_rules": 100})

    def new_image(self) -> dict:
        return image_capabilities.normalize_capabilities({
            "image": "aegis-waf:main", "dashboard_layout": "hashed",
            "declaration_content_types": ["rich-text", "shell", "sql", "code", "markdown",
                                          "theme-css"],
            "declaration_import_hosts": True, "api_contract_import": True,
            "api_contract_enforcement": True, "policy_selection": True,
            "policy_rule_limit": 100, "community_follow_rules": 42})

    def test_merge_intersects_supported_inputs(self):
        merged = image_capabilities.merge_capabilities([self.old_image(), self.new_image()])
        self.assertFalse(merged["dashboard_hashed_layout"])
        self.assertEqual(merged["dashboard_layout"], "flat")
        self.assertNotIn("theme-css", merged["declaration_content_types"])
        self.assertFalse(merged["declaration_import_hosts"])
        self.assertFalse(merged["api_contract_enforcement"])
        self.assertFalse(merged["policy_selection"])
        self.assertEqual(merged["policy_rule_limit"], 100)
        self.assertEqual(merged["community_follow_rules"], 100)
        self.assertEqual(merged["images"], ["aegis-waf:v1.0.1", "aegis-waf:main"])

    def test_missing_document_keeps_supported_defaults(self):
        defaults = image_capabilities.normalize_capabilities({})
        self.assertTrue(defaults["policy_selection"])
        self.assertTrue(defaults["declaration_import_hosts"])
        self.assertEqual(defaults["dashboard_layout"], "hashed")
        self.assertIn("theme-css", defaults["declaration_content_types"])

    def test_merge_refuses_a_higher_rule_limit(self):
        old = self.old_image()
        old["policy_rule_limit"] = 200
        merged = image_capabilities.merge_capabilities([old, self.new_image()])
        self.assertEqual(merged["policy_rule_limit"], 100)


class LeftOutPlanTest(unittest.TestCase):
    """Unsupported parts are listed and never included in the run plan."""

    def test_heldout_plan_leaves_out_unsupported_declarations(self):
        capabilities = image_capabilities.merge_capabilities([
            image_capabilities.normalize_capabilities({
                "declaration_content_types": ["rich-text", "shell", "sql", "code", "markdown"],
                "declaration_import_hosts": False})])
        sets = {
            "css-stylesheets": {"declarations": [
                {"path_prefix": "/admin/theme", "location": "form", "field_name": "css",
                 "content_type": "theme-css", "import_hosts": ["fonts.example.com"]}]},
            "field-declarations": {"declarations": [
                {"path_prefix": "/heldout/shell", "location": "form", "field_name": "content",
                 "content_type": "shell"}]},
            "plain": {"declarations": []},
        }
        runnable, left_out = efficacy_lib.heldout_plan(sets, capabilities)
        self.assertEqual(runnable, ["field-declarations", "plain"])
        self.assertEqual([item["part"] for item in left_out], ["heldout/css-stylesheets"])
        self.assertIn("theme-css", left_out[0]["reason"])

    def test_traffic_plan_runs_every_variant_on_a_new_image(self):
        capabilities = image_capabilities.normalize_capabilities({
            "policy_selection": True, "policy_rule_limit": 100,
            "community_follow_rules": 42, "api_contract_import": True})
        long_plan = traffic.inspection_plan(capabilities, False)
        self.assertEqual(long_plan["variants"], list(traffic.INSPECTION_VARIANTS))
        self.assertEqual(long_plan["left_out"], [])
        self.assertEqual(long_plan["community_selection"], "recommended")
        self.assertEqual(long_plan["custom_counts"], {"custom": 100, "all": 58})
        short_plan = traffic.inspection_plan(capabilities, True)
        self.assertEqual(short_plan["custom_counts"], {"custom": 4, "all": 4})
        self.assertTrue(short_plan["hostile_supported"])

    def test_traffic_plan_leaves_out_the_all_variant_without_selection(self):
        capabilities = image_capabilities.merge_capabilities([
            {"policy_selection": False, "policy_rule_limit": 100,
             "community_follow_rules": 100, "api_contract_import": True}])
        plan = traffic.inspection_plan(capabilities, True)
        self.assertEqual(plan["community_selection"], "")
        self.assertNotIn("all", plan["variants"])
        self.assertIn("community", plan["variants"])
        parts = {item["part"]: item["reason"] for item in plan["left_out"]}
        self.assertIn("inspection variant all", parts)
        self.assertIn("100", parts["inspection variant all"])
        self.assertIn("rule limit", parts["inspection variant all"])

    def test_traffic_plan_leaves_out_contract_without_import(self):
        capabilities = image_capabilities.normalize_capabilities({
            "api_contract_import": False, "community_follow_rules": 42})
        plan = traffic.inspection_plan(capabilities, True)
        self.assertNotIn("contract", plan["variants"])
        self.assertNotIn("all", plan["variants"])
        self.assertIn("custom", plan["variants"])
        parts = {item["part"] for item in plan["left_out"]}
        self.assertEqual(parts, {"inspection variant contract", "inspection variant all"})

    def test_policy_writer_omits_selection_when_unsupported(self):
        spec = _baseline(100)["spec"]
        with_selection = traffic.apply_policy_variant(spec, "community", [])
        self.assertEqual(with_selection["community_mitigations"]["selection"], "recommended")
        without = traffic.apply_policy_variant(spec, "community", [], community_selection="")
        self.assertNotIn("selection", without["community_mitigations"])
        hostile = traffic.hostile_policy_spec(spec, community_selection="")
        self.assertNotIn("selection", hostile["community_mitigations"])
        self.assertEqual(hostile["community_mitigations"]["update_mode"], "follow")


class ShortWorkloadTest(unittest.TestCase):
    """Short mode accepts every inspection-heavy request kind, not only JSON."""

    def test_every_workload_name_is_selectable(self):
        from importlib import util
        spec = util.spec_from_file_location("inspection_workloads_cap", TESTS / "inspection_workloads.py")
        assert spec is not None and spec.loader is not None
        workloads = util.module_from_spec(spec)
        spec.loader.exec_module(workloads)
        for name in workloads.WORKLOAD_NAMES:
            self.assertEqual(traffic_main._resolve_short_workloads([name]), [name])
        self.assertEqual(traffic_main._resolve_short_workloads(["xml,json_fields"]),
                         ["json_fields", "xml"])
        self.assertEqual(traffic_main._resolve_short_workloads(None), ["json_fields"])
        with self.assertRaises(ValueError):
            traffic_main._resolve_short_workloads(["not-a-workload"])


class DashboardLayoutTest(unittest.TestCase):
    """The page layout helper distinguishes hashed, flat and unknown pages."""

    def test_layouts(self):
        self.assertEqual(dashboard_assets.page_layout(HASHED_PAGE), "hashed")
        self.assertEqual(dashboard_assets.page_layout(FLAT_PAGE), "flat")
        self.assertEqual(dashboard_assets.page_layout('<div id="app"></div>'), "unknown")


class CliTest(unittest.TestCase):
    """The capability CLI merges files and refuses bad input."""

    def test_merge_writes_intersection(self):
        with tempfile.TemporaryDirectory() as temp:
            before = Path(temp) / "before.json"
            after = Path(temp) / "after.json"
            out = Path(temp) / "shared.json"
            before.write_text(json.dumps({"image": "a", "policy_selection": False,
                                          "community_follow_rules": 100}), encoding="utf-8")
            after.write_text(json.dumps({"image": "b", "policy_selection": True,
                                         "community_follow_rules": 42}), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(image_capabilities.main(
                    ["--merge", str(before), str(after), "--out", str(out)]), 0)
            merged = json.loads(out.read_text(encoding="utf-8"))
            self.assertFalse(merged["policy_selection"])
            self.assertEqual(merged["community_follow_rules"], 100)

    def test_usage_and_bad_file_exit_two(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(image_capabilities.main([]), 2)
            with self.assertRaises(SystemExit) as caught:
                image_capabilities.main(["--image", "aegis-waf:x", "--merge", "other.json"])
            self.assertEqual(caught.exception.code, 2)
            self.assertEqual(image_capabilities.main(
                ["--merge", "/nonexistent/capability.json", "--out", "/tmp/unused.json"]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
