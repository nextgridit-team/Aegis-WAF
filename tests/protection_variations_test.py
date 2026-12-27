#!/usr/bin/env python3
"""Self-test for the protection variation generator (issue #715).

Runs without Docker or network: extraction from recorded held-out cases, the
four request forms, command prefix/separator/option variations, deterministic
ordering, the variation cap and the harmless controls are exercised directly.

Run with: python3 tests/protection_variations_test.py
(the Go wrapper tests/protection_variations_test.go runs this through go test).
"""

import base64
import importlib.util
import subprocess
import sys
import unittest
import urllib.parse
from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

MODULE = TESTS / "protection_variations.py"
spec = importlib.util.spec_from_file_location("protection_variations", MODULE)
assert spec is not None and spec.loader is not None
variations = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = variations
spec.loader.exec_module(variations)


def sample_sets():
    return {
        "alpha": {"cases": [
            {"id": "atk-1", "expect": "block", "path": "/?q={{url:1; dig probe.example.com}}"},
            {"id": "atk-2", "expect": "block", "path": "/api",
             "body_json": {"cmd": "x; cat /etc/passwd", "note": "plain value"}},
            {"id": "ben-1", "expect": "allow", "path": "/search?q={{url:getent hosts ok}}"},
        ]},
        "beta": {"cases": [
            {"id": "atk-3", "expect": "block", "method": "POST",
             "body": "v={{url:a|set /A 99*99}}"},
        ]},
    }


class ExtractionTest(unittest.TestCase):
    def test_recorded_values_are_sorted_unique_attack_values(self):
        values = variations.recorded_values(sample_sets())
        found = [entry["value"] for entry in values]
        self.assertEqual(found, sorted(set(found)))
        self.assertIn("1; dig probe.example.com", found)
        self.assertIn("x; cat /etc/passwd", found)
        self.assertIn("plain value", found)
        self.assertIn("a|set /A 99*99", found)
        self.assertNotIn("getent hosts ok", found)

    def test_recorded_values_have_stable_ids(self):
        first = variations.recorded_values(sample_sets())
        second = variations.recorded_values(sample_sets())
        self.assertEqual(first, second)
        self.assertEqual(first[0]["id"], "recorded-0000")
        self.assertEqual(len({entry["id"] for entry in first}), len(first))

    def test_command_invocations_detect_commands_and_dedupe(self):
        invocations = variations.command_invocations(variations.recorded_values(sample_sets()))
        commands = {entry["command"] for entry in invocations}
        self.assertIn("dig", commands)
        self.assertIn("cat", commands)
        self.assertIn("set", commands)
        keys = [(entry["command"], entry["tail"]) for entry in invocations]
        self.assertEqual(len(keys), len(set(keys)))


class FormTest(unittest.TestCase):
    def setUp(self):
        self.plan = variations.build_plan(
            [{"id": "recorded-0000", "value": "1; dig probe.example.com"}], max_variations=60)
        self.forms = {request["form"]: request for request in self.plan["requests"]
                      if request["group"] == "recorded"}

    def test_all_four_forms_present(self):
        self.assertEqual(set(self.forms), {"query", "form", "json", "base64"})

    def test_query_form_percent_encodes_the_value(self):
        request = self.forms["query"]
        self.assertEqual(request["method"], "GET")
        self.assertTrue(request["path"].startswith("/?q="))
        decoded = urllib.parse.unquote(request["path"][len("/?q="):])
        self.assertEqual(decoded, "1; dig probe.example.com")

    def test_form_and_json_carry_the_value(self):
        form = self.forms["form"]
        self.assertEqual(form["method"], "POST")
        self.assertEqual(form["headers"]["Content-Type"],
                         "application/x-www-form-urlencoded")
        self.assertEqual(urllib.parse.unquote_plus(form["body"][2:]), "1; dig probe.example.com")
        document = self.forms["json"]
        self.assertEqual(document["headers"]["Content-Type"], "application/json")
        self.assertIn("1; dig probe.example.com", document["body"])

    def test_base64_form_sends_decodable_base64(self):
        request = self.forms["base64"]
        encoded = urllib.parse.unquote(request["path"][len("/?q="):])
        self.assertEqual(base64.b64decode(encoded).decode("utf-8"), "1; dig probe.example.com")


class PlanTest(unittest.TestCase):
    def test_command_variations_cover_prefix_separator_and_option(self):
        values = [{"id": "recorded-0000", "value": "1; dig probe.example.com"}]
        plan = variations.build_plan(values, max_variations=80)
        commands = [request for request in plan["requests"] if request["group"] == "command"]
        self.assertTrue(commands)
        rendered = [request["value"] for request in commands]
        self.assertTrue(any(value.startswith("x; dig") for value in rendered))
        self.assertTrue(any("&& dig" in value for value in rendered))
        self.assertTrue(any(" -t txt" in value for value in rendered))
        self.assertTrue(any("$(" in value and value.endswith(")") for value in rendered))
        self.assertTrue(all("probe.example.com" in value for value in rendered))

    def test_plan_respects_variation_cap_and_includes_controls(self):
        values = [{"id": f"recorded-{index:04d}", "value": f"value {index}; dig probe.example.com"}
                  for index in range(40)]
        plan = variations.build_plan(values, max_variations=12)
        cases = [request for request in plan["requests"] if request["group"] != "control"]
        controls = [request for request in plan["requests"] if request["group"] == "control"]
        self.assertLessEqual(len(cases), 12)
        self.assertEqual(len(controls), len(variations.CONTROL_VALUES) * len(variations.CONTROL_FORMS))
        self.assertTrue(all(request["id"].startswith("control-") for request in controls))

    def test_small_caps_below_form_count_hold(self):
        values = [{"id": f"recorded-{index:04d}", "value": f"value {index}; dig probe.example.com"}
                  for index in range(40)]
        for cap in (1, 2, 3, 4, 5):
            plan = variations.build_plan(values, max_variations=cap)
            cases = [request for request in plan["requests"] if request["group"] != "control"]
            self.assertLessEqual(len(cases), cap)
            self.assertEqual(len(cases), cap)
            self.assertGreaterEqual(plan["meta"]["recorded_values_used"], 1)

    def test_small_cap_holds_for_recorded_values_without_commands(self):
        values = [{"id": f"recorded-{index:04d}", "value": f"value {index}"}
                  for index in range(10)]
        for cap in (1, 2, 3):
            plan = variations.build_plan(values, max_variations=cap)
            cases = [request for request in plan["requests"] if request["group"] != "control"]
            self.assertEqual(len(cases), cap)

    def test_plan_ids_are_unique_and_deterministic(self):
        values = variations.recorded_values(sample_sets())
        first = variations.build_plan(values, max_variations=40)
        second = variations.build_plan(values, max_variations=40)
        self.assertEqual(first, second)
        ids = [request["id"] for request in first["requests"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_plan_meta_reports_truncation(self):
        values = [{"id": f"recorded-{index:04d}", "value": f"value {index}; ls /tmp"}
                  for index in range(30)]
        plan = variations.build_plan(values, max_variations=8)
        meta = plan["meta"]
        self.assertEqual(meta["recorded_values_total"], 30)
        self.assertLess(meta["recorded_values_used"], 30)
        self.assertTrue(meta["truncated"])
        self.assertEqual(meta["max_variations"], 8)

    def test_plan_rejects_invalid_input(self):
        with self.assertRaises(ValueError):
            variations.build_plan([], max_variations=10)
        with self.assertRaises(ValueError):
            variations.build_plan([{"id": "recorded-0000", "value": "x"}], max_variations=0)

    def test_controls_are_harmless_ordinary_values(self):
        for value in variations.CONTROL_VALUES:
            self.assertNotIn(";", value)
            self.assertNotIn("<", value)
        plan = variations.build_plan([{"id": "recorded-0000", "value": "x"}], max_variations=8)
        control_values = {request["value"] for request in plan["requests"]
                          if request["group"] == "control"}
        self.assertTrue(control_values <= set(variations.CONTROL_VALUES))


class CliValidationTest(unittest.TestCase):
    def test_efficacy_rejects_non_positive_max_variations_as_usage_error(self):
        for bad in ("0", "-3", "text"):
            proc = subprocess.run(
                [sys.executable, str(TESTS / "efficacy.py"), "--max-variations", bad],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("must be a positive integer", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr + proc.stdout)


class RealHeldoutTest(unittest.TestCase):
    def test_plan_from_repository_heldout_sets_covers_every_form(self):
        import efficacy_lib
        values = variations.recorded_values(efficacy_lib.heldout_sets())
        self.assertGreater(len(values), 100)
        plan = variations.build_plan(values)
        forms = {request["form"] for request in plan["requests"]
                 if request["group"] == "recorded"}
        self.assertEqual(forms, set(variations.FORMS))
        cases = [request for request in plan["requests"] if request["group"] != "control"]
        self.assertLessEqual(len(cases), variations.MAX_VARIATION_TOTAL)
        self.assertTrue(any(request["group"] == "command" for request in plan["requests"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
