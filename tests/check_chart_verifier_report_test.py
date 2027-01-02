#!/usr/bin/env python3
"""Self-test for scripts/check-chart-verifier-report.py."""
import copy
import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check-chart-verifier-report.py"
_spec = importlib.util.spec_from_file_location("check_chart_verifier_report", _SCRIPT)
assert _spec is not None and _spec.loader is not None
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)


def sample_report():
    """A passing community report with the checks chart-verifier emits."""
    results = []
    for name in checker.EXPECTED_CHECKS:
        kind = "Mandatory" if name.endswith("helm-lint") else "Optional"
        results.append({"check": name, "type": kind, "outcome": "PASS", "reason": "ok"})
    results.extend([
        {"check": "v1.0/signature-is-valid", "type": "Optional", "outcome": "SKIPPED", "reason": "unsigned"},
        {"check": "v1.1/images-are-certified", "type": "Optional", "outcome": "FAIL", "reason": "not certified"},
        {"check": "v1.0/chart-testing", "type": "Optional", "outcome": "FAIL", "reason": "no cluster"},
    ])
    return {
        "apiversion": "v1",
        "kind": "verify-report",
        "metadata": {"tool": {"profile": {"vendorType": "community", "version": "v1.3"}}},
        "results": results,
    }


class CheckReportTest(unittest.TestCase):
    """The checker accepts a healthy report and names each defect."""

    def run_check(self, report):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(__import__("json").dumps(report), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = checker.main([str(path)])
            return code, out.getvalue() + err.getvalue()

    def test_accepts_the_community_report(self):
        code, output = self.run_check(sample_report())
        self.assertEqual(code, 0, output)
        self.assertIn("PASS:", output)

    def test_refuses_a_non_community_profile(self):
        report = sample_report()
        report["metadata"]["tool"]["profile"]["vendorType"] = "partner"
        code, output = self.run_check(report)
        self.assertEqual(code, 1)
        self.assertIn("vendorType", output)

    def test_refuses_a_failed_mandatory_check(self):
        report = sample_report()
        for result in report["results"]:
            if result["check"] == "v1.0/helm-lint":
                result["outcome"] = "FAIL"
        code, output = self.run_check(report)
        self.assertEqual(code, 1)
        self.assertIn("helm-lint", output)

    def test_refuses_a_missing_expected_check(self):
        report = sample_report()
        report["results"] = [
            result for result in report["results"] if result["check"] != "v1.0/has-readme"
        ]
        code, output = self.run_check(report)
        self.assertEqual(code, 1)
        self.assertIn("has-readme", output)

    def test_refuses_a_failed_structural_check(self):
        report = sample_report()
        for result in report["results"]:
            if result["check"] == "v1.0/contains-values-schema":
                result["outcome"] = "FAIL"
        code, output = self.run_check(report)
        self.assertEqual(code, 1)
        self.assertIn("contains-values-schema", output)

    def test_allows_cosign_signed_optional_check_to_be_skipped(self):
        report = copy.deepcopy(sample_report())
        for result in report["results"]:
            if result["check"] == "v1.1/images-are-certified":
                result["outcome"] = "PASS"
        code, output = self.run_check(report)
        self.assertEqual(code, 0, output)

    def test_refuses_unreadable_report(self):
        with tempfile.TemporaryDirectory() as directory:
            out = io.StringIO()
            with redirect_stderr(out), redirect_stdout(io.StringIO()):
                code = checker.main([str(Path(directory) / "missing.json")])
        self.assertEqual(code, 1)
        self.assertIn("cannot read", out.getvalue())


if __name__ == "__main__":
    unittest.main()
