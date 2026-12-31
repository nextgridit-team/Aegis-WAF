#!/usr/bin/env python3
"""Self-test for the container speed-test driver (issue #1240).

Runs without Docker, Go or network: synthetic load generator output exercises
the phase-order and repeat parsers, measurement validation, client-limit
attachment and the table renderer, and a stub executable exercises measure_one.
"""
import importlib.util
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
MODULE = TESTS / "latency-benchmark.py"
spec = importlib.util.spec_from_file_location("latency_benchmark", MODULE)
assert spec is not None and spec.loader is not None
benchmark = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = benchmark
spec.loader.exec_module(benchmark)


def measurement(workload="tiny_get", requests=16000, rate=2500.0):
    """Build one valid load generator measurement."""
    return {
        "workload": workload, "requests": requests, "concurrency": 16,
        "seconds": 6.4, "requests_per_second": rate, "mean_ms": 1.2,
        "p50_ms": 1.0, "p95_ms": 2.0, "p99_ms": 2.5,
    }


class ParsingTest(unittest.TestCase):
    def test_default_phase_order_is_all_three(self):
        parsed = benchmark.parse_phase_order(None)
        self.assertTrue(parsed.status)
        self.assertEqual(parsed.output, list(benchmark.LATE_PHASES))

    def test_phase_order_is_configurable_and_validated(self):
        parsed = benchmark.parse_phase_order("gateway_contract_enforce, gateway_crs_baseline")
        self.assertTrue(parsed.status)
        self.assertEqual(parsed.output, ["gateway_contract_enforce", "gateway_crs_baseline"])
        self.assertFalse(benchmark.parse_phase_order("gateway_crs_baseline,gateway_crs_baseline").status)
        self.assertFalse(benchmark.parse_phase_order("gateway_unknown").status)

    def test_repeats_default_and_bounds(self):
        self.assertEqual(benchmark.parse_repeats(None).output, 1)
        self.assertEqual(benchmark.parse_repeats("3").output, 3)
        self.assertFalse(benchmark.parse_repeats("0").status)
        self.assertFalse(benchmark.parse_repeats("many").status)

    def test_workload_validation(self):
        self.assertTrue(benchmark.validate_workloads(("tiny_get", "json_order")).status)
        self.assertFalse(benchmark.validate_workloads(()).status)
        self.assertFalse(benchmark.validate_workloads(("tiny_get", "tiny_get")).status)
        self.assertFalse(benchmark.validate_workloads(("attack_payload",)).status)


class MeasurementTest(unittest.TestCase):
    def test_valid_measurement_passes(self):
        checked = benchmark.validate_measurement(measurement(), "tiny_get", 16000)
        self.assertTrue(checked.status, checked.error)

    def test_invalid_measurements_are_refused(self):
        wrong_name = measurement(workload="page_get")
        self.assertFalse(benchmark.validate_measurement(wrong_name, "tiny_get", 16000).status)
        wrong_count = measurement(requests=10)
        self.assertFalse(benchmark.validate_measurement(wrong_count, "tiny_get", 16000).status)
        bad_rate = measurement(rate=0)
        self.assertFalse(benchmark.validate_measurement(bad_rate, "tiny_get", 16000).status)
        inverted = measurement()
        inverted["p50_ms"] = 5.0
        self.assertFalse(benchmark.validate_measurement(inverted, "tiny_get", 16000).status)

    def test_measure_one_runs_stub_and_parses_output(self):
        with tempfile.TemporaryDirectory() as temp:
            stub = Path(temp) / "stub-loadgen"
            stub.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "def value(flag):\n"
                "    return args[args.index(flag) + 1]\n"
                "print(json.dumps({'workload': value('-workload'),\n"
                "  'requests': int(value('-requests')), 'concurrency': int(value('-concurrency')),\n"
                "  'seconds': 1.0, 'requests_per_second': 100.0, 'mean_ms': 1.0,\n"
                "  'p50_ms': 0.9, 'p95_ms': 1.5, 'p99_ms': 2.0}))\n",
                encoding="utf-8")
            stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
            config = benchmark.MeasureConfig(stub, 8080, "container.example.com",
                                             ("tiny_get",), 100, 4)
            measured = benchmark.measure_phase(config)
            self.assertTrue(measured.status, measured.error)
            self.assertEqual(measured.output["tiny_get"]["requests"], 100)

    def test_attach_client_limits_and_table(self):
        phases = [
            {"name": "direct_upstream", "repeat": 0, "workloads": {
                "tiny_get": measurement(rate=9000.0), "page_get": measurement("page_get", rate=8000.0)}},
            {"name": "gateway_crs_baseline", "repeat": 0, "workloads": {
                "tiny_get": measurement(rate=2000.0), "page_get": measurement("page_get", rate=1800.0)}},
            {"name": "gateway_crs_baseline", "repeat": 1, "workloads": {
                "tiny_get": measurement(rate=2100.0), "page_get": measurement("page_get", rate=1750.0)}},
        ]
        attached = benchmark.attach_client_limits(phases)
        gateway = attached[1]["workloads"]["tiny_get"]
        self.assertEqual(gateway["client_limit_requests_per_second"], 9000.0)
        self.assertIn("client limit req/s", benchmark.format_table(attached))
        with self.assertRaises(ValueError):
            benchmark.attach_client_limits(phases[1:])


if __name__ == "__main__":
    unittest.main()
