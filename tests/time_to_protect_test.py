"""Self-test for the time-to-protect measurement harness (no Docker needed)."""
import unittest

import time_to_protect


class TimeToProtectSelfTest(unittest.TestCase):
    def test_dashboard_address_parses_https_and_ipv6(self):
        output = "Aegis install: done\nDashboard:  https://[fd00::5]:9443/\nSetup code: abc\n"
        self.assertEqual(time_to_protect.dashboard_from_output(output), ("https", "[fd00::5]", "9443"))
        self.assertEqual(time_to_protect.dashboard_from_output("Dashboard:  http://localhost:9090/"), ("http", "localhost", "9090"))

    def test_dashboard_address_refuses_output_without_one(self):
        with self.assertRaisesRegex(AssertionError, "no dashboard address"):
            time_to_protect.dashboard_from_output("Aegis install: failed")

    def test_redact_removes_the_bootstrap_secret(self):
        self.assertEqual(time_to_protect.redact("Setup code: abc123 failed", "abc123"), "Setup code: *** failed")
        self.assertEqual(time_to_protect.redact("nothing here", ""), "nothing here")

    def test_summary_counts_steps_and_rounds_minutes(self):
        steps = [{"name": "one", "seconds": 30.0}, {"name": "two", "seconds": 90.5}]
        summary = time_to_protect.summarize_steps(steps, 120.5)
        self.assertEqual(summary, {"total_seconds": 120.5, "total_minutes": 2.01, "steps_count": 2})

    def test_install_command_and_attack_path_are_the_readme_ones(self):
        self.assertIn("raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh", time_to_protect.INSTALL_COMMAND)
        self.assertTrue(time_to_protect.ATTACK_PATH.startswith("/?test="))
        self.assertEqual(time_to_protect.HOSTNAME, "trial.example.com")


if __name__ == "__main__":
    unittest.main()
