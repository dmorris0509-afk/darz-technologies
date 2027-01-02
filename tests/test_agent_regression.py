import unittest

from darztech.agent.regression import run_regression_suite


class AgentRegressionSuiteTests(unittest.TestCase):
    def test_all_synthetic_policy_scenarios_pass(self):
        report = run_regression_suite()
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["cases_passed"], report["cases_total"])
        self.assertGreaterEqual(report["cases_total"], 7)
        self.assertEqual(len(report["digest"]), 64)

    def test_suite_is_deterministic(self):
        first = run_regression_suite()
        second = run_regression_suite()
        self.assertEqual(first["digest"], second["digest"])


if __name__ == "__main__":
    unittest.main()
