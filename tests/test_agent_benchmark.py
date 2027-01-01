import unittest
from unittest.mock import patch

from darztech.agent.benchmark import benchmark_models


class AgentBenchmarkTests(unittest.TestCase):
    @patch("darztech.agent.benchmark.benchmark_model")
    def test_compares_requested_models(self, run_model):
        run_model.side_effect = [
            {"model": "qwen3:8b", "status": "PASS", "cases_passed": 3, "cases_total": 3, "mean_latency_ms": 10},
            {"model": "llama3.2:3b", "status": "FAIL", "cases_passed": 2, "cases_total": 3, "mean_latency_ms": 8},
        ]
        result = benchmark_models(["qwen3:8b", "llama3.2:3b"])
        self.assertEqual(result["status"], "PARTIAL_OR_FAIL")
        self.assertEqual(result["models_tested"], 2)
        self.assertEqual(run_model.call_count, 2)

    def test_rejects_empty_or_oversized_model_list(self):
        for names in ([], ["m"] * 7):
            with self.subTest(names=names), self.assertRaises(ValueError):
                benchmark_models(names)


if __name__ == "__main__":
    unittest.main()
