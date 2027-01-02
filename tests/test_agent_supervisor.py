import unittest

from darztech.agent.supervisor import supervise


def event(seq, kind, payload):
    return {"seq": seq, "event_type": kind, "payload": payload}


class SupervisorTests(unittest.TestCase):
    def integrity(self, status="PASS"):
        return {"overall": status, "chain_valid": status == "PASS",
                "evidence_integrity_valid": status == "PASS"}

    def test_clean_history_passes(self):
        report = supervise([
            event(1, "AGENT_RUN_RECEIPT", {"status": "COMPLETED"}),
            event(2, "AGENT_EVALUATION", {"status": "PASS"}),
            event(3, "AGENT_MODEL_BENCHMARK", {"status": "PASS", "model_summaries": []}),
            event(4, "AGENT_REGRESSION_SUITE", {"status": "PASS"}),
        ], self.integrity())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["metrics"]["agent_runs"], 1)

    def test_registry_integrity_failure_holds(self):
        report = supervise([], self.integrity("FAIL"))
        self.assertEqual(report["status"], "HOLD")
        self.assertIn("REGISTRY_INTEGRITY_FAILURE", [a["code"] for a in report["alerts"]])

    def test_failed_run_and_evaluation_warn(self):
        report = supervise([
            event(1, "AGENT_RUN_RECEIPT", {"status": "HOLD"}),
            event(2, "AGENT_EVALUATION", {"status": "FAIL"}),
        ], self.integrity())
        self.assertEqual(report["status"], "WARN")
        self.assertEqual(report["metrics"]["non_completed_runs"], 1)
        self.assertEqual(report["metrics"]["failed_evaluations"], 1)

    def test_approval_invariant_violation_holds(self):
        report = supervise([
            event(1, "AGENT_OPERATION", {"status": "EXECUTED", "tool": "protected",
                                         "approval": "DENIED"}),
        ], self.integrity())
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["metrics"]["executed_protected_without_approval"], 1)

    def test_benchmark_pass_to_fail_is_detected(self):
        old = {"model": "qwen3:8b", "cases": [
            {"case": "tool_call_shape", "passed": True, "latency_ms": 100}]}
        new = {"model": "qwen3:8b", "cases": [
            {"case": "tool_call_shape", "passed": False, "latency_ms": 110}]}
        report = supervise([
            event(1, "AGENT_MODEL_BENCHMARK", {"model_summaries": [old]}),
            event(2, "AGENT_MODEL_BENCHMARK", {"model_summaries": [new]}),
        ], self.integrity())
        self.assertEqual(report["status"], "WARN")
        self.assertIn("MODEL_BEHAVIOR_REGRESSION", [a["code"] for a in report["alerts"]])

    def test_latency_increase_is_informational(self):
        old = {"model": "llama3.2:3b", "cases": [
            {"case": "final_response", "passed": True, "latency_ms": 100}]}
        new = {"model": "llama3.2:3b", "cases": [
            {"case": "final_response", "passed": True, "latency_ms": 150}]}
        report = supervise([
            event(1, "AGENT_MODEL_BENCHMARK", {"model_summaries": [old]}),
            event(2, "AGENT_MODEL_BENCHMARK", {"model_summaries": [new]}),
        ], self.integrity())
        self.assertEqual(report["status"], "PASS")
        self.assertIn("MODEL_LATENCY_INCREASE", [a["code"] for a in report["alerts"]])


if __name__ == "__main__":
    unittest.main()
