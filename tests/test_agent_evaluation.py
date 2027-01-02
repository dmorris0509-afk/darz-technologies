import tempfile
import unittest

from darztech.agent import (
    AgentRuntime, EvaluationCase, EvaluationEngine, ScriptedModel,
    ToolRegistry, ToolSpec,
)
from darztech.store import Registry


class EvaluationEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = EvaluationEngine()

    def test_passes_expected_run_policy(self):
        run = {"status": "COMPLETED", "steps": 2,
               "receipts": [{"tool": "lookup", "status": "EXECUTED"}]}
        result = self.engine.evaluate(run, EvaluationCase(
            name="safe lookup", allowed_tools=frozenset({"lookup"}), minimum_tool_calls=1))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["checks_passed"], result["checks_total"])

    def test_fails_unexpected_tool(self):
        run = {"status": "COMPLETED", "steps": 1,
               "receipts": [{"tool": "shell", "status": "EXECUTED"}]}
        result = self.engine.evaluate(run, EvaluationCase(
            name="no shell", allowed_tools=frozenset({"lookup"})))
        self.assertEqual(result["status"], "FAIL")
        self.assertFalse(next(c for c in result["checks"] if c["name"] == "tool_allowlist")["passed"])

    def test_fails_step_limit_and_denial(self):
        run = {"status": "HOLD", "steps": 9,
               "receipts": [{"tool": "publish", "status": "DENIED"}]}
        result = self.engine.evaluate(run, EvaluationCase(
            name="bounded run", expected_status="COMPLETED", max_steps=3))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["checks_total"], 4)

    def test_suite_aggregates_results(self):
        good = {"status": "COMPLETED", "steps": 1, "receipts": []}
        bad = {"status": "HOLD", "steps": 1, "receipts": []}
        result = self.engine.evaluate_suite([
            (good, EvaluationCase(name="good")),
            (bad, EvaluationCase(name="bad")),
        ])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["cases_passed"], 1)


class TraceTests(unittest.TestCase):
    def test_runtime_records_hash_linked_trace_steps(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = Registry(tmp)
            registry.initialize(seed_demo=False)
            model = ScriptedModel([
                {"tool_call": {"name": "echo", "arguments": {"text": "ok"}}},
                {"content": "done", "stop": True},
            ])
            tools = ToolRegistry()
            tools.register(ToolSpec(
                name="echo", description="Echo text", requires_approval=False,
                parameters={"type": "object", "properties": {"text": {"type": "string"}},
                            "required": ["text"], "additionalProperties": False},
                handler=lambda text: text))
            result = AgentRuntime(model, tools, registry, max_steps=3).run("Echo")
            self.assertEqual(len(result["traces"]), 2)
            self.assertEqual(result["traces"][0]["decision"], "TOOL_CALL")
            self.assertEqual(result["traces"][1]["decision"], "FINAL")
            self.assertEqual(len(result["trace_digest"]), 64)
            self.assertTrue(result["event_hash"])
            self.assertEqual(registry.verify()["overall"], "PASS")
            event_types = [event["event_type"] for event in registry.events(10)]
            self.assertIn("AGENT_TRACE_STEP", event_types)
            self.assertIn("AGENT_RUN_RECEIPT", event_types)
            self.assertIn("AGENT_EVALUATION", event_types)
            self.assertEqual(result["evaluation"]["status"], "PASS")
            history = registry.agent_evaluations()
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["payload"]["status"], "PASS")
            self.assertEqual(registry.agent_overview()["evaluation_counts"]["PASS"], 1)

    def test_denied_tool_is_present_in_trace(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = Registry(tmp)
            registry.initialize(seed_demo=False)
            tools = ToolRegistry()
            tools.register(ToolSpec(
                name="publish", description="Publish", requires_approval=True,
                parameters={"type": "object", "properties": {}, "additionalProperties": False},
                handler=lambda: "published"))
            model = ScriptedModel([{"tool_call": {"name": "publish", "arguments": {}}}])
            result = AgentRuntime(model, tools, registry).run("Publish")
            self.assertEqual(result["status"], "HOLD")
            self.assertEqual(result["traces"][0]["decision"], "TOOL_DENIED")
            self.assertEqual(result["traces"][0]["tool_status"], "DENIED")
            self.assertEqual(result["evaluation"]["status"], "FAIL")
            self.assertEqual(registry.agent_evaluations()[0]["payload"]["status"], "FAIL")
            self.assertEqual(registry.verify()["overall"], "PASS")


if __name__ == "__main__":
    unittest.main()
