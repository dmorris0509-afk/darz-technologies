import tempfile
import unittest

from darztech.agent import AgentRuntime, ScriptedModel, ToolRegistry, ToolSpec
from darztech.store import Registry


class AgentRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.registry = Registry(self.temp.name)
        self.registry.initialize(seed_demo=False)
        self.tools = ToolRegistry()
        self.tools.register(ToolSpec(
            name="echo", description="Return supplied text", requires_approval=False,
            parameters={"type": "object", "properties": {"text": {"type": "string"}},
                        "required": ["text"], "additionalProperties": False},
            handler=lambda text: text))
        self.tools.register(ToolSpec(
            name="publish", description="Publish content", requires_approval=True,
            parameters={"type": "object", "properties": {"text": {"type": "string"}},
                        "required": ["text"], "additionalProperties": False},
            handler=lambda text: {"published": text}))

    def tearDown(self):
        self.temp.cleanup()

    def test_offline_scripted_tool_loop_and_receipt(self):
        model = ScriptedModel([
            {"tool_call": {"name": "echo", "arguments": {"text": "evidence first"}}},
            {"content": "Completed with the tool result.", "stop": True},
        ])
        result = AgentRuntime(model, self.tools, self.registry, max_steps=3).run("Test echo")
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["receipts"][0]["result"], "evidence first")
        self.assertTrue(result["event_hash"])
        self.assertEqual(self.registry.verify()["overall"], "PASS")

    def test_unapproved_side_effect_tool_fails_closed(self):
        model = ScriptedModel([{"tool_call": {"name": "publish", "arguments": {"text": "hello"}}}])
        result = AgentRuntime(model, self.tools, self.registry).run("Publish hello")
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["receipts"][0]["status"], "DENIED")
        self.assertEqual(self.registry.verify()["overall"], "PASS")

    def test_unknown_tool_fails_closed(self):
        model = ScriptedModel([{"tool_call": {"name": "shell", "arguments": {}}}])
        result = AgentRuntime(model, self.tools).run("Run shell")
        self.assertEqual(result["status"], "HOLD")

    def test_rejects_unknown_arguments(self):
        model = ScriptedModel([{"tool_call": {"name": "echo", "arguments": {"text": "x", "extra": 1}}}])
        result = AgentRuntime(model, self.tools).run("Call echo")
        self.assertEqual(result["status"], "HOLD")

    def test_step_limit_is_bounded(self):
        model = ScriptedModel([{"tool_call": {"name": "echo", "arguments": {"text": "x"}}}] * 4)
        result = AgentRuntime(model, self.tools, max_steps=2).run("Loop")
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["steps"], 2)


if __name__ == "__main__":
    unittest.main()
