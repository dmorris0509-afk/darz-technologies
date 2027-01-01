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


    def test_interactive_approval_callback_can_approve_exact_call(self):
        model = ScriptedModel([
            {"tool_call": {"name": "publish", "arguments": {"text": "approved text"}}},
            {"content": "Finished.", "stop": True},
        ])
        reviewed = []
        def approve(spec, arguments):
            reviewed.append((spec.name, arguments.copy()))
            return True
        result = AgentRuntime(model, self.tools).run("Publish", approval_handler=approve)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(reviewed, [("publish", {"text": "approved text"})])
        self.assertEqual(result["receipts"][0]["status"], "EXECUTED")

    def test_interactive_approval_callback_denial_holds(self):
        model = ScriptedModel([{"tool_call": {"name": "publish", "arguments": {"text": "no"}}}])
        result = AgentRuntime(model, self.tools).run("Publish", approval_handler=lambda spec, args: False)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["receipts"][0]["status"], "DENIED")

    def test_approval_callback_is_asked_for_each_protected_call(self):
        model = ScriptedModel([
            {"tool_call": {"name": "publish", "arguments": {"text": "one"}}},
            {"tool_call": {"name": "publish", "arguments": {"text": "two"}}},
            {"content": "Finished.", "stop": True},
        ])
        approvals = []
        def approve(spec, arguments):
            approvals.append(arguments["text"])
            return True
        result = AgentRuntime(model, self.tools).run("Publish twice", approval_handler=approve)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(approvals, ["one", "two"])


    def test_operations_ledger_records_safe_metadata_without_raw_arguments(self):
        secret_text = "DO_NOT_PERSIST_THIS_ARGUMENT"
        model = ScriptedModel([
            {"tool_call": {"name": "publish", "arguments": {"text": secret_text}}},
            {"content": "Finished.", "stop": True},
        ])
        result = AgentRuntime(model, self.tools, self.registry).run("Publish", approved_tools={"publish"})
        self.assertEqual(result["status"], "COMPLETED")
        payload = self.registry.agent_operations()[0]["payload"]
        self.assertEqual(payload["approval"], "PREAPPROVED")
        self.assertEqual(payload["status"], "EXECUTED")
        self.assertNotIn(secret_text, str(payload))
        self.assertTrue(payload["argument_digest"])
        self.assertTrue(payload["result_digest"])

    def test_operations_ledger_records_interactive_denial(self):
        model = ScriptedModel([{"tool_call": {"name": "publish", "arguments": {"text": "private payload"}}}])
        result = AgentRuntime(model, self.tools, self.registry).run("Publish", approval_handler=lambda spec, args: False)
        self.assertEqual(result["status"], "HOLD")
        payload = self.registry.agent_operations()[0]["payload"]
        self.assertEqual(payload["status"], "DENIED")
        self.assertEqual(payload["approval"], "DENIED")
        self.assertNotIn("private payload", str(payload))

    def test_transient_model_failure_retries_within_configured_bound(self):
        class FlakyModel:
            def __init__(self): self.calls = 0
            def complete(self, messages, tools):
                self.calls += 1
                if self.calls == 1:
                    raise RuntimeError("temporary local transport failure")
                return {"content": "Recovered safely.", "stop": True}
        model = FlakyModel()
        result = AgentRuntime(model, self.tools, self.registry, max_model_retries=1).run("Recover")
        self.assertEqual(model.calls, 2)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["failures"][0]["category"], "MODEL_TRANSPORT_ERROR")
        self.assertIn("AGENT_FAILURE", [e["event_type"] for e in self.registry.events(20)])
        self.assertEqual(self.registry.agent_failures()[0]["payload"]["category"], "MODEL_TRANSPORT_ERROR")

    def test_model_retry_exhaustion_holds_and_records_failure(self):
        class BrokenModel:
            def __init__(self): self.calls = 0
            def complete(self, messages, tools):
                self.calls += 1
                raise RuntimeError("local model unavailable")
        model = BrokenModel()
        result = AgentRuntime(model, self.tools, self.registry, max_model_retries=1).run("Recover")
        self.assertEqual(model.calls, 2)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["failures"][-1]["category"], "MODEL_TRANSPORT_ERROR")
        self.assertEqual(self.registry.verify()["overall"], "PASS")

    def test_malformed_tool_call_is_classified_without_retrying_tool(self):
        model = ScriptedModel([{ "tool_call": {"name": None, "arguments": {}} }])
        result = AgentRuntime(model, self.tools, self.registry, max_model_retries=2).run("Malformed")
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["failures"][0]["category"], "MALFORMED_TOOL_CALL")
        self.assertEqual(len(result["failures"]), 1)

    def test_step_limit_is_bounded(self):
        model = ScriptedModel([{"tool_call": {"name": "echo", "arguments": {"text": "x"}}}] * 4)
        result = AgentRuntime(model, self.tools, max_steps=2).run("Loop")
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["steps"], 2)


if __name__ == "__main__":
    unittest.main()
