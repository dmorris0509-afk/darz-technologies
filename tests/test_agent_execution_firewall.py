import unittest

from darztech.agent.execution_firewall import ExecutionAuthorizationFirewall
from darztech.agent.runtime import ScriptedModel, ToolRegistry, ToolSpec, AgentRuntime


class ExecutionFirewallTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.tools = ToolRegistry()
        self.tools.register(ToolSpec(
            name="publish", description="Publish content", requires_approval=True,
            parameters={"type": "object", "properties": {"text": {"type": "string"}},
                        "required": ["text"], "additionalProperties": False},
            handler=lambda text: self.calls.append(text) or {"published": True}))

    def _runtime(self, firewall):
        model = ScriptedModel([
            {"tool_call": {"name": "publish", "arguments": {"text": "exact payload"}}},
            {"content": "done", "stop": True},
        ])
        return AgentRuntime(model, self.tools, execution_firewall=firewall)

    def _attestation(self, request):
        return {
            "status": "AUTHORIZED_FOR_EXACT_ACTION",
            "tool": request["tool"],
            "argument_digest": request["argument_digest"],
            "identity_authenticated": True,
            "authority_verified": True,
            "evidence_verified": True,
            "decision": "APPROVE",
            "explicit_action_approval_required": True,
        }

    def test_missing_firewall_attestation_denies_even_after_action_approval(self):
        firewall = ExecutionAuthorizationFirewall(lambda request: {"status": "HOLD"})
        result = self._runtime(firewall.authorize).run(
            "publish", approval_handler=lambda spec, args: True)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["receipts"][0]["status"], "DENIED")
        self.assertEqual(self.calls, [])

    def test_firewall_requires_exact_tool_and_argument_digest(self):
        def wrong_action(request):
            response = self._attestation(request)
            response["argument_digest"] = "0" * 64
            return response
        firewall = ExecutionAuthorizationFirewall(wrong_action)
        result = self._runtime(firewall.authorize).run(
            "publish", approval_handler=lambda spec, args: True)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(self.calls, [])

    def test_firewall_and_separate_per_action_approval_are_both_required(self):
        firewall = ExecutionAuthorizationFirewall(self._attestation)
        result = self._runtime(firewall.authorize).run("publish")
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(self.calls, [])

    def test_exact_verified_attestation_plus_action_approval_allows_one_action(self):
        firewall = ExecutionAuthorizationFirewall(self._attestation)
        approvals = []
        result = self._runtime(firewall.authorize).run(
            "publish", approval_handler=lambda spec, args: approvals.append(args.copy()) or True)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(approvals, [{"text": "exact payload"}])
        self.assertEqual(self.calls, ["exact payload"])

    def test_preapproved_tool_set_cannot_replace_per_action_approval(self):
        firewall = ExecutionAuthorizationFirewall(self._attestation)
        result = self._runtime(firewall.authorize).run("publish", approved_tools={"publish"})
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(self.calls, [])

    def test_verifier_exception_fails_closed(self):
        def broken(request):
            raise RuntimeError("verifier unavailable")
        firewall = ExecutionAuthorizationFirewall(broken)
        result = self._runtime(firewall.authorize).run(
            "publish", approval_handler=lambda spec, args: True)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(self.calls, [])

    def test_dossier_closure_and_governance_approval_are_not_authority(self):
        captured = []
        firewall = ExecutionAuthorizationFirewall(lambda request: captured.append(request) or self._attestation(request))
        result = self._runtime(firewall.authorize).run(
            "publish", approval_handler=lambda spec, args: True)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertTrue(captured[0]["governance_approval_is_not_execution_authority"])
        self.assertTrue(captured[0]["dossier_closure_is_not_execution_authority"])


if __name__ == "__main__":
    unittest.main()
