import hashlib
import unittest
from datetime import datetime, timedelta, timezone

from darztech.agent.authorization_credentials import SignedAuthorizationCredentials
from darztech.agent.execution_firewall import ExecutionAuthorizationFirewall
from darztech.agent.runtime import AgentRuntime, ScriptedModel, ToolRegistry, ToolSpec
from darztech.store import Registry, canonical


class SignedAuthorizationCredentialTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.registry = Registry(self.temp.name)
        self.registry.initialize(seed_demo=False)
        self.key = b"K" * 32
        self.credentials = SignedAuthorizationCredentials(self.registry, {"test-issuer": self.key})
        self.tool = "publish"
        self.args = {"text": "approved payload"}
        self.digest = hashlib.sha256(canonical(self.args).encode("utf-8")).hexdigest()

    def tearDown(self):
        self.temp.cleanup()

    def _issue(self, **overrides):
        options = {
            "issuer_id": "test-issuer", "key": self.key, "tool": self.tool,
            "argument_digest": self.digest, "identity_authenticated": True,
            "authority_verified": True, "evidence_verified": True,
        }
        options.update(overrides)
        return self.credentials.issue(**options)

    def test_valid_credential_authorizes_exact_action_once(self):
        credential = self._issue()
        result = self.credentials.verify_and_consume(credential, self.tool, self.digest)
        self.assertEqual(result["status"], "AUTHORIZED_FOR_EXACT_ACTION")
        replay = self.credentials.verify_and_consume(credential, self.tool, self.digest)
        self.assertEqual(replay["reason"], "credential_replayed")
        self.assertEqual(self.registry.verify()["overall"], "PASS")

    def test_signature_tampering_is_rejected(self):
        credential = self._issue()
        credential["payload"]["decision"] = "REJECT"
        result = self.credentials.verify_and_consume(credential, self.tool, self.digest)
        self.assertEqual(result["reason"], "signature_invalid_or_issuer_untrusted")

    def test_untrusted_issuer_is_rejected(self):
        other = SignedAuthorizationCredentials(self.registry, {"different-issuer": b"Z" * 32})
        credential = self._issue()
        result = other.verify_and_consume(credential, self.tool, self.digest)
        self.assertEqual(result["reason"], "signature_invalid_or_issuer_untrusted")

    def test_wrong_tool_or_argument_digest_is_rejected(self):
        credential = self._issue()
        self.assertEqual(self.credentials.verify_and_consume(
            credential, "delete", self.digest)["reason"], "exact_action_mismatch")
        credential = self._issue()
        self.assertEqual(self.credentials.verify_and_consume(
            credential, self.tool, "0" * 64)["reason"], "exact_action_mismatch")

    def test_reject_decision_or_missing_claim_is_rejected(self):
        rejected = self._issue(decision="REJECT")
        self.assertEqual(self.credentials.verify_and_consume(
            rejected, self.tool, self.digest)["reason"], "required_authorization_claim_missing")
        unverified = self._issue(identity_authenticated=False)
        self.assertEqual(self.credentials.verify_and_consume(
            unverified, self.tool, self.digest)["reason"], "required_authorization_claim_missing")

    def test_expired_credential_is_rejected(self):
        credential = self._issue()
        payload = credential["payload"]
        old = datetime.now(timezone.utc) - timedelta(minutes=10)
        payload["issued_at"] = old.isoformat()
        payload["expires_at"] = (old + timedelta(seconds=60)).isoformat()
        credential["signature"] = self.credentials._signature(payload, self.key)
        result = self.credentials.verify_and_consume(credential, self.tool, self.digest)
        self.assertEqual(result["reason"], "credential_expired_or_time_invalid")

    def test_issuer_key_and_lifetime_are_constrained(self):
        with self.assertRaises(PermissionError):
            self.credentials.issue("test-issuer", b"X" * 32, self.tool, self.digest,
                                   identity_authenticated=True, authority_verified=True,
                                   evidence_verified=True)
        with self.assertRaises(ValueError):
            self._issue(ttl_seconds=301)
        with self.assertRaises(ValueError):
            SignedAuthorizationCredentials(self.registry, {"weak": b"short"})

    def test_runtime_requires_credential_and_separate_exact_action_approval(self):
        credential = self._issue()
        firewall = ExecutionAuthorizationFirewall(
            lambda request: self.credentials.verify_and_consume(
                credential, request["tool"], request["argument_digest"]))
        called = []
        tools = ToolRegistry()
        tools.register(ToolSpec(
            name=self.tool, description="publish", requires_approval=True,
            parameters={"type": "object", "properties": {"text": {"type": "string"}},
                        "required": ["text"], "additionalProperties": False},
            handler=lambda text: called.append(text) or {"ok": True}))
        model = ScriptedModel([
            {"tool_call": {"name": self.tool, "arguments": self.args}},
            {"content": "done", "stop": True},
        ])
        runtime = AgentRuntime(model, tools, execution_firewall=firewall.authorize)
        denied = runtime.run("publish")
        self.assertEqual(denied["status"], "HOLD")
        self.assertEqual(called, [])

        credential = self._issue()
        firewall = ExecutionAuthorizationFirewall(
            lambda request: self.credentials.verify_and_consume(
                credential, request["tool"], request["argument_digest"]))
        model = ScriptedModel([
            {"tool_call": {"name": self.tool, "arguments": self.args}},
            {"content": "done", "stop": True},
        ])
        runtime = AgentRuntime(model, tools, execution_firewall=firewall.authorize)
        allowed = runtime.run("publish", approval_handler=lambda spec, args: True)
        self.assertEqual(allowed["status"], "COMPLETED")
        self.assertEqual(called, ["approved payload"])

    def test_registry_integrity_hold_prevents_credential_consumption(self):
        credential = self._issue()
        self.registry.append_event("TEST_EVENT", {"value": "original"})
        with self.registry.connect() as db:
            db.execute("UPDATE events SET payload_json='{}' WHERE event_type='TEST_EVENT'")
        self.assertEqual(self.credentials.verify_and_consume(
            credential, self.tool, self.digest)["status"], "HOLD")


if __name__ == "__main__":
    unittest.main()
