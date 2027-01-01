import unittest
from tempfile import TemporaryDirectory

from darztech.agent.governance_control import GovernanceControlPlane
from darztech.store import Registry


class GovernanceControlPlaneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = GovernanceControlPlane(self.registry)
        source = self.registry.register_evidence(
            b"Human approval and data security are required by policy.\n",
            "governance-policy.txt", "text/plain", "PRIVATE_LOCAL")
        self.digest = source["digest"]

    def tearDown(self):
        self.tmp.cleanup()

    def _register(self):
        return self.engine.register_policy(
            "AI-WORKFLOW-01", "AI workflow", ["Governance Officer"],
            ["human approval", "data security"], self.digest,
            "operator", "Human approval is required before workflow activation.")

    def test_register_and_list_policy(self):
        record = self._register()
        self.assertEqual(record["status"], "ACTIVE")
        policies = self.engine.list_policies()
        self.assertEqual(policies[0]["policy_id"], "AI-WORKFLOW-01")
        self.assertEqual(policies[0]["required_roles"], ["Governance Officer"])

    def test_policy_versions_are_immutable(self):
        self._register()
        with self.assertRaises(ValueError):
            self._register()

    def test_policy_requires_registered_source(self):
        with self.assertRaises(ValueError):
            self.engine.register_policy("POLICY-02", "AI", ["Officer"], ["security"],
                "a" * 64, "operator", "Policy text")

    def test_invalid_policy_inputs_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.register_policy("bad id", "AI", ["Officer"], ["security"],
                self.digest, "operator", "Policy text")
        with self.assertRaises(ValueError):
            self.engine.register_policy("POLICY-03", "AI", [], ["security"],
                self.digest, "operator", "Policy text")

    def test_human_decision_receipt_requires_policy_role(self):
        self._register()
        self.registry.append_event("AGENT_DECISION_ASSURANCE_ASSESSED", {"report_digest": "b" * 64})
        with self.assertRaises(PermissionError):
            self.engine.record_decision("AI-WORKFLOW-01", 1, "b" * 64,
                "APPROVE", "Reviewer", "Unauthorized Role", "Review complete.")

    def test_human_decision_is_recorded_but_never_authorizes_execution(self):
        self._register()
        self.registry.append_event("AGENT_DECISION_ASSURANCE_ASSESSED", {"report_digest": "b" * 64})
        receipt = self.engine.record_decision("AI-WORKFLOW-01", 1, "b" * 64,
            "APPROVE", "Reviewer", "Governance Officer", "Evidence reviewed.")
        self.assertEqual(receipt["decision"], "APPROVE")
        self.assertFalse(receipt["execution_authorized"])
        self.assertFalse(self.engine.list_decisions()[0]["execution_authorized"])

    def test_invalid_decision_digest_and_status_rejected(self):
        self._register()
        with self.assertRaises(ValueError):
            self.engine.record_decision("AI-WORKFLOW-01", 1, "not-a-digest",
                "APPROVE", "Reviewer", "Governance Officer", "Reviewed.")
        with self.assertRaises(ValueError):
            self.engine.record_decision("AI-WORKFLOW-01", 1, "b" * 64,
                "MAYBE", "Reviewer", "Governance Officer", "Reviewed.")

    def test_registry_integrity_failure_holds(self):
        with self.registry.connect() as db:
            db.execute("UPDATE events SET payload_json='{}' WHERE seq=1")
        with self.assertRaises(RuntimeError):
            self.engine.list_policies()


if __name__ == "__main__":
    unittest.main()
