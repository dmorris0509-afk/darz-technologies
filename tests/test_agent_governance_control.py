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

    def test_governance_verification_matches_policy_and_decision_events(self):
        self._register()
        report = self.engine.verify()
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["policy_record_count"], 1)

    def test_policy_table_tampering_is_detected(self):
        self._register()
        with self.registry.connect() as db:
            db.execute("UPDATE governance_policies SET policy_text='tampered' WHERE policy_id='AI-WORKFLOW-01'")
        with self.assertRaises(RuntimeError):
            self.engine.list_policies()

    def test_missing_policy_event_is_detected(self):
        self._register()
        with self.registry.connect() as db:
            db.execute("DELETE FROM events WHERE event_type='GOVERNANCE_POLICY_REGISTERED'")
        with self.assertRaises(RuntimeError):
            self.engine.list_policies()

    def test_multi_role_quorum_requires_every_required_role(self):
        self.engine.register_policy("AI-WORKFLOW-02", "AI workflow",
            ["Governance Officer", "Security Officer"], ["human approval"],
            self.digest, "operator", "Two independent role approvals are required.")
        digest = "c" * 64
        self.registry.append_event("AGENT_DECISION_ASSURANCE_ASSESSED", {"report_digest": digest})
        self.engine.record_decision("AI-WORKFLOW-02", 1, digest, "APPROVE",
            "Reviewer A", "Governance Officer", "Reviewed.")
        status = self.engine.assessment_status("AI-WORKFLOW-02", 1, digest)
        self.assertEqual(status["status"], "AWAITING_APPROVALS")
        self.assertFalse(status["approval_quorum_met"])
        self.engine.record_decision("AI-WORKFLOW-02", 1, digest, "APPROVE",
            "Reviewer B", "Security Officer", "Security reviewed.")
        status = self.engine.assessment_status("AI-WORKFLOW-02", 1, digest)
        self.assertEqual(status["status"], "APPROVED_BY_REQUIRED_ROLES")
        self.assertTrue(status["approval_quorum_met"])
        self.assertFalse(status["execution_authorized"])

    def test_duplicate_role_decision_is_rejected(self):
        self.engine.register_policy("AI-WORKFLOW-02", "AI workflow",
            ["Governance Officer", "Security Officer"], ["human approval"],
            self.digest, "operator", "Two role approvals.")
        digest = "d" * 64
        self.registry.append_event("AGENT_DECISION_ASSURANCE_ASSESSED", {"report_digest": digest})
        self.engine.record_decision("AI-WORKFLOW-02", 1, digest, "APPROVE",
            "Reviewer A", "Governance Officer", "Reviewed.")
        with self.assertRaises(ValueError):
            self.engine.record_decision("AI-WORKFLOW-02", 1, digest, "APPROVE",
                "Reviewer A2", "Governance Officer", "Duplicate role.")

    def test_escalation_state_overrides_incomplete_quorum(self):
        self.engine.register_policy("AI-WORKFLOW-02", "AI workflow",
            ["Governance Officer", "Security Officer"], ["human approval"],
            self.digest, "operator", "Escalation required when role requests it.")
        digest = "e" * 64
        self.registry.append_event("AGENT_DECISION_ASSURANCE_ASSESSED", {"report_digest": digest})
        self.engine.record_decision("AI-WORKFLOW-02", 1, digest, "ESCALATE",
            "Reviewer A", "Governance Officer", "Escalating for further review.")
        status = self.engine.assessment_status("AI-WORKFLOW-02", 1, digest)
        self.assertEqual(status["status"], "ESCALATED")
        self.assertFalse(status["execution_authorized"])

    def test_registry_integrity_failure_holds(self):
        with self.registry.connect() as db:
            db.execute("UPDATE events SET payload_json='{}' WHERE seq=1")
        with self.assertRaises(RuntimeError):
            self.engine.list_policies()


if __name__ == "__main__":
    unittest.main()
