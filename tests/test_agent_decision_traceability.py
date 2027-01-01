import unittest
from datetime import datetime, timedelta, timezone
from tempfile import TemporaryDirectory

from darztech.agent.authority_registry import InstitutionalAuthorityRegistry
from darztech.agent.constitutional_governance import ConstitutionalGovernanceEngine
from darztech.agent.decision_traceability import DecisionTraceabilityEngine
from darztech.agent.governance_control import GovernanceControlPlane
from darztech.store import Registry


class DecisionTraceabilityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.source = self.registry.register_evidence(b"Evidence for decision traceability.",
            "trace-source.txt", "text/plain", "PRIVATE_LOCAL")["digest"]
        self.policy_id = "TRACE-POLICY"
        self.assessment_digest = "a" * 64
        self.registry.append_event("AGENT_DECISION_ASSURANCE_ASSESSED", {
            "report_digest": self.assessment_digest, "status": "READY_FOR_HUMAN_REVIEW"})
        GovernanceControlPlane(self.registry).register_policy(self.policy_id, "AI workflow",
            ["Reviewer"], ["human approval"], self.source, "operator", "Human review policy.")
        self.receipt = GovernanceControlPlane(self.registry).record_decision(
            self.policy_id, 1, self.assessment_digest, "APPROVE", "Alex Reviewer", "Reviewer", "Reviewed.")
        self.engine = DecisionTraceabilityEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def register_charter(self):
        ConstitutionalGovernanceEngine(self.registry).register("TRACE-CHARTER", 1,
            "Trace Charter", ["Evidence before complexity"], ["AI workflow"],
            [self.policy_id], self.source, "operator")

    def register_authority(self):
        now = datetime.now(timezone.utc)
        InstitutionalAuthorityRegistry(self.registry).declare("Alex Reviewer", "Reviewer",
            "TRACE-POLICY approval", self.source, (now - timedelta(days=1)).isoformat(),
            (now + timedelta(days=30)).isoformat(), "operator")

    def test_missing_charter_and_authority_are_reported_as_gaps(self):
        result = self.engine.assess(self.receipt["receipt_id"])
        self.assertEqual(result["status"], "TRACE_GAPS")
        self.assertIn("NO_MATCHING_CHARTER_POLICY_LINK", result["issues"])
        self.assertIn("APPROVER_AUTHORITY_NOT_LINKED", result["issues"])
        self.assertFalse(result["execution_authorized"])

    def test_complete_metadata_links_are_traceable_for_human_review(self):
        self.register_charter()
        self.register_authority()
        result = self.engine.assess(self.receipt["receipt_id"])
        self.assertEqual(result["status"], "TRACEABLE_FOR_HUMAN_REVIEW")
        self.assertEqual(result["charter"]["charter_id"], "TRACE-CHARTER")
        self.assertEqual(result["policy"]["policy_id"], self.policy_id)
        self.assertEqual(len(result["authority_links"]), 1)
        self.assertIn(self.source, result["evidence_digests"])
        self.assertFalse(result["authority_identity_authenticated"])
        self.assertFalse(result["execution_authorized"])

    def test_unknown_receipt_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "receipt not found"):
            self.engine.assess("missing-receipt")

    def test_rejected_decision_never_gets_positive_trace_status(self):
        other_digest = "b" * 64
        self.registry.append_event("AGENT_DECISION_ASSURANCE_ASSESSED", {"report_digest": other_digest, "status": "READY_FOR_HUMAN_REVIEW"})
        rejected = GovernanceControlPlane(self.registry).record_decision(
            self.policy_id, 1, other_digest, "REJECT", "Morgan Reviewer",
            "Reviewer", "Not approved.")
        result = self.engine.assess(rejected["receipt_id"])
        self.assertEqual(result["status"], "TRACE_GAPS")
        self.assertIn("DECISION_NOT_APPROVAL", result["issues"])


if __name__ == "__main__":
    unittest.main()
