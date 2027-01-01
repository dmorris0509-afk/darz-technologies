import unittest
from tempfile import TemporaryDirectory
from datetime import datetime, timedelta, timezone
from darztech.agent.governance_control import GovernanceControlPlane
from darztech.agent.governance_lifecycle import GovernanceLifecycleEngine
from darztech.agent.authority_registry import InstitutionalAuthorityRegistry
from darztech.store import Registry

class GovernanceLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.gov = GovernanceControlPlane(self.registry)
        self.life = GovernanceLifecycleEngine(self.registry)
        self.auth = InstitutionalAuthorityRegistry(self.registry)
        evidence = self.registry.register_evidence(b"Institutional governance charter", "charter.txt", "text/plain", "PRIVATE_LOCAL")
        self.digest = evidence["digest"]
        self.gov.register_policy("LIFE-POLICY-01", "Governance", ["Governance Officer"], ["review"], self.digest, "operator", "Policy for lifecycle tests.")
        self.assessment = "c" * 64
        self.registry.append_event("AGENT_DECISION_ASSURANCE_ASSESSED", {"report_digest": self.assessment})

    def tearDown(self):
        self.tmp.cleanup()

    def test_policy_suspend_blocks_new_decision_and_retire_is_append_only(self):
        self.life.policy_transition("LIFE-POLICY-01", 1, "SUSPEND", self.digest, "operator", "Review required")
        with self.assertRaisesRegex(RuntimeError, "lifecycle state"):
            self.gov.record_decision("LIFE-POLICY-01", 1, self.assessment, "APPROVE", "Reviewer", "Governance Officer", "Reviewed")
        self.life.policy_transition("LIFE-POLICY-01", 1, "REACTIVATE", self.digest, "operator", "Review completed")
        receipt = self.gov.record_decision("LIFE-POLICY-01", 1, self.assessment, "APPROVE", "Reviewer", "Governance Officer", "Reviewed")
        self.assertFalse(receipt["execution_authorized"])

    def test_policy_retirement_prevents_reactivation(self):
        self.life.policy_transition("LIFE-POLICY-01", 1, "RETIRE", self.digest, "operator", "Superseded")
        with self.assertRaises(ValueError):
            self.life.policy_transition("LIFE-POLICY-01", 1, "REACTIVATE", self.digest, "operator", "Try reopen")

    def test_succession_nomination_does_not_grant_authority(self):
        now = datetime.now(timezone.utc)
        authority = self.auth.declare("Current Holder", "Director", "workflow approval", self.digest,
            (now - timedelta(minutes=1)).isoformat(), (now + timedelta(days=3)).isoformat(), "operator")
        result = self.life.succession(authority["authority_id"], "Successor", "Director", self.digest, "operator", "Planned transition")
        details = __import__("json").loads(result["details_json"])
        self.assertFalse(details["authority_granted"])

    def test_revoked_parent_delegation_is_flagged(self):
        now = datetime.now(timezone.utc)
        start, end = (now - timedelta(minutes=1)).isoformat(), (now + timedelta(days=2)).isoformat()
        parent = self.auth.declare("Director", "Director", "workflow approval", self.digest, start, end, "operator")
        self.auth.declare("Delegate", "Officer", "workflow approval", self.digest, start, end, "operator", parent["authority_id"])
        self.auth.revoke(parent["authority_id"], "operator", "Role ended")
        report = self.life.assess()
        self.assertEqual(len(report["delegations_with_revoked_parent"]), 1)
        self.assertEqual(report["status"], "HOLD")

    def test_evidence_revalidation_is_recorded(self):
        self.life.evidence_review(self.digest, "operator", "REVALIDATED", "Source reviewed against current policy")
        report = self.life.assess()
        self.assertEqual(report["evidence_review_states"][self.digest], "REVALIDATED")
        self.assertTrue(report["evidence_review_references_registered"])

if __name__ == "__main__":
    unittest.main()
