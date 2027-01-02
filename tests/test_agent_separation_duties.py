import unittest
from tempfile import TemporaryDirectory
from darztech.agent.separation_duties import SeparationOfDutiesEngine
from darztech.agent.governance_control import GovernanceControlPlane
from darztech.store import Registry

class SeparationOfDutiesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.gov = GovernanceControlPlane(self.registry)
        self.engine = SeparationOfDutiesEngine(self.registry)
        evidence = self.registry.register_evidence(b"Conflict of interest policy and independent approval requirement", "coi.txt", "text/plain", "PRIVATE_LOCAL")
        self.digest = evidence["digest"]
        self.gov.register_policy("SOD-POLICY-01", "AI governance", ["Governance Officer", "Security Officer"], ["independent review"], self.digest, "operator", "Distinct people must approve each required role.")
        self.assessment = "a" * 64
        self.registry.append_event("AGENT_DECISION_ASSURANCE_ASSESSED", {"report_digest": self.assessment})

    def tearDown(self):
        self.tmp.cleanup()

    def test_conflict_declaration_requires_registered_evidence(self):
        with self.assertRaises(ValueError):
            self.engine.declare("Reviewer", "Vendor", "financial interest", "*", "b" * 64, "operator")

    def test_conflict_declaration_is_audited(self):
        record = self.engine.declare("Reviewer A", "Vendor X", "financial interest", "*", self.digest, "Reviewer A")
        self.assertEqual(record["status"], "DECLARED")
        self.assertFalse(record["independently_verified"])
        self.assertEqual(len(self.engine.list_declarations()), 1)

    def test_same_person_cannot_fill_two_approval_roles(self):
        self.gov.record_decision("SOD-POLICY-01", 1, self.assessment, "APPROVE", "Reviewer A", "Governance Officer", "Reviewed.")
        self.gov.record_decision("SOD-POLICY-01", 1, self.assessment, "APPROVE", "reviewer a", "Security Officer", "Reviewed.")
        report = self.engine.assess("SOD-POLICY-01", 1, self.assessment)
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(len(report["same_person_across_roles"]), 1)
        self.assertFalse(report["execution_authorized"])

    def test_declared_conflict_holds_approval_for_matching_person(self):
        self.engine.declare("Reviewer A", "Vendor X", "financial interest", "*", self.digest, "Reviewer A")
        self.gov.record_decision("SOD-POLICY-01", 1, self.assessment, "APPROVE", "Reviewer A", "Governance Officer", "Reviewed.")
        self.gov.record_decision("SOD-POLICY-01", 1, self.assessment, "APPROVE", "Reviewer B", "Security Officer", "Reviewed.")
        report = self.engine.assess("SOD-POLICY-01", 1, self.assessment)
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["declared_conflicts"][0]["related_party"], "Vendor X")

    def test_distinct_approvers_without_declared_conflicts_ready_for_review(self):
        self.gov.record_decision("SOD-POLICY-01", 1, self.assessment, "APPROVE", "Reviewer A", "Governance Officer", "Reviewed.")
        self.gov.record_decision("SOD-POLICY-01", 1, self.assessment, "APPROVE", "Reviewer B", "Security Officer", "Reviewed.")
        report = self.engine.assess("SOD-POLICY-01", 1, self.assessment)
        self.assertEqual(report["status"], "READY_FOR_INDEPENDENT_REVIEW")
        self.assertTrue(report["independent_review_required"])
        self.assertFalse(report["execution_authorized"])

if __name__ == "__main__":
    unittest.main()
