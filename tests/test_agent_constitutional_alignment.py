import unittest
from tempfile import TemporaryDirectory

from darztech.agent.constitutional_alignment import ConstitutionalAlignmentEngine
from darztech.agent.constitutional_governance import ConstitutionalGovernanceEngine
from darztech.store import Registry


class ConstitutionalAlignmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.source = self.registry.register_evidence(b"Charter and policy source evidence.",
            "alignment-source.txt", "text/plain", "PRIVATE_LOCAL")["digest"]
        self.charter = ConstitutionalGovernanceEngine(self.registry)
        self.engine = ConstitutionalAlignmentEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def test_no_charter_fails_closed_without_mutation(self):
        result = self.engine.assess()
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("NO_MATCHING_CONSTITUTIONAL_CHARTER", result["issues"])
        self.assertFalse(result["execution_authorized"])

    def test_charter_with_missing_required_policy_reports_gap(self):
        self.charter.register("ALIGN-CHARTER", 1, "Alignment Charter", ["Evidence first"],
            ["AI workflow"], ["AI-POLICY-01"], self.source, "operator")
        result = self.engine.assess()
        self.assertEqual(result["status"], "EVIDENCE_GAPS")
        self.assertEqual(result["missing_required_policy_ids"], ["AI-POLICY-01"])
        self.assertEqual(result["roles_without_active_evidence_referenced_authority"], [])

    def test_unknown_charter_id_fails_closed(self):
        self.charter.register("ALIGN-CHARTER", 1, "Alignment Charter", ["Evidence first"],
            ["AI workflow"], [], self.source, "operator")
        self.assertEqual(self.engine.assess("OTHER-CHARTER")["status"], "HOLD")

    def test_assessment_does_not_authorize_execution(self):
        self.charter.register("ALIGN-CHARTER", 1, "Alignment Charter", ["Evidence first"],
            ["AI workflow"], [], self.source, "operator")
        result = self.engine.assess()
        self.assertFalse(result["execution_authorized"])
        self.assertTrue(result["human_review_required"])


if __name__ == "__main__":
    unittest.main()
