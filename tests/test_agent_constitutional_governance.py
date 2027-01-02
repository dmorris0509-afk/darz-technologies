import unittest
from tempfile import TemporaryDirectory

from darztech.agent.constitutional_governance import ConstitutionalGovernanceEngine
from darztech.agent.governance_control import GovernanceControlPlane
from darztech.store import Registry


class ConstitutionalGovernanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = ConstitutionalGovernanceEngine(self.registry)
        source = self.registry.register_evidence(
            b"Constitutional charter: human review, evidence before complexity.",
            "constitution.txt", "text/plain", "PRIVATE_LOCAL")
        self.digest = source["digest"]

    def tearDown(self):
        self.tmp.cleanup()

    def test_no_charter_holds(self):
        self.assertEqual(self.engine.assess()["status"], "HOLD")

    def test_register_and_assess_coverage(self):
        self.engine.register("DARZ-CONST", 1, "Foundational Charter",
            ["Evidence before complexity", "Human authority"],
            ["AI workflow", "data governance"], ["AI-WORKFLOW-01"],
            self.digest, "operator")
        report = self.engine.assess()
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["missing_required_policy_ids"], ["AI-WORKFLOW-01"])
        self.assertFalse(report["execution_authorized"])

    def test_registered_policy_satisfies_charter_coverage(self):
        GovernanceControlPlane(self.registry).register_policy(
            "AI-WORKFLOW-01", "AI workflow", ["Governance Officer"],
            ["human approval"], self.digest, "operator", "Human approval policy.")
        self.engine.register("DARZ-CONST", 1, "Foundational Charter",
            ["Evidence before complexity"], ["AI workflow"],
            ["AI-WORKFLOW-01"], self.digest, "operator")
        report = self.engine.assess()
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["missing_required_policy_ids"], [])

    def test_category_outside_charter_is_held(self):
        GovernanceControlPlane(self.registry).register_policy(
            "AI-WORKFLOW-01", "Unlisted category", ["Officer"],
            ["review"], self.digest, "operator", "Policy.")
        self.engine.register("DARZ-CONST", 1, "Foundational Charter",
            ["Human authority"], ["AI workflow"], [], self.digest, "operator")
        report = self.engine.assess()
        self.assertEqual(report["status"], "HOLD")
        self.assertIn("POLICY_CATEGORY_OUTSIDE_CHARTER", report["issues"])

    def test_charter_requires_registered_evidence_and_immutable_version(self):
        with self.assertRaises(ValueError):
            self.engine.register("DARZ-CONST", 1, "Charter", ["principle"],
                ["category"], [], "a" * 64, "operator")
        self.engine.register("DARZ-CONST", 1, "Charter", ["principle"],
            ["category"], [], self.digest, "operator")
        with self.assertRaises(ValueError):
            self.engine.register("DARZ-CONST", 1, "Changed", ["principle"],
                ["category"], [], self.digest, "operator")

    def test_charter_event_integrity_detects_mismatch(self):
        self.engine.register("DARZ-CONST", 1, "Charter", ["principle"],
            ["category"], [], self.digest, "operator")
        with self.registry.connect() as db:
            db.execute("UPDATE constitutional_charters SET title='Tampered'")
        self.assertEqual(self.engine.verify()["status"], "HOLD")


if __name__ == "__main__":
    unittest.main()
