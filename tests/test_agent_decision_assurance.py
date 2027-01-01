import unittest
from tempfile import TemporaryDirectory

from darztech.agent.claim_intelligence import ClaimIntelligenceEngine
from darztech.agent.decision_assurance import DecisionAssuranceEngine
from darztech.agent.source_origin import SourceOriginEngine
from darztech.store import Registry


class DecisionAssuranceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = DecisionAssuranceEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def _source(self, body):
        item = self.registry.register_evidence(body.encode(), "decision-source.txt",
                                               "text/plain", "PRIVATE_LOCAL")
        return item

    def test_no_evidence_returns_evidence_gaps(self):
        report = self.engine.assess("Should the institution approve the workflow?")
        self.assertEqual(report["status"], "EVIDENCE_GAPS")
        self.assertIn("NO_RELEVANT_REGISTERED_PASSAGES", report["flags"])
        self.assertEqual(report["decision_authority"], "HUMAN_ONLY")

    def test_required_topic_gap_is_reported(self):
        self._source("The workflow has an approval process.")
        report = self.engine.assess("Should the workflow be approved?",
                                    ["approval process", "independent security audit"])
        self.assertEqual(report["status"], "EVIDENCE_GAPS")
        self.assertEqual(report["required_topics"][1]["status"], "GAP")

    def test_origin_undeclared_is_hold_even_when_relevant_evidence_exists(self):
        self._source("The institution workflow requires human approval.")
        report = self.engine.assess("Does the institution workflow require human approval?")
        self.assertEqual(report["status"], "HOLD")
        self.assertIn("RELEVANT_SOURCE_ORIGIN_UNDECLARED", report["flags"])

    def test_origin_declared_and_relevant_passages_are_ready_for_human_review(self):
        item = self._source("The institution workflow requires human approval.")
        SourceOriginEngine(self.registry).record(item["digest"], "POLICY",
                                                  "Internal policy", "Governance office", "operator")
        report = self.engine.assess("Does the institution workflow require human approval?")
        self.assertEqual(report["status"], "READY_FOR_HUMAN_REVIEW")
        self.assertEqual(report["provenance"]["relevant_sources_with_origin_declaration"], 1)

    def test_unreviewed_claim_causes_hold(self):
        item = self._source("CLAIM [SUPPORTS]: human approval is required for workflow execution.\n")
        ClaimIntelligenceEngine(self.registry).scan()
        SourceOriginEngine(self.registry).record(item["digest"], "POLICY",
                                                  "Internal policy", "Governance office", "operator")
        report = self.engine.assess("Is human approval required for workflow execution?")
        self.assertEqual(report["status"], "HOLD")
        self.assertIn("UNREVIEWED_SOURCE_CLAIMS_PRESENT", report["flags"])

    def test_contested_claims_are_flagged(self):
        a = self._source("CLAIM [SUPPORTS]: human approval is required.\n")
        b = self.registry.register_evidence(
            b"CLAIM [REFUTES]: human approval is required.\n", "counter-source.txt",
            "text/plain", "PRIVATE_LOCAL")
        claims = ClaimIntelligenceEngine(self.registry)
        claims.scan()
        for item in (a, b):
            SourceOriginEngine(self.registry).record(item["digest"], "POLICY",
                                                      "Declared policy", "Governance office", "operator")
        report = self.engine.assess("Is human approval required?")
        self.assertIn("CONTESTED_SOURCE_PROPOSITIONS_PRESENT", report["flags"])
        self.assertEqual(report["claim_review"]["contested_proposition_count"], 1)

    def test_invalid_topics_and_limits_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.assess("Decision?", [""])
        with self.assertRaises(ValueError):
            self.engine.assess("Decision?", [], 0)

    def test_registry_integrity_failure_holds(self):
        self._source("Human approval is required.")
        with self.registry.connect() as db:
            db.execute("UPDATE events SET payload_json='{}' WHERE seq=1")
        with self.assertRaises(RuntimeError):
            self.engine.assess("Is human approval required?")


if __name__ == "__main__":
    unittest.main()
