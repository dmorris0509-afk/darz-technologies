import unittest
from tempfile import TemporaryDirectory

from darztech.store import Registry
from darztech.agent.evidence_acceptance_matrix import EvidenceAcceptanceMatrix
from darztech.agent.governance_lifecycle import GovernanceLifecycleEngine
from darztech.agent.source_origin import SourceOriginEngine


class EvidenceAcceptanceMatrixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = EvidenceAcceptanceMatrix(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def _source(self, classification="INSTITUTIONAL_RECORD"):
        return self.registry.register_evidence(
            b"Test institutional evidence.\\n", "record.txt", "text/plain", classification)

    def test_profiles_are_explicit_and_readable(self):
        result = self.engine.profiles()
        self.assertEqual(set(result["profiles"]), {
            "CONTEXT_RESEARCH", "GOVERNANCE_SUPPORT", "HIGH_IMPACT_DECISION"})

    def test_context_profile_reports_gaps_without_granting_acceptance(self):
        self._source("PUBLIC_REFERENCE")
        result = self.engine.assess("CONTEXT_RESEARCH")
        item = result["sources"][0]
        self.assertEqual(item["screening_result"], "CRITERIA_GAPS")
        self.assertEqual(item["institutional_acceptance"], "NOT_GRANTED")
        self.assertEqual(item["evidence_sufficiency"], "NOT_ESTABLISHED")
        self.assertIn("REQUIRED_OPERATOR_REVIEW", item["gaps"])
        self.assertIn("EXTERNAL_SOURCE_AUTHENTICATION", item["gaps"])

    def test_governance_profile_requires_origin_review_and_authority_basis(self):
        source = self._source()
        item = self.engine.assess("GOVERNANCE_SUPPORT")["sources"][0]
        self.assertIn("ORIGIN_DECLARED_WHEN_REQUIRED", item["gaps"])
        self.assertIn("REQUIRED_OPERATOR_REVIEW", item["gaps"])
        self.assertIn("AUTHORITY_BASIS_DECLARED_WHEN_REQUIRED", item["gaps"])
        SourceOriginEngine(self.registry).record(
            source["digest"], "RECORD", "Declared record", "family-a", "operator")
        GovernanceLifecycleEngine(self.registry).evidence_review(
            source["digest"], "operator", "ACCEPT_AS_SUPPORTING_EVIDENCE",
            "Reviewed for test.", "Operator-declared basis.")
        item = self.engine.assess("GOVERNANCE_SUPPORT")["sources"][0]
        self.assertNotIn("ORIGIN_DECLARED_WHEN_REQUIRED", item["gaps"])
        self.assertNotIn("REQUIRED_OPERATOR_REVIEW", item["gaps"])
        self.assertNotIn("AUTHORITY_BASIS_DECLARED_WHEN_REQUIRED", item["gaps"])
        self.assertIn("INDEPENDENT_REVIEW", item["gaps"])
        self.assertEqual(item["institutional_acceptance"], "NOT_GRANTED")

    def test_high_impact_profile_always_requires_independent_review(self):
        self._source()
        item = self.engine.assess("HIGH_IMPACT_DECISION")["sources"][0]
        self.assertIn("INDEPENDENT_REVIEW", item["gaps"])
        self.assertIn("DECISION_SPECIFIC_SUFFICIENCY", item["gaps"])

    def test_disallowed_classification_is_gap(self):
        self._source("PRIVATE_LOCAL")
        item = self.engine.assess("GOVERNANCE_SUPPORT")["sources"][0]
        self.assertIn("CLASSIFICATION_PERMITTED", item["gaps"])

    def test_unknown_profile_and_invalid_limit_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.assess("MADE_UP")
        with self.assertRaises(ValueError):
            self.engine.assess("CONTEXT_RESEARCH", 0)


if __name__ == "__main__":
    unittest.main()
