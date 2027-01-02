import unittest
from tempfile import TemporaryDirectory

from darztech.store import Registry
from darztech.agent.evidence_trust_boundary import EvidenceTrustBoundaryEngine
from darztech.agent.governance_lifecycle import GovernanceLifecycleEngine
from darztech.agent.source_origin import SourceOriginEngine


class EvidenceTrustBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = EvidenceTrustBoundaryEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def _source(self, classification="PUBLIC_REFERENCE"):
        return self.registry.register_evidence(
            b"Evidence source text.\n", "source.txt", "text/plain", classification)

    def test_unreviewed_source_never_becomes_admissible_or_sufficient(self):
        source = self._source()
        report = self.engine.assess()
        item = next(x for x in report["sources"] if x["source_digest"] == source["digest"])
        self.assertEqual(item["byte_integrity"], "PASS_AT_ASSESSMENT")
        self.assertEqual(item["origin_status"], "UNDECLARED")
        self.assertEqual(item["institutional_admissibility"], "NOT_ESTABLISHED")
        self.assertEqual(item["evidence_sufficiency"], "NOT_ESTABLISHED")
        self.assertFalse(item["source_identity_authenticated"])
        self.assertIn("NO_HUMAN_REVIEW_RECEIPT", item["warnings"])

    def test_context_review_is_not_supporting_evidence(self):
        source = self._source()
        GovernanceLifecycleEngine(self.registry).evidence_review(
            source["digest"], "operator", "ACCEPT_FOR_CONTEXT", "Context only.")
        item = self.engine.assess()["sources"][0]
        self.assertEqual(item["institutional_admissibility"], "CONTEXT_ONLY")
        self.assertEqual(item["review_status"], "ACCEPTED_FOR_CONTEXT_ONLY")

    def test_supporting_acceptance_is_reported_as_operator_claim_not_authenticated_authority(self):
        source = self._source("INSTITUTIONAL_RECORD")
        GovernanceLifecycleEngine(self.registry).evidence_review(
            source["digest"], "operator", "ACCEPT_AS_SUPPORTING_EVIDENCE",
            "Operator reviewed source.", "Operator says delegated authority applies.")
        SourceOriginEngine(self.registry).record(
            source["digest"], "DOCUMENT", "Declared record", "declared-family", "operator")
        item = self.engine.assess()["sources"][0]
        self.assertEqual(item["institutional_admissibility"], "OPERATOR_ACCEPTED_SUPPORTING_EVIDENCE")
        self.assertTrue(item["operator_authority_basis_present"])
        self.assertFalse(item["source_identity_authenticated"])
        self.assertEqual(item["evidence_sufficiency"], "NOT_ESTABLISHED")

    def test_rejected_source_is_not_admissible(self):
        source = self._source()
        GovernanceLifecycleEngine(self.registry).evidence_review(
            source["digest"], "operator", "REJECT", "Rejected in human review.")
        item = self.engine.assess()["sources"][0]
        self.assertEqual(item["institutional_admissibility"], "NOT_ADMISSIBLE_PENDING_REVIEW")

    def test_unsupported_format_does_not_claim_byte_revalidation(self):
        source = self.registry.register_evidence(
            b"opaque-binary-content", "source.bin", "application/octet-stream", "PRIVATE_LOCAL")
        item = self.engine.assess()["sources"][0]
        self.assertEqual(item["source_digest"], source["digest"])
        self.assertEqual(item["byte_integrity"], "NOT_RECHECKED_BY_TEXT_EXTRACTOR")

    def test_invalid_limit_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.assess(0)


if __name__ == "__main__":
    unittest.main()
