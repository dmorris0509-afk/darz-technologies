import unittest
from tempfile import TemporaryDirectory

from darztech.store import Registry
from darztech.agent.institutional_evidence_dossier import InstitutionalEvidenceDossier


class InstitutionalEvidenceDossierTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = InstitutionalEvidenceDossier(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def test_empty_registry_produces_gaps_not_approval(self):
        report = self.engine.build("Should this policy be adopted?", ["authority evidence"], "GOVERNANCE_SUPPORT")
        self.assertEqual(report["status"], "EVIDENCE_GAPS")
        self.assertEqual(report["source_count"], 0)
        self.assertEqual(report["institutional_acceptance"], "NOT_GRANTED")
        self.assertFalse(report["execution_authorized"])

    def test_registered_source_is_indexed_by_exact_digest(self):
        source = self.registry.register_evidence(
            b"Authority evidence for institutional policy review.\n",
            "policy-record.txt", "text/plain", "INSTITUTIONAL_RECORD")
        report = self.engine.build("Review institutional policy authority evidence", ["authority evidence"],
                                   "GOVERNANCE_SUPPORT")
        self.assertEqual(report["source_count"], 1)
        self.assertEqual(report["source_digests"], [source["digest"]])
        self.assertIn("EVIDENCE_ACCEPTANCE_CRITERIA_GAPS", report["issues"])
        self.assertEqual(report["institutional_acceptance"], "NOT_GRANTED")

    def test_invalid_inputs_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.build("", [], "CONTEXT_RESEARCH")
        with self.assertRaises(ValueError):
            self.engine.build("Decision question", [""], "CONTEXT_RESEARCH")
        with self.assertRaises(ValueError):
            self.engine.build("Decision question", [], "CONTEXT_RESEARCH", 0)


if __name__ == "__main__":
    unittest.main()
