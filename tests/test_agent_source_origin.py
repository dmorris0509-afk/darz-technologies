import unittest
from tempfile import TemporaryDirectory

from darztech.agent.source_origin import SourceOriginEngine
from darztech.store import Registry


class SourceOriginTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = SourceOriginEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def _evidence(self, body=b"source body", name="source.txt"):
        return self.registry.register_evidence(body, name, "text/plain", "PRIVATE_LOCAL")

    def test_origin_declaration_is_explicit_and_assessed(self):
        item = self._evidence()
        declared = self.engine.record(item["digest"], "REPORT", "Published report A",
                                      "Publisher A", "operator")
        report = self.engine.assess()
        self.assertEqual(declared["evidence_digest"], item["digest"])
        self.assertEqual(report["origin_declaration_count"], 1)
        self.assertEqual(report["undeclared_evidence_count"], 0)
        self.assertEqual(report["sources"][0]["origin_metadata_status"], "DECLARED")
        self.assertEqual(report["sources"][0]["independence_assessment"], "NOT_ESTABLISHED")

    def test_undeclared_source_is_not_inferred(self):
        self._evidence()
        report = self.engine.assess()
        self.assertEqual(report["undeclared_evidence_count"], 1)
        self.assertEqual(report["sources"][0]["declared_source_families"], [])

    def test_exact_duplicate_registration_is_detected_by_digest(self):
        self._evidence(b"same bytes", "first.txt")
        self._evidence(b"same bytes", "second.txt")
        report = self.engine.assess()
        self.assertEqual(len(report["duplicate_content_groups"]), 1)
        self.assertEqual(report["duplicate_content_groups"][0]["duplicate_type"], "EXACT_CONTENT_IDENTITY")

    def test_different_declared_families_do_not_prove_independence(self):
        item = self._evidence()
        self.engine.record(item["digest"], "REPORT", "Report A", "Family A", "operator")
        self.engine.record(item["digest"], "DATASET", "Dataset B", "Family B", "operator")
        report = self.engine.assess()
        self.assertEqual(report["declared_source_family_count"], 2)
        self.assertEqual(report["sources"][0]["independence_assessment"], "NOT_ESTABLISHED")

    def test_unknown_digest_and_invalid_metadata_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.record("0" * 64, "REPORT", "Unknown", "Family", "operator")
        item = self._evidence()
        with self.assertRaises(ValueError):
            self.engine.record(item["digest"], "", "Label", "Family", "operator")

    def test_origin_metadata_tampering_is_detected_against_event_receipt(self):
        item = self._evidence()
        self.engine.record(item["digest"], "REPORT", "Original label", "Family A", "operator")
        with self.registry.connect() as db:
            db.execute("UPDATE evidence_origins SET origin_label='altered'")
        with self.assertRaises(RuntimeError):
            self.engine.assess()

    def test_integrity_failure_holds(self):
        self._evidence()
        with self.registry.connect() as db:
            db.execute("UPDATE events SET payload_json='{}' WHERE seq=1")
        with self.assertRaises(RuntimeError):
            self.engine.assess()


if __name__ == "__main__":
    unittest.main()
