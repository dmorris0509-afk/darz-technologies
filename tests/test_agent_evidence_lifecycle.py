import unittest
from datetime import datetime, timedelta, timezone
from tempfile import TemporaryDirectory

from darztech.agent.evidence_lifecycle import EvidenceLifecycleEngine
from darztech.agent.source_origin import SourceOriginEngine
from darztech.store import Registry


class EvidenceLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = EvidenceLifecycleEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def _evidence(self):
        return self.registry.register_evidence(b"lifecycle source", "lifecycle.txt",
                                               "text/plain", "PRIVATE_LOCAL")

    def test_empty_lifecycle_assessment_is_valid(self):
        report = self.engine.assess()
        self.assertEqual(report["status"], "ASSESSED")
        self.assertEqual(report["evidence"]["registered_count"], 0)
        self.assertEqual(report["claims"]["recorded_count"], 0)
        self.assertEqual(report["knowledge"]["recorded_count"], 0)

    def test_reports_undeclared_origin_and_current_evidence(self):
        self._evidence()
        report = self.engine.assess()
        source = report["evidence"]["sources"][0]
        self.assertEqual(source["origin_status"], "UNDECLARED")
        self.assertEqual(source["freshness"], "WITHIN_REVIEW_WINDOW")
        self.assertEqual(report["evidence"]["origin_undeclared_count"], 1)

    def test_reports_old_registration_as_review_candidate_only(self):
        item = self._evidence()
        old = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
        with self.registry.connect() as db:
            db.execute("UPDATE evidence SET stored_at=? WHERE digest=?", (old, item["digest"]))
        report = self.engine.assess(stale_after_days=90)
        source = report["evidence"]["sources"][0]
        self.assertEqual(source["freshness"], "STALE_REVIEW_CANDIDATE")
        self.assertEqual(report["governance"]["automatic_stale_actions"], 0)

    def test_origin_declaration_is_included_and_verified(self):
        item = self._evidence()
        SourceOriginEngine(self.registry).record(item["digest"], "REPORT",
                                                  "Publisher report", "Publisher A", "operator")
        report = self.engine.assess()
        self.assertEqual(report["evidence"]["origin_declared_count"], 1)
        self.assertTrue(report["governance"]["origin_declarations_event_verified"])

    def test_origin_table_tampering_holds(self):
        item = self._evidence()
        SourceOriginEngine(self.registry).record(item["digest"], "REPORT",
                                                  "Publisher report", "Publisher A", "operator")
        with self.registry.connect() as db:
            db.execute("UPDATE evidence_origins SET source_family='Changed'")
        with self.assertRaises(RuntimeError):
            self.engine.assess()

    def test_invalid_stale_threshold_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.assess(0)
        with self.assertRaises(ValueError):
            self.engine.assess(3651)

    def test_registry_integrity_failure_holds(self):
        self._evidence()
        with self.registry.connect() as db:
            db.execute("UPDATE events SET payload_json='{}' WHERE seq=1")
        with self.assertRaises(RuntimeError):
            self.engine.assess()


if __name__ == "__main__":
    unittest.main()
