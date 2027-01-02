import unittest
from tempfile import TemporaryDirectory

from darztech.store import Registry
from darztech.agent.evidence_revalidation import EvidenceRevalidationWorkflow
from darztech.agent.governance_lifecycle import GovernanceLifecycleEngine


class EvidenceRevalidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.workflow = EvidenceRevalidationWorkflow(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def _dependent_source(self):
        source = self.registry.register_evidence(
            b"Evidence source for a dependent record.\n",
            "source.txt", "text/plain", "PUBLIC_REFERENCE")
        with self.registry.connect() as db:
            db.execute("""CREATE TABLE agent_claims (
                claim_id TEXT PRIMARY KEY, proposition TEXT, stance TEXT, source_digest TEXT,
                source_line INTEGER, passage_digest TEXT, status TEXT, created_at TEXT,
                reviewed_at TEXT, reviewer TEXT, review_note TEXT)""")
            db.execute("INSERT INTO agent_claims VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)",
                       ("claim-1", "A proposition", "SUPPORTS", source["digest"], 1,
                        "b" * 64, "PROPOSED", "2027-01-01T00:00:00+00:00"))
        GovernanceLifecycleEngine(self.registry).evidence_review(
            source["digest"], "operator", "SUPERSEDED", "Superseded for workflow test.")
        return source

    def test_opens_idempotent_case_and_records_human_disposition_only(self):
        self._dependent_source()
        opened = self.workflow.open_cases()
        self.assertEqual(opened["opened_count"], 1)
        case_id = opened["cases"][0]["case_id"]
        again = self.workflow.open_cases()
        self.assertEqual(again["opened_count"], 0)

        first = self.workflow.review(case_id, "REASSESSMENT_REQUIRED", "reviewer-a", "Further assessment needed.")
        self.assertEqual(first["status"], "OPEN")
        second = self.workflow.review(case_id, "ESCALATED", "reviewer-b", "Escalated for governance review.")
        self.assertEqual(second["status"], "ESCALATED")
        third = self.workflow.review(case_id, "REVIEWED_NO_CHANGE", "reviewer-c", "Reviewed; no dependent change made.")
        self.assertEqual(third["status"], "CLOSED")
        self.assertFalse(third["dependent_record_mutated"])
        self.assertFalse(third["source_record_mutated"])
        cases = self.workflow.list_cases()
        self.assertEqual(cases[0]["status"], "CLOSED")
        self.assertEqual(cases[0]["latest_review"]["decision"], "REVIEWED_NO_CHANGE")
        with self.registry.connect() as db:
            claim = db.execute("SELECT status FROM agent_claims WHERE claim_id='claim-1'").fetchone()
        self.assertEqual(claim["status"], "PROPOSED")

    def test_stale_case_requires_queue_refresh_before_review(self):
        source = self._dependent_source()
        case = self.workflow.open_cases()["cases"][0]
        GovernanceLifecycleEngine(self.registry).evidence_review(
            source["digest"], "operator", "REVALIDATED", "Newer lifecycle assessment recorded.")
        with self.assertRaisesRegex(RuntimeError, "stale"):
            self.workflow.review(case["case_id"], "REVIEWED_NO_CHANGE", "reviewer", "Attempt stale review.")

    def test_invalid_decision_and_unknown_case_rejected(self):
        with self.assertRaises(ValueError):
            self.workflow.review("missing", "APPROVE", "reviewer", "note")
        with self.assertRaises(ValueError):
            self.workflow.review("missing", "REVIEWED_NO_CHANGE", "reviewer", "note")

    def test_integrity_detects_case_table_tampering(self):
        self._dependent_source()
        case = self.workflow.open_cases()["cases"][0]
        with self.registry.connect() as db:
            db.execute("UPDATE evidence_impact_cases SET dependent_status='ALTERED' WHERE case_id=?",
                       (case["case_id"],))
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            self.workflow.list_cases()


if __name__ == "__main__":
    unittest.main()
