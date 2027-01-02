import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from darztech.store import Registry
from darztech.agent.governance_operating_system import GovernanceOperatingSystem
from darztech.server import make_handler


class GovernanceOperatingSystemTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = GovernanceOperatingSystem(self.registry)
        self.source = self.registry.register_evidence(
            b"Evidence supports human review, separation of duties, and data protection.",
            "governance-operating-source.txt", "text/plain", "PRIVATE_LOCAL")
        self.digest = self.source["digest"]

    def tearDown(self):
        self.tmp.cleanup()

    def charter_draft(self):
        return self.engine.draft_charter("DARZ-CHARTER", "Foundational Charter",
            ["Evidence before complexity", "Human authority"], ["AI workflow", "data governance"],
            ["AI-POLICY-01"], self.digest, "Author A")

    def policy_draft(self):
        return self.engine.draft_policy("AI-POLICY-01", "AI workflow", ["Governance Officer"],
            ["human approval", "data security"], self.digest, "Author A",
            "Human approval and data security are required before workflow activation.")

    def test_draft_is_pending_and_does_not_register_charter(self):
        draft = self.charter_draft()
        self.assertEqual(draft["status"], "PENDING_HUMAN_REVIEW")
        self.assertFalse(draft["registration_performed"])
        self.assertEqual(self.engine.assess()["counts"]["charters"], 0)

    def test_approval_by_independent_reviewer_registers_immutable_charter(self):
        draft = self.charter_draft()
        receipt = self.engine.review(draft["draft_id"], "APPROVE", "Reviewer B", "Reviewed source and charter draft.")
        self.assertTrue(receipt["registration_performed"])
        self.assertFalse(receipt["execution_authorized"])
        self.assertEqual(receipt["registered_id"], "DARZ-CHARTER")
        self.assertEqual(receipt["registered_version"], 1)

    def test_policy_approval_registers_policy(self):
        draft = self.policy_draft()
        receipt = self.engine.review(draft["draft_id"], "APPROVE", "Reviewer B", "Policy reviewed.")
        self.assertEqual(receipt["registered_id"], "AI-POLICY-01")
        self.assertEqual(receipt["registered_version"], 1)

    def test_author_cannot_review_own_draft(self):
        draft = self.charter_draft()
        with self.assertRaises(PermissionError):
            self.engine.review(draft["draft_id"], "APPROVE", "author a", "Self review.")

    def test_rejection_does_not_register(self):
        draft = self.charter_draft()
        receipt = self.engine.review(draft["draft_id"], "REJECT", "Reviewer B", "Insufficient support.")
        self.assertFalse(receipt["registration_performed"])
        self.assertEqual(self.engine.assess()["counts"]["charters"], 0)
        self.assertEqual(self.engine.assess()["counts"]["rejected_drafts"], 1)

    def test_duplicate_review_is_rejected(self):
        draft = self.charter_draft()
        self.engine.review(draft["draft_id"], "REJECT", "Reviewer B", "Reject.")
        with self.assertRaises(ValueError):
            self.engine.review(draft["draft_id"], "APPROVE", "Reviewer C", "Try again.")

    def test_unregistered_evidence_is_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.draft_charter("DARZ-CHARTER", "Charter", ["Principle"],
                ["AI"], [], "a" * 64, "Author A")

    def test_draft_payload_tampering_is_detected(self):
        draft = self.charter_draft()
        with self.registry.connect() as db:
            db.execute("UPDATE governance_operating_drafts SET payload_json='{}' WHERE draft_id=?", (draft["draft_id"],))
        self.assertEqual(self.engine.verify()["status"], "HOLD")

    def test_approved_draft_registration_content_is_cross_verified(self):
        draft = self.charter_draft()
        receipt = self.engine.review(draft["draft_id"], "APPROVE", "Reviewer B", "Reviewed.")
        self.assertEqual(self.engine.verify()["status"], "PASS")
        with self.registry.connect() as db:
            db.execute("UPDATE constitutional_charters SET title='Tampered title' WHERE charter_id=? AND version=?",
                (receipt["registered_id"], receipt["registered_version"]))
        self.assertTrue(any(x.startswith("APPROVAL_REGISTRATION_CONTENT_MISMATCH:")
            for x in self.engine.verify()["issues"]))

    def test_rejected_draft_cannot_claim_registration(self):
        draft = self.charter_draft()
        self.engine.review(draft["draft_id"], "REJECT", "Reviewer B", "Insufficient support.")
        with self.registry.connect() as db:
            db.execute("UPDATE governance_operating_reviews SET registered_id='DARZ-CHARTER', registered_version=1 WHERE draft_id=?",
                (draft["draft_id"],))
        self.assertTrue(any(x.startswith("REJECTED_DRAFT_HAS_REGISTRATION_REFERENCE:")
            for x in self.engine.verify()["issues"]))

    def test_review_ledger_event_mismatch_is_detected(self):
        draft = self.charter_draft()
        self.engine.review(draft["draft_id"], "REJECT", "Reviewer B", "Reject.")
        with self.registry.connect() as db:
            db.execute("UPDATE governance_operating_reviews SET note='tampered' WHERE draft_id=?", (draft["draft_id"],))
        self.assertEqual(self.engine.verify()["status"], "HOLD")

    def test_read_only_api_does_not_expose_draft_content(self):
        self.policy_draft()
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.registry))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"http://127.0.0.1:{server.server_port}/api/governance/operating-system") as response:
                result = json.load(response)
            self.assertEqual(result["status"], "PASS")
            self.assertFalse(result["draft_content_exposed"])
            self.assertNotIn("payload", result["drafts"][0])
        finally:
            server.shutdown()
            server.server_close()

    def test_charter_foundation_maps_exact_passages_without_registering(self):
        report = self.engine.assess_charter_foundation(
            "Foundational Charter",
            ["Human review", "Independent budget oversight"],
            [self.digest])
        self.assertEqual(report["status"], "FOUNDATION_GAPS")
        self.assertEqual(report["mapped_principle_count"], 1)
        self.assertEqual(report["unmapped_principles"], ["Independent budget oversight"])
        self.assertTrue(report["principle_assessments"][0]["supporting_passages"])
        self.assertEqual(report["principle_assessments"][0]["supporting_passages"][0]["match_method"],
            "LEXICAL_OVERLAP_ONLY")
        self.assertTrue(report["source_warnings"])
        self.assertFalse(report["draft_created"])
        self.assertFalse(report["registration_performed"])
        self.assertEqual(self.engine.assess()["counts"]["charters"], 0)

    def test_charter_foundation_requires_registered_unique_digests(self):
        with self.assertRaises(ValueError):
            self.engine.assess_charter_foundation("Charter", ["Human authority"], ["f" * 64])
        with self.assertRaises(ValueError):
            self.engine.assess_charter_foundation("Charter", ["Human authority"],
                [self.digest, self.digest])

    def test_assessment_digest_is_deterministic_and_read_only(self):
        self.charter_draft()
        before = len(self.registry.events())
        first = self.engine.assess()
        second = self.engine.assess()
        self.assertEqual(first["report_digest"], second["report_digest"])
        self.assertEqual(before, len(self.registry.events()))
        self.assertFalse(first["execution_authorized"])


if __name__ == "__main__":
    unittest.main()
