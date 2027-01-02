import json
import threading
import unittest
from tempfile import TemporaryDirectory
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen

from darztech.store import Registry
from darztech.agent.dossier_review_workspace import DossierReviewWorkspace
from darztech.server import make_handler


class DossierReviewWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.registry.register_evidence(
            b"Institutional authority and provenance evidence for governance review.\n",
            "governance-record.txt", "text/plain", "INSTITUTIONAL_RECORD")
        self.workspace = DossierReviewWorkspace(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def _create(self):
        return self.workspace.create("Review institutional authority evidence", ["authority"], "GOVERNANCE_SUPPORT")

    def test_registers_dossier_and_lists_metadata_only(self):
        created = self._create()
        self.assertEqual(created["status"], "REGISTERED_FOR_HUMAN_REVIEW")
        listed = self.workspace.list()
        self.assertEqual(listed["status"], "PASS")
        self.assertEqual(len(listed["dossiers"]), 1)
        self.assertFalse(listed["source_content_exposed"])
        self.assertFalse(listed["execution_authorized"])

    def test_review_is_bound_to_exact_dossier_digest(self):
        created = self._create()
        result = self.workspace.record_review(created["dossier_id"], created["dossier_digest"],
            "REVIEWED_WITH_GAPS", "Local Reviewer", "Provenance and independent review remain open.")
        self.assertEqual(result["status"], "RECORDED")
        self.assertEqual(self.workspace.verify_reviews()["status"], "PASS")
        self.assertEqual(len(self.workspace.list()["reviews"]), 1)

    def test_rejects_wrong_digest_and_invalid_review(self):
        created = self._create()
        with self.assertRaises(ValueError):
            self.workspace.record_review(created["dossier_id"], "0" * 64, "REJECTED", "Reviewer", "Wrong digest")
        with self.assertRaises(ValueError):
            self.workspace.record_review(created["dossier_id"], created["dossier_digest"], "APPROVE_EXECUTION", "Reviewer", "No")

    def test_review_table_event_mismatch_is_detected(self):
        created = self._create()
        self.workspace.record_review(created["dossier_id"], created["dossier_digest"],
            "ESCALATED", "Reviewer", "Escalate for independent review.")
        with self.registry.connect() as db:
            db.execute("UPDATE institutional_dossier_reviews SET note='altered'")
        self.assertEqual(self.workspace.verify_reviews()["status"], "HOLD")

    def test_dossier_registration_event_mismatch_is_detected(self):
        self._create()
        with self.registry.connect() as db:
            db.execute("UPDATE institutional_evidence_dossiers SET status='ALTERED'")
        self.assertEqual(self.workspace.list()["status"], "HOLD")

    def test_local_api_creates_lists_and_reviews_dossier(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.registry))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            with urlopen(base + "/monitor.html") as response:
                page = response.read()
            self.assertIn(b"INSTITUTIONAL EVIDENCE DOSSIER", page)
            with urlopen(base + "/dossier-workspace.js") as response:
                self.assertIn(b"refreshDossierWorkspace", response.read())
            payload = json.dumps({"question": "Review institutional authority evidence",
                "required_topics": ["authority"], "profile_id": "GOVERNANCE_SUPPORT"}).encode()
            request = Request(base + "/api/governance/dossiers", data=payload,
                headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(request) as response:
                created = json.load(response)
            self.assertEqual(created["status"], "REGISTERED_FOR_HUMAN_REVIEW")
            with urlopen(base + "/api/governance/dossiers") as response:
                listed = json.load(response)
            self.assertEqual(len(listed["dossiers"]), 1)
            review = json.dumps({"dossier_id": created["dossier_id"],
                "dossier_digest": created["dossier_digest"], "decision": "ACCEPTED_FOR_REVIEW",
                "reviewer": "API Reviewer", "note": "Accepted for further institutional review only."}).encode()
            request = Request(base + "/api/governance/dossiers/reviews", data=review,
                headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(request) as response:
                recorded = json.load(response)
            self.assertEqual(recorded["status"], "RECORDED")
            self.assertFalse(recorded["execution_authorized"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
