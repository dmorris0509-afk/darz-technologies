import json
import threading
import unittest
from tempfile import TemporaryDirectory
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen

from darztech.store import Registry
from darztech.agent.dossier_review_workspace import DossierReviewWorkspace
from darztech.agent.governance_control import GovernanceControlPlane
from darztech.agent.decision_traceability import DecisionTraceabilityEngine
from darztech.server import make_handler


class DossierReviewWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.source_digest = self.registry.register_evidence(
            b"Institutional authority and provenance evidence for governance review.\n",
            "governance-record.txt", "text/plain", "INSTITUTIONAL_RECORD")["digest"]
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

    def _record_governance_decision(self):
        governance = GovernanceControlPlane(self.registry)
        source_digest = self.source_digest
        governance.register_policy("DOSSIER-LINK-POLICY", "AI workflow", ["Reviewer"],
            ["authority"], source_digest, "Policy Author", "Human decision required.")
        assessment_digest = "a" * 64
        self.registry.append_event("AGENT_DECISION_ASSURANCE_ASSESSED", {
            "report_digest": assessment_digest, "status": "READY_FOR_HUMAN_REVIEW"})
        return governance.record_decision("DOSSIER-LINK-POLICY", 1, assessment_digest,
            "APPROVE", "Human Approver", "Reviewer", "Human decision recorded.")

    def test_links_dossier_to_exact_human_decision_and_trace(self):
        created = self._create()
        self.workspace.record_review(created["dossier_id"], created["dossier_digest"],
            "ACCEPTED_FOR_REVIEW", "Dossier Reviewer", "Accepted for further institutional review.")
        receipt = self._record_governance_decision()
        linked = self.workspace.link_decision(created["dossier_id"], created["dossier_digest"],
            receipt["receipt_id"], "Link Operator", "Connect dossier and recorded decision.")
        self.assertEqual(linked["status"], "LINKED_FOR_TRACEABILITY")
        listed = self.workspace.list()
        self.assertEqual(len(listed["decision_links"]), 1)
        trace = DecisionTraceabilityEngine(self.registry).assess(receipt["receipt_id"])
        self.assertEqual(len(trace["institutional_dossier_context"]["links"]), 1)
        self.assertEqual(trace["institutional_dossier_context"]["dossiers"][0]["dossier_id"], created["dossier_id"])
        self.assertFalse(trace["execution_authorized"])

    def test_decision_link_requires_human_review_and_exact_receipt(self):
        created = self._create()
        receipt = self._record_governance_decision()
        with self.assertRaises(ValueError):
            self.workspace.link_decision(created["dossier_id"], created["dossier_digest"],
                receipt["receipt_id"], "Operator", "No prior dossier review.")
        self.workspace.record_review(created["dossier_id"], created["dossier_digest"],
            "REVIEWED_WITH_GAPS", "Reviewer", "Reviewed with gaps.")
        with self.assertRaises(ValueError):
            self.workspace.link_decision(created["dossier_id"], created["dossier_digest"],
                "missing-receipt", "Operator", "Receipt must exist.")

    def test_accountability_audit_classifies_open_and_unlinked_cases(self):
        self._create()
        audit = self.workspace.audit()
        self.assertEqual(audit["status"], "PASS")
        self.assertEqual(audit["case_counts"]["OPEN_REVIEW"], 1)
        self.assertEqual(audit["case_counts"]["CLOSED_BY_HUMAN_RECEIPT"], 0)
        self.assertTrue(audit["audit_is_read_only"])
        self.assertFalse(audit["execution_authorized"])
        receipt = self._record_governance_decision()
        audit = self.workspace.audit()
        self.assertEqual(audit["unlinked_decision_count"], 1)
        self.assertEqual(audit["unlinked_decision_receipts"][0]["receipt_id"], receipt["receipt_id"])

    def test_case_closure_requires_review_link_and_final_receipt(self):
        created = self._create()
        receipt = self._record_governance_decision()
        with self.assertRaises(ValueError):
            self.workspace.close_case(created["dossier_id"], created["dossier_digest"],
                receipt["receipt_id"], "Closer", "Missing review and link.")
        self.workspace.record_review(created["dossier_id"], created["dossier_digest"],
            "ACCEPTED_FOR_REVIEW", "Dossier Reviewer", "Review complete for decision linkage.")
        self.workspace.link_decision(created["dossier_id"], created["dossier_digest"],
            receipt["receipt_id"], "Link Operator", "Link exact human decision.")
        closed = self.workspace.close_case(created["dossier_id"], created["dossier_digest"],
            receipt["receipt_id"], "Closing Operator", "Human confirms this case is complete.")
        self.assertEqual(closed["status"], "CLOSED_BY_HUMAN_RECEIPT")
        audit = self.workspace.audit()
        self.assertEqual(audit["case_counts"]["CLOSED_BY_HUMAN_RECEIPT"], 1)
        self.assertEqual(audit["closure_count"], 1)
        self.assertEqual(self.workspace.verify_reviews()["status"], "PASS")
        self.assertFalse(closed["execution_authorized"])
        with self.assertRaises(ValueError):
            self.workspace.close_case(created["dossier_id"], created["dossier_digest"],
                receipt["receipt_id"], "Another Operator", "Duplicate closure.")

    def test_case_closure_event_tampering_holds_integrity(self):
        created = self._create()
        self.workspace.record_review(created["dossier_id"], created["dossier_digest"],
            "ACCEPTED_FOR_REVIEW", "Reviewer", "Review complete.")
        receipt = self._record_governance_decision()
        self.workspace.link_decision(created["dossier_id"], created["dossier_digest"],
            receipt["receipt_id"], "Link Operator", "Link receipt.")
        self.workspace.close_case(created["dossier_id"], created["dossier_digest"],
            receipt["receipt_id"], "Closer", "Close after human review.")
        with self.registry.connect() as db:
            db.execute("UPDATE institutional_dossier_closures SET rationale='altered'")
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
            decision = self._record_governance_decision()
            linkage = json.dumps({"dossier_id": created["dossier_id"],
                "dossier_digest": created["dossier_digest"],
                "decision_receipt_id": decision["receipt_id"],
                "linked_by": "API Link Operator", "note": "Connect exact receipt to dossier."}).encode()
            request = Request(base + "/api/governance/dossiers/decision-links", data=linkage,
                headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(request) as response:
                linked = json.load(response)
            self.assertEqual(linked["status"], "LINKED_FOR_TRACEABILITY")
            with urlopen(base + "/api/governance/dossiers") as response:
                self.assertEqual(len(json.load(response)["decision_links"]), 1)
            closure = json.dumps({"dossier_id": created["dossier_id"],
                "dossier_digest": created["dossier_digest"],
                "decision_receipt_id": decision["receipt_id"],
                "closed_by": "API Closure Operator",
                "rationale": "Human confirms review and final decision are complete."}).encode()
            request = Request(base + "/api/governance/dossiers/closures", data=closure,
                headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(request) as response:
                closed = json.load(response)
            self.assertEqual(closed["status"], "CLOSED_BY_HUMAN_RECEIPT")
            with urlopen(base + "/api/governance/dossiers") as response:
                final_listing = json.load(response)
            self.assertEqual(len(final_listing["closures"]), 1)
            self.assertEqual(final_listing["accountability_audit"]["case_counts"]["CLOSED_BY_HUMAN_RECEIPT"], 1)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
