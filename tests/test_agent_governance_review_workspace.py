import json
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from darztech.store import Registry
from darztech.agent.governance_evidence_package import GovernanceEvidencePackageGenerator
from darztech.agent.governance_review_workspace import GovernanceReviewWorkspace
from darztech.server import make_handler


class GovernanceReviewWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.workspace = GovernanceReviewWorkspace(self.registry)
        result = GovernanceEvidencePackageGenerator(self.registry).generate(
            package_id="REVIEW-WORKSPACE-001")
        self.package_dir = Path(result["package_dir"])

    def tearDown(self):
        self.tmp.cleanup()

    def test_lists_verified_package_without_source_content(self):
        result = self.workspace.list_packages()
        self.assertEqual(result["packages"][0]["verification_status"], "PASS")
        self.assertFalse(result["source_content_exposed"])
        self.assertFalse(result["execution_authorized"])

    def test_records_human_review_and_verifies_hash_link(self):
        result = self.workspace.record_review("REVIEW-WORKSPACE-001", "REVIEWED_WITH_GAPS",
            "Local Reviewer", "Two evidence gaps remain for follow-up.")
        self.assertEqual(result["status"], "RECORDED")
        self.assertFalse(result["execution_authorized"])
        check = self.workspace.verify_reviews()
        self.assertEqual(check["status"], "PASS")
        self.assertEqual(check["review_count"], 1)

    def test_rejects_review_of_tampered_package(self):
        (self.package_dir / "README.md").write_text("tampered")
        with self.assertRaises(RuntimeError):
            self.workspace.record_review("REVIEW-WORKSPACE-001", "REJECTED", "Reviewer", "Tampered.")

    def test_rejects_invalid_decision_and_blank_note(self):
        with self.assertRaises(ValueError):
            self.workspace.record_review("REVIEW-WORKSPACE-001", "APPROVE_EXECUTION", "Reviewer", "No.")
        with self.assertRaises(ValueError):
            self.workspace.record_review("REVIEW-WORKSPACE-001", "REJECTED", "Reviewer", " ")

    def test_rejects_package_symlink_alias(self):
        alias = self.registry.home / "governance-packages" / "REVIEW-WORKSPACE-ALIAS"
        alias.symlink_to(self.package_dir, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.workspace.record_review("REVIEW-WORKSPACE-ALIAS", "REJECTED", "Reviewer", "Alias blocked.")

    def test_review_table_event_mismatch_is_detected(self):
        self.workspace.record_review("REVIEW-WORKSPACE-001", "ESCALATED", "Reviewer", "Escalate.")
        with self.registry.connect() as db:
            db.execute("UPDATE governance_package_reviews SET note='altered'")
        self.assertEqual(self.workspace.verify_reviews()["status"], "HOLD")

    def test_local_api_lists_and_records_review(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.registry))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            with urlopen(base + "/monitor.html") as response:
                page = response.read()
            self.assertIn(b"GOVERNANCE REVIEW WORKSPACE", page)
            with urlopen(base + "/review-workspace.js") as response:
                self.assertIn(b"refreshGovernanceReviews", response.read())
            with urlopen(base + "/review-workspace.css") as response:
                self.assertIn(b"review-form", response.read())
            with urlopen(base + "/api/governance/reviews") as response:
                data = json.load(response)
            self.assertEqual(data["packages"][0]["verification_status"], "PASS")
            payload = json.dumps({"package_id": "REVIEW-WORKSPACE-001", "decision": "ACCEPTED_FOR_REVIEW",
                "reviewer": "API Reviewer", "note": "Accepted for further review only."}).encode()
            request = Request(base + "/api/governance/reviews", data=payload,
                headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(request) as response:
                result = json.load(response)
            self.assertEqual(result["status"], "RECORDED")
            self.assertFalse(result["execution_authorized"])
            with urlopen(base + "/api/governance/reviews") as response:
                self.assertEqual(len(json.load(response)["reviews"]), 1)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
