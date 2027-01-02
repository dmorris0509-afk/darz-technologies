import unittest
import json
import threading
from http.server import ThreadingHTTPServer
from urllib.request import urlopen
from tempfile import TemporaryDirectory

from darztech.store import Registry
from darztech.agent.governance_evidence_package import GovernanceEvidencePackageGenerator
from darztech.agent.governance_review_workspace import GovernanceReviewWorkspace
from darztech.agent.governance_review_intelligence import GovernanceReviewIntelligence
from darztech.server import make_handler


class GovernanceReviewIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.workspace = GovernanceReviewWorkspace(self.registry)
        self.engine = GovernanceReviewIntelligence(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def add_package(self, package_id):
        return GovernanceEvidencePackageGenerator(self.registry).generate(package_id=package_id)

    def test_empty_workspace_is_unpopulated(self):
        result = self.engine.assess()
        self.assertEqual(result["status"], "UNPOPULATED")
        self.assertEqual(result["review_count"], 0)
        self.assertFalse(result["execution_authorized"])

    def test_packages_without_reviews_are_insufficient_observations(self):
        self.add_package("REVIEW-INTEL-001")
        result = self.engine.assess()
        self.assertEqual(result["status"], "INSUFFICIENT_OBSERVATIONS")
        self.assertEqual(result["packages_unreviewed"], ["REVIEW-INTEL-001"])

    def test_counts_review_outcomes_and_unreviewed_packages(self):
        self.add_package("REVIEW-INTEL-001")
        self.add_package("REVIEW-INTEL-002")
        self.workspace.record_review("REVIEW-INTEL-001", "REVIEWED_WITH_GAPS", "Reviewer A", "Follow-up remains.")
        self.workspace.record_review("REVIEW-INTEL-001", "ESCALATED", "Reviewer B", "Escalate to governance.")
        result = self.engine.assess()
        self.assertEqual(result["status"], "OBSERVATIONS_AVAILABLE")
        self.assertEqual(result["review_decision_counts"], {"ESCALATED": 1, "REVIEWED_WITH_GAPS": 1})
        self.assertEqual(result["packages_reviewed_with_gaps"], 1)
        self.assertEqual(result["escalated_reviews"], 1)
        self.assertEqual(result["packages_unreviewed"], ["REVIEW-INTEL-002"])

    def test_review_integrity_hold_is_reported(self):
        self.add_package("REVIEW-INTEL-001")
        self.workspace.record_review("REVIEW-INTEL-001", "REJECTED", "Reviewer", "Review rejected.")
        with self.registry.connect() as db:
            db.execute("UPDATE governance_package_reviews SET note='tampered'")
        result = self.engine.assess()
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("REVIEW_LEDGER_INTEGRITY_NOT_PASS", result["integrity_issues"])

    def test_report_digest_is_deterministic_for_unchanged_state(self):
        self.add_package("REVIEW-INTEL-001")
        first = self.engine.assess()
        second = self.engine.assess()
        self.assertEqual(first["report_digest"], second["report_digest"])

    def test_read_only_api_exposes_review_intelligence_metadata(self):
        self.add_package("REVIEW-INTEL-001")
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.registry))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"http://127.0.0.1:{server.server_port}/api/governance/review-intelligence") as response:
                result = json.load(response)
            self.assertEqual(result["status"], "INSUFFICIENT_OBSERVATIONS")
            self.assertFalse(result["source_content_exposed"])
            self.assertFalse(result["execution_authorized"])
        finally:
            server.shutdown()
            server.server_close()

    def test_report_discloses_interpretation_limits(self):
        self.add_package("REVIEW-INTEL-001")
        self.workspace.record_review("REVIEW-INTEL-001", "ACCEPTED_FOR_REVIEW", "Reviewer", "Proceed to further review.")
        result = self.engine.assess()
        self.assertEqual(result["accepted_for_further_review"], 1)
        self.assertTrue(any("not final institutional approval" in x for x in result["interpretation_limits"]))
        self.assertFalse(result["source_content_exposed"])


if __name__ == "__main__":
    unittest.main()
