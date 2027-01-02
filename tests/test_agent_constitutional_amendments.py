import unittest
from tempfile import TemporaryDirectory

from darztech.agent.constitutional_governance import ConstitutionalGovernanceEngine
from darztech.store import Registry


class ConstitutionalAmendmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = ConstitutionalGovernanceEngine(self.registry)
        source = self.registry.register_evidence(
            b"Charter source evidence for controlled amendments.",
            "charter-source.txt", "text/plain", "PRIVATE_LOCAL")
        self.digest = source["digest"]
        self.engine.register("DARZ-CONST", 1, "Foundational Charter",
            ["Evidence before complexity"], ["AI workflow"], [],
            self.digest, "founder")

    def tearDown(self):
        self.tmp.cleanup()

    def propose(self):
        return self.engine.propose_amendment("DARZ-CONST", 1, "Revised Charter",
            ["Evidence before complexity", "Human authority"],
            ["AI workflow", "data governance"], ["AI-POLICY-01"],
            self.digest, "proposer", "Add human authority and data governance requirements.")

    def test_proposal_is_pending_and_does_not_change_charter(self):
        proposal = self.propose()
        self.assertEqual(proposal["status"], "PENDING_HUMAN_REVIEW")
        self.assertEqual(self.engine.list_charters()[0]["version"], 1)
        self.assertEqual(self.engine.list_amendments()[0]["status"], "PENDING_HUMAN_REVIEW")
        self.assertEqual(self.engine.verify()["status"], "PASS")

    def test_human_approval_creates_new_immutable_version(self):
        proposal = self.propose()
        result = self.engine.review_amendment(proposal["proposal_id"], "APPROVE",
            "reviewer", "Reviewed the evidence and approve this amendment.")
        self.assertEqual(result["status"], "APPROVED_NEW_CHARTER_VERSION")
        self.assertEqual(result["resulting_version"], 2)
        self.assertFalse(result["execution_authorized"])
        versions = [x["version"] for x in self.engine.list_charters()]
        self.assertEqual(versions, [2, 1])
        self.assertEqual(self.engine.verify()["status"], "PASS")

    def test_rejection_does_not_create_new_charter_version(self):
        proposal = self.propose()
        result = self.engine.review_amendment(proposal["proposal_id"], "REJECT",
            "reviewer", "Evidence is insufficient.")
        self.assertEqual(result["status"], "REJECTED")
        self.assertIsNone(result["resulting_version"])
        self.assertEqual(len(self.engine.list_charters()), 1)
        self.assertEqual(self.engine.verify()["status"], "PASS")

    def test_stale_base_version_is_rejected(self):
        proposal = self.propose()
        self.engine.register("DARZ-CONST", 2, "Interim Charter",
            ["Evidence before complexity"], ["AI workflow"], [],
            self.digest, "founder")
        with self.assertRaisesRegex(ValueError, "base version"):
            self.engine.review_amendment(proposal["proposal_id"], "APPROVE",
                "reviewer", "Stale proposal must not be applied.")

    def test_proposal_cannot_be_reviewed_twice(self):
        proposal = self.propose()
        self.engine.review_amendment(proposal["proposal_id"], "REJECT",
            "reviewer", "Rejected.")
        with self.assertRaisesRegex(ValueError, "already reviewed"):
            self.engine.review_amendment(proposal["proposal_id"], "APPROVE",
                "reviewer2", "Attempted second decision.")

    def test_proposal_requires_current_base_and_registered_evidence(self):
        with self.assertRaisesRegex(ValueError, "base version"):
            self.engine.propose_amendment("DARZ-CONST", 2, "Stale",
                ["Principle"], ["AI workflow"], [], self.digest, "proposer", "Reason.")
        with self.assertRaisesRegex(ValueError, "registered evidence"):
            self.engine.propose_amendment("DARZ-CONST", 1, "Invalid source",
                ["Principle"], ["AI workflow"], [], "a" * 64, "proposer", "Reason.")

    def test_amendment_event_tampering_is_detected(self):
        proposal = self.propose()
        with self.registry.connect() as db:
            db.execute("UPDATE constitutional_amendments SET reason='Tampered' WHERE proposal_id=?",
                       (proposal["proposal_id"],))
        self.assertEqual(self.engine.verify()["status"], "HOLD")


if __name__ == "__main__":
    unittest.main()
