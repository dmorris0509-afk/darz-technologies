import unittest
from tempfile import TemporaryDirectory

from darztech.agent.claim_intelligence import ClaimIntelligenceEngine
from darztech.store import Registry


class ClaimIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = ClaimIntelligenceEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def _claim(self):
        self.registry.register_evidence(
            b"Context.\nCLAIM [SUPPORTS]: authority is required before execution.\n",
            "policy.txt", "text/plain", "PRIVATE_LOCAL")
        result = self.engine.scan()
        self.assertEqual(result["claims_created"], 1)
        return result["claims"][0]

    def test_scan_creates_idempotent_claim_proposal_with_provenance(self):
        first = self._claim()
        second = self.engine.scan()
        self.assertEqual(second["claims_created"], 0)
        self.assertEqual(second["existing_claims"], 1)
        item = self.engine.list()[0]
        self.assertEqual(item["claim_id"], first["claim_id"])
        self.assertEqual(item["status"], "PROPOSED")
        self.assertEqual(item["source_line"], 2)

    def test_human_review_verifies_source_statement_not_truth(self):
        claim = self._claim()
        result = self.engine.review(claim["claim_id"], "VERIFY_SOURCE_STATEMENT",
                                    "operator", "Confirmed exact text against source.")
        self.assertEqual(result["status"], "SOURCE_STATEMENT_VERIFIED")
        self.assertIn("real-world truth is not established", result["meaning"])
        self.assertEqual(self.engine.list()[0]["status"], "SOURCE_STATEMENT_VERIFIED")

    def test_reject_does_not_promote_knowledge(self):
        claim = self._claim()
        result = self.engine.review(claim["claim_id"], "REJECT", "operator", "Insufficient support.")
        self.assertEqual(result["status"], "REJECTED")
        with self.registry.connect() as db:
            tables = db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            self.assertFalse(any(x["name"] == "agent_memory" for x in tables))

    def test_source_tampering_fails_closed(self):
        claim = self._claim()
        with self.registry.connect() as db:
            row = db.execute("SELECT relative_path FROM evidence WHERE digest=?",
                             (claim["source_digest"],)).fetchone()
        path = self.registry.evidence_dir / row["relative_path"]
        path.write_bytes(b"altered source")
        with self.assertRaises(RuntimeError):
            self.engine.review(claim["claim_id"], "VERIFY_SOURCE_STATEMENT",
                               "operator", "Attempt review.")

    def test_invalid_review_and_unknown_claim_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.review("missing", "PROMOTE", "operator", "note")
        with self.assertRaises(ValueError):
            self.engine.review("missing", "REJECT", "", "note")
        with self.assertRaises(ValueError):
            self.engine.list(501)


if __name__ == "__main__":
    unittest.main()
