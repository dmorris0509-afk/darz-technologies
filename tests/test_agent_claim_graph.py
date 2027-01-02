import unittest
from tempfile import TemporaryDirectory

from darztech.agent.claim_graph import ClaimGraphEngine
from darztech.agent.claim_intelligence import ClaimIntelligenceEngine
from darztech.store import Registry


class ClaimGraphTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.claims = ClaimIntelligenceEngine(self.registry)
        self.graph = ClaimGraphEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def _add(self, text, name):
        self.registry.register_evidence(text.encode(), name, "text/plain", "PRIVATE_LOCAL")
        self.claims.scan()

    def test_distinct_files_are_counted_but_not_called_independent(self):
        statement = "CLAIM [SUPPORTS]: authority is required before execution.\n"
        self._add(statement, "one.txt")
        self._add("Different context.\n" + statement, "two.txt")
        report = self.graph.assess()
        node = report["nodes"][0]
        self.assertEqual(node["assessment"], "MULTI_FILE_SUPPORT")
        self.assertEqual(node["supporting_file_count"], 2)
        self.assertEqual(report["source_independence"], "NOT_ESTABLISHED")

    def test_support_and_refute_are_contested(self):
        self._add("CLAIM [SUPPORTS]: the process requires approval.\n", "support.txt")
        self._add("CLAIM [REFUTES]: the process requires approval.\n", "refute.txt")
        node = self.graph.assess()["nodes"][0]
        self.assertEqual(node["assessment"], "CONTESTED")
        self.assertEqual(node["source_file_count"], 2)

    def test_review_status_and_exact_provenance_are_preserved(self):
        self._add("CLAIM [SUPPORTS]: review is required.\n", "review.txt")
        claim = self.claims.list()[0]
        self.claims.review(claim["claim_id"], "VERIFY_SOURCE_STATEMENT",
                           "operator", "Confirmed exact source text.")
        node = self.graph.assess()["nodes"][0]
        self.assertEqual(node["source_refs"][0]["review_status"], "SOURCE_STATEMENT_VERIFIED")
        self.assertEqual(node["source_refs"][0]["source_line"], 1)
        self.assertTrue(node["source_refs"][0]["passage_digest"])

    def test_integrity_failure_holds(self):
        self._add("CLAIM [SUPPORTS]: approval is required.\n", "integrity.txt")
        with self.registry.connect() as db:
            db.execute("UPDATE events SET payload_json='{}' WHERE seq=1")
        with self.assertRaises(RuntimeError):
            self.graph.assess()

    def test_empty_claim_store_is_valid_empty_graph(self):
        report = self.graph.assess()
        self.assertEqual(report["proposition_count"], 0)
        self.assertEqual(report["claim_count"], 0)


if __name__ == "__main__":
    unittest.main()
