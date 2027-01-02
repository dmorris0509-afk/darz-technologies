import unittest
from tempfile import TemporaryDirectory

from darztech.agent.research import ResearchDiscoveryEngine
from darztech.store import Registry


class ResearchDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = ResearchDiscoveryEngine(self.registry)
        self.source = self.registry.append_event("AGENT_RUN_RECEIPT", {
            "run_id": "research-fixture-001", "status": "COMPLETED",
            "topic": "local governance evidence and approval controls"})

    def tearDown(self):
        self.tmp.cleanup()

    def test_local_keyword_match_returns_provenance_not_claim(self):
        report = self.engine.discover("governance approval controls")
        self.assertEqual(report["status"], "LOCAL_RECORDS_FOUND")
        self.assertTrue(any(x.get("event_hash") == self.source["event_hash"]
                            for x in report["matches"]))
        self.assertIn("keyword match is not proof", " ".join(report["limitations"]))
        self.assertEqual(report["safety"]["automatic_memory_writes"], 0)

    def test_no_match_is_reported_as_gap_not_answer(self):
        report = self.engine.discover("quantum entanglement telescope")
        self.assertEqual(report["status"], "NO_LOCAL_EVIDENCE_FOUND")
        self.assertIn("primary-source evidence", report["next_research_question"])

    def test_promoted_memory_is_searchable_but_proposal_is_not(self):
        second = self.registry.append_event("AGENT_RUN_RECEIPT", {
            "run_id": "research-fixture-002", "status": "COMPLETED"})
        proposal = self.engine.knowledge.propose("Verified governance evidence is retained.",
                                                  [self.source["event_hash"], second["event_hash"]], ["governance"])
        before = self.engine.discover("governance evidence retained")
        self.assertFalse(any(x["source_type"] == "LOCAL_MEMORY" for x in before["matches"]))
        self.engine.knowledge.review(proposal["knowledge_id"], "PROMOTE",
                                     "operator", "Reviewed two independent runs.")
        self.registry.append_event("AGENT_RUN_RECEIPT", {
            "run_id": "research-fixture-003", "status": "COMPLETED"})
        report = self.engine.discover("governance evidence retained")
        self.assertEqual(report["status"], "LOCAL_RECORDS_FOUND")
        self.assertTrue(any(x["source_type"] == "LOCAL_MEMORY" for x in report["matches"]))

    def test_bounds_and_empty_query(self):
        with self.assertRaises(ValueError):
            self.engine.discover("")
        with self.assertRaises(ValueError):
            self.engine.discover("governance", 0)
        with self.assertRaises(ValueError):
            self.engine.discover("governance", 26)

    def test_registry_integrity_failure_fails_closed(self):
        self.registry.verify = lambda: {"overall": "FAIL"}
        with self.assertRaises(RuntimeError):
            self.engine.discover("governance approval")


if __name__ == "__main__":
    unittest.main()
