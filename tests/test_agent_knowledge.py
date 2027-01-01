import unittest
from tempfile import TemporaryDirectory

from darztech.agent.knowledge import KnowledgeEngine
from darztech.agent.memory import MemoryStore
from darztech.store import Registry


class KnowledgeEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = KnowledgeEngine(self.registry)
        self.run_refs = []
        for index in range(2):
            event = self.registry.append_event("AGENT_RUN_RECEIPT", {
                "run_id": f"run-{index}", "status": "COMPLETED"})
            self.run_refs.append(event["event_hash"])

    def tearDown(self):
        self.tmp.cleanup()

    def test_proposal_requires_existing_provenance_and_is_not_memory(self):
        proposal = self.engine.propose("Use evidence before promoting knowledge.",
                                       [self.run_refs[0]], ["governance"])
        self.assertEqual(proposal["status"], "PROPOSED")
        self.assertEqual(MemoryStore(self.registry).retrieve("evidence promoting knowledge"), [])
        self.assertEqual(self.engine.list()[0]["status"], "PROPOSED")

    def test_promotion_requires_two_distinct_completed_runs(self):
        proposal = self.engine.propose("A single source is insufficient.",
                                       [self.run_refs[0]])
        with self.assertRaises(ValueError):
            self.engine.review(proposal["knowledge_id"], "PROMOTE", "operator", "Reviewed")
        self.assertEqual(self.engine.list()[0]["status"], "PROPOSED")

    def test_promotion_writes_private_memory_after_review(self):
        proposal = self.engine.propose("Evidence-backed governance is required.",
                                       self.run_refs, ["governance"])
        result = self.engine.review(proposal["knowledge_id"], "PROMOTE",
                                    "operator", "Two independent completed runs reviewed.")
        self.assertEqual(result["status"], "PROMOTED")
        found = MemoryStore(self.registry).retrieve("evidence governance")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["classification"], "PRIVATE_LOCAL")
        self.assertEqual(self.engine.list()[0]["status"], "PROMOTED")

    def test_rejection_does_not_write_memory(self):
        proposal = self.engine.propose("Do not retain unsupported claim.",
                                       [self.run_refs[0]])
        result = self.engine.review(proposal["knowledge_id"], "REJECT",
                                    "operator", "Source support is inadequate.")
        self.assertEqual(result["status"], "REJECTED")
        self.assertEqual(MemoryStore(self.registry).retrieve("unsupported claim"), [])

    def test_invalid_refs_and_duplicate_refs_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.propose("bad", ["x" * 64])
        with self.assertRaises(ValueError):
            self.engine.propose("bad", [self.run_refs[0], self.run_refs[0]])

    def test_review_is_one_time_and_requires_identity_and_note(self):
        proposal = self.engine.propose("Review this claim.",
                                       [self.run_refs[0]])
        with self.assertRaises(ValueError):
            self.engine.review(proposal["knowledge_id"], "PROMOTE", "", "note")
        self.engine.review(proposal["knowledge_id"], "REJECT", "operator", "Rejected.")
        with self.assertRaises(ValueError):
            self.engine.review(proposal["knowledge_id"], "REJECT", "operator", "Again.")

    def test_proposal_bound_and_review_decision_validation(self):
        with self.assertRaises(ValueError):
            self.engine.propose("x" * 20001, [self.run_refs[0]])
        proposal = self.engine.propose("Bounded content.", [self.run_refs[0]])
        with self.assertRaises(ValueError):
            self.engine.review(proposal["knowledge_id"], "APPROVE", "operator", "note")


if __name__ == "__main__":
    unittest.main()
