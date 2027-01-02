import tempfile
import unittest

from darztech.agent import AgentRuntime, MemoryStore, ScriptedModel, ToolRegistry, ToolSpec
from darztech.store import Registry


class MemoryStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.registry = Registry(self.temp.name)
        self.memory = MemoryStore(self.registry)

    def tearDown(self):
        self.temp.cleanup()

    def test_remember_and_retrieve_persistently(self):
        saved = self.memory.remember("CIEMS workflow governance assessment", ["CIEMS", "governance"])
        reopened = MemoryStore(Registry(self.temp.name))
        hits = reopened.retrieve("CIEMS governance")
        self.assertEqual(hits[0]["memory_id"], saved["memory_id"])
        self.assertEqual(hits[0]["content_hash"], saved["content_hash"])
        self.assertEqual(self.registry.verify()["overall"], "PASS")

    def test_classification_filter_is_enforced(self):
        self.memory.remember("public demo workflow", classification="PUBLIC_DEMO")
        self.memory.remember("private client workflow", classification="PRIVATE_LOCAL")
        hits = self.memory.retrieve("workflow", classifications={"PUBLIC_DEMO"})
        self.assertEqual({item["classification"] for item in hits}, {"PUBLIC_DEMO"})

    def test_rejects_empty_and_oversized_memory(self):
        with self.assertRaises(ValueError):
            self.memory.remember("  ")
        with self.assertRaises(ValueError):
            self.memory.remember("x" * 20001)

    def test_rejects_unsupported_classification(self):
        with self.assertRaises(ValueError):
            self.memory.remember("test", classification="PUBLIC")


class AgentMemoryContextTests(unittest.TestCase):
    def test_runtime_injects_retrieved_memory_as_untrusted_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = Registry(tmp)
            memory = MemoryStore(registry)
            memory.remember("CIEMS uses evidence-first workflow governance.")
            model = ScriptedModel([{"content": "Context received.", "stop": True}])
            result = AgentRuntime(model, ToolRegistry(), registry, memory=memory).run(
                "Explain CIEMS workflow governance")
            self.assertEqual(result["status"], "COMPLETED")
            self.assertEqual(len(result["memory_hits"]), 1)
            self.assertEqual(registry.verify()["overall"], "PASS")


if __name__ == "__main__":
    unittest.main()
