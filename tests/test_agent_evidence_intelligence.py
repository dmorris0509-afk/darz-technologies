import unittest
from tempfile import TemporaryDirectory

from darztech.agent.evidence_intelligence import EvidenceIntelligenceEngine
from darztech.store import Registry


class EvidenceIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = EvidenceIntelligenceEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def test_extracts_exact_text_passage_with_digest_and_line(self):
        record = self.registry.register_evidence(
            b"Opening line.\nCLAIM [SUPPORTS]: authority is required.\n",
            "source.txt", "text/plain", "PRIVATE_LOCAL")
        report = self.engine.inspect(record["digest"])
        self.assertEqual(report["status"], "INSPECTED")
        claim = report["structured_claims"][0]
        self.assertEqual(claim["line"], 2)
        self.assertEqual(claim["stance"], "SUPPORTS")
        self.assertEqual(report["passages"][1]["text"], "CLAIM [SUPPORTS]: authority is required.")
        self.assertEqual(report["passages"][1]["source_digest"], record["digest"])

    def test_detects_only_explicit_opposing_structured_stances(self):
        self.registry.register_evidence(
            b"CLAIM [SUPPORTS]: the gate is mandatory.\n", "a.txt", "text/plain")
        self.registry.register_evidence(
            b"CLAIM [REFUTES]: The gate is mandatory!\n", "b.txt", "text/plain")
        report = self.engine.inspect()
        self.assertEqual(len(report["contradictions"]), 1)
        self.assertEqual(report["contradictions"][0]["method"], "EXPLICIT_STRUCTURED_STANCE_ONLY")

    def test_json_is_extracted_and_unsupported_media_is_reported(self):
        self.registry.register_evidence(b'{"alpha": 1}', "a.json", "application/json")
        self.registry.register_evidence(b"%PDF-sample", "a.pdf", "application/pdf")
        report = self.engine.inspect()
        methods = {x["original_name"]: x["extraction_method"] for x in report["sources"]}
        self.assertEqual(methods["a.json"], "PARSED_JSON_UTF8")
        self.assertEqual(methods["a.pdf"], "UNSUPPORTED_FORMAT")

    def test_registry_integrity_failure_fails_closed(self):
        self.registry.verify = lambda: {"overall": "FAIL"}
        with self.assertRaises(RuntimeError):
            self.engine.inspect()

    def test_bounds_and_missing_digest(self):
        with self.assertRaises(ValueError):
            self.engine.inspect(limit=501)
        report = self.engine.inspect("f" * 64)
        self.assertEqual(report["status"], "NO_REGISTERED_EVIDENCE")


if __name__ == "__main__":
    unittest.main()
