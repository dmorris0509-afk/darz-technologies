import tempfile
import unittest
from pathlib import Path

from darztech.store import Registry
from darztech.agent.evidence_intake import EvidenceIntakeEngine


class EvidenceIntakeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.registry = Registry(self.root / "registry")
        self.registry.initialize(seed_demo=False)
        self.source = self.root / "charter-source.txt"
        self.source.write_text("Institutional authority must be explicit.\n", encoding="utf-8")
        self.engine = EvidenceIntakeEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def test_registers_exact_bytes_and_operator_declared_origin(self):
        result = self.engine.register_file(str(self.source), "INSTITUTIONAL_RECORD",
            "GOVERNING_BODY_PUBLICATION", "Approved governance manual",
            "Example Institution", "Operator A", "text/plain")
        self.assertEqual(result["status"], "REGISTERED_FOR_REVIEW")
        self.assertFalse(result["source_authenticity_verified"])
        self.assertFalse(result["source_authority_verified"])
        self.assertFalse(result["source_truth_verified"])
        self.assertEqual(result["evidence"]["size_bytes"], len(self.source.read_bytes()))
        self.assertEqual(self.engine.registry.verify()["overall"], "PASS")

    def test_rejects_missing_or_oversized_file(self):
        with self.assertRaises(FileNotFoundError):
            self.engine.register_file(str(self.root / "missing"), "PRIVATE_LOCAL",
                "LOCAL_FILE", "missing", "local", "Operator A")
        large = self.root / "large.bin"
        large.write_bytes(b"x" * 1_000_001)
        with self.assertRaises(ValueError):
            self.engine.register_file(str(large), "PRIVATE_LOCAL",
                "LOCAL_FILE", "large", "local", "Operator A")

    def test_rejects_symbolic_link(self):
        link = self.root / "linked-source.txt"
        link.symlink_to(self.source)
        with self.assertRaises(ValueError):
            self.engine.register_file(str(link), "PRIVATE_LOCAL",
                "LOCAL_FILE", "linked", "local", "Operator A")

    def test_rejects_unapproved_classification(self):
        with self.assertRaises(ValueError):
            self.engine.register_file(str(self.source), "CERTIFIED",
                "LOCAL_FILE", "source", "local", "Operator A")

    def test_source_origin_assessment_does_not_claim_independence(self):
        self.engine.register_file(str(self.source), "INSTITUTIONAL_RECORD",
            "GOVERNING_BODY_PUBLICATION", "Approved governance manual",
            "Example Institution", "Operator A", "text/plain")
        from darztech.agent.source_origin import SourceOriginEngine
        assessment = SourceOriginEngine(self.registry).assess()
        self.assertEqual(assessment["sources"][0]["independence_assessment"], "NOT_ESTABLISHED")


if __name__ == "__main__":
    unittest.main()
