import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from darztech.agent.governance_evidence_package import GovernanceEvidencePackageGenerator
from darztech.agent.constitutional_governance import ConstitutionalGovernanceEngine
from darztech.agent.governance_control import GovernanceControlPlane
from darztech.store import Registry


class GovernanceEvidencePackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(Path(self.tmp.name) / "registry")
        self.registry.initialize(seed_demo=False)
        self.generator = GovernanceEvidencePackageGenerator(self.registry)
        self.output = Path(self.tmp.name) / "exports"

    def tearDown(self):
        self.tmp.cleanup()

    def test_creates_three_files_and_manifest_hashes_match(self):
        result = self.generator.generate(self.output, "TEST-PACKAGE-001")
        folder = Path(result["package_dir"])
        self.assertEqual(result["status"], "CREATED")
        self.assertEqual(set(p.name for p in folder.iterdir()), set(self.generator.FILES))
        manifest = json.loads((folder / "manifest.json").read_text())
        for name, item in manifest["files"].items():
            data = (folder / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), item["sha256"])
            self.assertEqual(len(data), item["size_bytes"])
        self.assertFalse(manifest["evidence_content_included"])
        self.assertFalse(manifest["execution_authorized"])
        self.assertTrue(result["package_digest"])

    def test_package_contains_governance_metadata_but_not_private_source_content(self):
        secret = b"PRIVATE_SOURCE_SENTINEL_DO_NOT_EXPORT"
        digest = self.registry.register_evidence(secret, "private.txt", "text/plain", "PRIVATE_LOCAL")["digest"]
        ConstitutionalGovernanceEngine(self.registry).register("PKG-CHARTER", 1,
            "Package Charter", ["Evidence before complexity"], ["AI workflow"], [], digest, "operator")
        GovernanceControlPlane(self.registry).register_policy("PKG-POLICY", "AI workflow",
            ["Reviewer"], ["human approval"], digest, "operator", "Review before use.")
        result = self.generator.generate(self.output, "TEST-PACKAGE-002")
        raw = (Path(result["package_dir"]) / "governance-evidence.json").read_bytes()
        self.assertNotIn(secret, raw)
        self.assertIn(digest.encode(), raw)
        payload = json.loads(raw)
        self.assertEqual(payload["ledger"]["counts"]["charters"], 1)
        self.assertEqual(payload["ledger"]["counts"]["policies"], 1)

    def test_existing_package_is_never_overwritten(self):
        self.generator.generate(self.output, "TEST-PACKAGE-003")
        with self.assertRaises(FileExistsError):
            self.generator.generate(self.output, "TEST-PACKAGE-003")

    def test_rejects_unsafe_package_id(self):
        with self.assertRaises(ValueError):
            self.generator.generate(self.output, "../escape")

    def test_rejects_export_inside_evidence_store(self):
        with self.assertRaises(ValueError):
            self.generator.generate(self.registry.evidence_dir / "exports", "TEST-PACKAGE-004")

    def test_invalid_limit_is_rejected(self):
        with self.assertRaises(ValueError):
            self.generator.generate(self.output, "TEST-PACKAGE-005", 0)


if __name__ == "__main__":
    unittest.main()
