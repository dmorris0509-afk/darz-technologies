import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from darztech.agent.governance_evidence_package import GovernanceEvidencePackageGenerator
from darztech.agent.governance_evidence_verifier import GovernanceEvidencePackageVerifier
from darztech.store import Registry


class GovernanceEvidencePackageVerifierTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.registry = Registry(self.root / "registry")
        self.registry.initialize(seed_demo=False)
        result = GovernanceEvidencePackageGenerator(self.registry).generate(
            self.root / "exports", "VERIFY-PACKAGE-001")
        self.package_dir = Path(result["package_dir"])
        self.verifier = GovernanceEvidencePackageVerifier()

    def tearDown(self):
        self.tmp.cleanup()

    def test_valid_package_passes(self):
        result = self.verifier.verify(self.package_dir)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["files_verified"], 2)
        self.assertFalse(result["execution_authorized"])
        self.assertEqual(result["package_id"], "VERIFY-PACKAGE-001")

    def test_tampered_readme_is_detected(self):
        path = self.package_dir / "README.md"
        path.write_text(path.read_text() + "\nTampered.\n")
        result = self.verifier.verify(self.package_dir)
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("FILE_DIGEST_MISMATCH", {x["code"] for x in result["issues"]})

    def test_tampered_ledger_is_detected(self):
        path = self.package_dir / "governance-evidence.json"
        data = json.loads(path.read_text())
        data["ledger"]["counts"]["charters"] = 99
        path.write_text(json.dumps(data))
        result = self.verifier.verify(self.package_dir)
        codes = {x["code"] for x in result["issues"]}
        self.assertIn("FILE_DIGEST_MISMATCH", codes)
        self.assertIn("LEDGER_DIGEST_MISMATCH", codes)

    def test_missing_file_is_detected(self):
        (self.package_dir / "README.md").unlink()
        result = self.verifier.verify(self.package_dir)
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("PACKAGE_FILES_MISSING", {x["code"] for x in result["issues"]})

    def test_unexpected_file_is_detected(self):
        (self.package_dir / "extra.txt").write_text("unexpected")
        result = self.verifier.verify(self.package_dir)
        self.assertIn("UNEXPECTED_PACKAGE_FILES", {x["code"] for x in result["issues"]})

    def test_invalid_directory_is_held(self):
        result = self.verifier.verify(self.root / "not-a-package")
        self.assertEqual(result["status"], "HOLD")
        self.assertIn("PACKAGE_DIRECTORY_INVALID", {x["code"] for x in result["issues"]})

    def test_symlinked_package_file_is_held(self):
        path = self.package_dir / "README.md"
        target = self.root / "outside.md"
        target.write_text("outside")
        path.unlink()
        path.symlink_to(target)
        result = self.verifier.verify(self.package_dir)
        self.assertIn("PACKAGE_FILE_INVALID", {x["code"] for x in result["issues"]})


if __name__ == "__main__":
    unittest.main()
