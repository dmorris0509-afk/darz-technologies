import unittest
from tempfile import TemporaryDirectory
from datetime import datetime, timedelta, timezone
from darztech.agent.authority_registry import InstitutionalAuthorityRegistry
from darztech.store import Registry

class AuthorityRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = InstitutionalAuthorityRegistry(self.registry)
        evidence = self.registry.register_evidence(b"Authority charter source", "charter.txt", "text/plain", "PRIVATE_LOCAL")
        self.digest = evidence["digest"]
        now = datetime.now(timezone.utc)
        self.start = (now - timedelta(minutes=1)).isoformat()
        self.end = (now + timedelta(days=2)).isoformat()

    def tearDown(self):
        self.tmp.cleanup()

    def test_declare_and_assess_evidence_referenced_authority(self):
        record = self.engine.declare("A. Reviewer", "Governance Officer", "workflow approval", self.digest, self.start, self.end, "operator")
        self.assertEqual(record["authority_basis"], "OPERATOR_DECLARED_EVIDENCE_REFERENCED")
        self.assertFalse(record["identity_authenticated"])
        self.assertEqual(self.engine.assess()["currently_active_count"], 1)

    def test_unregistered_evidence_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.declare("A", "Officer", "approval", "a" * 64, self.start, self.end, "operator")

    def test_expiry_must_follow_start_and_include_timezone(self):
        with self.assertRaises(ValueError):
            self.engine.declare("A", "Officer", "approval", self.digest, self.end, self.start, "operator")
        with self.assertRaises(ValueError):
            self.engine.declare("A", "Officer", "approval", self.digest, "2027-01-01T00:00:00", self.end, "operator")

    def test_delegation_cannot_outlast_parent(self):
        parent = self.engine.declare("A", "Director", "workflow approval", self.digest, self.start, self.end, "operator")
        later = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat()
        with self.assertRaises(PermissionError):
            self.engine.declare("B", "Delegate", "workflow approval", self.digest, self.start, later, "operator", parent["authority_id"])

    def test_revocation_is_event_linked(self):
        record = self.engine.declare("A", "Officer", "approval", self.digest, self.start, self.end, "operator")
        result = self.engine.revoke(record["authority_id"], "operator", "Role ended")
        self.assertEqual(result["status"], "REVOKED")
        self.assertEqual(self.engine.list_records()[0]["status"], "REVOKED")
        with self.assertRaises(ValueError):
            self.engine.revoke(record["authority_id"], "operator", "Duplicate")

if __name__ == "__main__":
    unittest.main()
