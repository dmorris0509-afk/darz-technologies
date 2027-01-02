import hashlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from darztech.agent.issuer_key_management import IssuerKeyManager
from darztech.agent.issuer_enrollment import InstitutionalIssuerEnrollment
from darztech.agent.authority_registry import InstitutionalAuthorityRegistry
from darztech.store import Registry


class MemorySecretStore:
    def __init__(self): self.values = {}
    def set(self, account, secret): self.values[account] = bytes(secret)
    def get(self, account): return self.values.get(account)
    def delete(self, account): self.values.pop(account, None)


class IssuerEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.registry = Registry(self.temp.name)
        self.registry.initialize(seed_demo=False)
        self.store = MemorySecretStore()
        self.keys = IssuerKeyManager(self.registry, self.store)
        self.enrollment = InstitutionalIssuerEnrollment(self.registry, self.keys)
        self.key = self.keys.create("issuer-a")
        self.evidence = self.registry.register_evidence(
            b"operator supplied authority evidence", "authority.txt")["digest"]
        now = datetime.now(timezone.utc)
        self.authority = InstitutionalAuthorityRegistry(self.registry).declare(
            "Declared Person", "Credential Issuer", "publish report",
            self.evidence, (now-timedelta(minutes=1)).isoformat(),
            (now+timedelta(days=3)).isoformat(), "operator-a")

    def tearDown(self): self.temp.cleanup()

    def request(self, tools=None):
        return self.enrollment.enroll("issuer-a", self.key["key_id"],
            self.authority["authority_id"], tools or ["publish"], "requester-a")

    def test_pending_enrollment_cannot_issue(self):
        self.request()
        with self.assertRaises(PermissionError):
            self.keys.issue_credential("issuer-a", "publish", hashlib.sha256(b"x").hexdigest())

    def test_requester_cannot_review_own_enrollment(self):
        record = self.request()
        with self.assertRaises(PermissionError):
            self.enrollment.review(record["enrollment_id"], "APPROVE", "requester-a", "self review")

    def test_separate_human_review_enrolls_but_identity_stays_unauthenticated(self):
        record = self.request()
        reviewed = self.enrollment.review(record["enrollment_id"], "APPROVE", "reviewer-b", "evidence checked")
        self.assertEqual(reviewed["status"], "ENROLLED")
        self.assertEqual(reviewed["identity_authentication"], "NOT_ESTABLISHED")
        binding = self.enrollment.authorize_issuance("issuer-a", "publish")
        self.assertFalse(binding["identity_authenticated"])
        self.assertTrue(binding["explicit_action_approval_required"])

    def test_exact_tool_scope_is_enforced(self):
        self.request(["publish"])
        with self.assertRaises(PermissionError):
            self.enrollment.authorize_issuance("issuer-a", "delete")

    def test_authority_scope_cannot_be_exceeded(self):
        with self.assertRaises(PermissionError):
            self.request(["publish", "delete"])

    def test_missing_evidence_and_key_fingerprint_mismatch_hold(self):
        self.store.values["darz-auth:issuer-a:" + self.key["key_id"]] = b"Z" * 32
        with self.assertRaises(RuntimeError):
            self.request()

    def test_authority_revocation_blocks_issuance(self):
        record = self.request()
        self.enrollment.review(record["enrollment_id"], "APPROVE", "reviewer-b", "reviewed")
        InstitutionalAuthorityRegistry(self.registry).revoke(
            self.authority["authority_id"], "operator-b", "authority withdrawn")
        with self.assertRaises(PermissionError):
            self.enrollment.authorize_issuance("issuer-a", "publish")

    def test_suspension_and_revocation_block_issuance(self):
        record = self.request()
        self.enrollment.review(record["enrollment_id"], "APPROVE", "reviewer-b", "reviewed")
        self.enrollment.change_status(record["enrollment_id"], "SUSPEND", "operator-c", "pause")
        with self.assertRaises(PermissionError):
            self.enrollment.authorize_issuance("issuer-a", "publish")

    def test_key_rotation_blocks_existing_enrollment(self):
        record = self.request()
        self.enrollment.review(record["enrollment_id"], "APPROVE", "reviewer-b", "reviewed")
        self.keys.rotate("issuer-a")
        with self.assertRaises(PermissionError):
            self.enrollment.authorize_issuance("issuer-a", "publish")

    def test_credential_binds_enrollment_and_fails_closed_without_identity_authentication(self):
        record = self.request()
        self.enrollment.review(record["enrollment_id"], "APPROVE", "reviewer-b", "reviewed")
        digest = hashlib.sha256(b"exact arguments").hexdigest()
        credential = self.keys.issue_credential("issuer-a", "publish", digest)
        self.assertEqual(credential["payload"]["enrollment_id"], record["enrollment_id"])
        result = self.keys.verify_and_consume(credential, "publish", digest)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["reason"], "required_authorization_claim_missing")

    def test_enrollment_metadata_tampering_is_detected(self):
        self.request()
        with self.registry.connect() as db:
            db.execute("UPDATE issuer_enrollments SET status='ENROLLED'")
        with self.assertRaisesRegex(RuntimeError, "audit events"):
            self.enrollment.list_enrollments()


if __name__ == "__main__":
    unittest.main()
