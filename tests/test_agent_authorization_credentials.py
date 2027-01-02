import hashlib
import tempfile
import unittest
from darztech.agent.authorization_credentials import SignedAuthorizationCredentials
from darztech.store import Registry, canonical


class SignedAuthorizationCredentialTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.registry = Registry(self.temp.name)
        self.registry.initialize(seed_demo=False)
        self.key = b"K" * 32
        self.credentials = SignedAuthorizationCredentials(self.registry, {"test-issuer": self.key})
        self.digest = hashlib.sha256(canonical({"text": "payload"}).encode()).hexdigest()

    def tearDown(self):
        self.temp.cleanup()

    def issue(self, **overrides):
        options = {
            "issuer_id": "test-issuer", "key": self.key, "tool": "publish",
            "argument_digest": self.digest, "identity_authenticated": False,
            "authority_verified": True, "evidence_verified": True,
            "enrollment_id": "IEN-TEST0001", "authority_id": "AUTH-TEST0001",
            "authority_evidence_digest": "a" * 64,
            "identity_receipt_id": "IAR-TEST0001", "identity_assertion_digest": "b" * 64,
        }
        options.update(overrides)
        return self.credentials.issue(**options)

    def test_signed_enrollment_bound_credential_fails_closed_without_identity_authentication(self):
        credential = self.issue()
        self.assertEqual(credential["payload"]["enrollment_id"], "IEN-TEST0001")
        result = self.credentials.verify_and_consume(credential, "publish", self.digest)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["reason"], "required_authorization_claim_missing")

    def test_signature_tampering_is_rejected(self):
        credential = self.issue()
        credential["payload"]["decision"] = "REJECT"
        result = self.credentials.verify_and_consume(credential, "publish", self.digest)
        self.assertEqual(result["reason"], "signature_invalid_or_issuer_untrusted")

    def test_untrusted_issuer_is_rejected(self):
        other = SignedAuthorizationCredentials(self.registry, {"different-issuer": b"Z" * 32})
        credential = self.issue()
        result = other.verify_and_consume(credential, "publish", self.digest)
        self.assertEqual(result["reason"], "signature_invalid_or_issuer_untrusted")

    def test_wrong_tool_or_argument_digest_is_rejected(self):
        credential = self.issue()
        self.assertEqual(self.credentials.verify_and_consume(
            credential, "delete", self.digest)["reason"], "exact_action_mismatch")
        credential = self.issue()
        self.assertEqual(self.credentials.verify_and_consume(
            credential, "publish", "0" * 64)["reason"], "exact_action_mismatch")

    def test_missing_enrollment_binding_is_rejected(self):
        with self.assertRaises(ValueError):
            self.issue(enrollment_id="", authority_id="AUTH-TEST0001")

    def test_issuer_key_and_lifetime_are_constrained(self):
        with self.assertRaises(PermissionError):
            self.credentials.issue("test-issuer", b"X" * 32, "publish", self.digest,
                identity_authenticated=False, authority_verified=True, evidence_verified=True,
                enrollment_id="IEN-TEST0001", authority_id="AUTH-TEST0001",
                authority_evidence_digest="a" * 64, identity_receipt_id="IAR-TEST0001",
                identity_assertion_digest="b" * 64)
        with self.assertRaises(ValueError):
            self.issue(ttl_seconds=301)
        with self.assertRaises(ValueError):
            SignedAuthorizationCredentials(self.registry, {"weak": b"short"})

    def test_registry_integrity_hold_prevents_credential_consumption(self):
        credential = self.issue()
        self.registry.append_event("TEST_EVENT", {"value": "original"})
        with self.registry.connect() as db:
            db.execute("UPDATE events SET payload_json='{}' WHERE event_type='TEST_EVENT'")
        self.assertEqual(self.credentials.verify_and_consume(
            credential, "publish", self.digest)["reason"], "registry_integrity_not_pass")


if __name__ == "__main__":
    unittest.main()
