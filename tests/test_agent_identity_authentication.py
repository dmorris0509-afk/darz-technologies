import hashlib
import tempfile
import subprocess
from pathlib import Path
import unittest
from datetime import datetime, timedelta, timezone

from darztech.agent.identity_authentication import IdentityAssertionVerifier, Ed25519Verifier
from darztech.agent.issuer_enrollment import InstitutionalIssuerEnrollment
from darztech.agent.issuer_key_management import IssuerKeyManager
from darztech.agent.authority_registry import InstitutionalAuthorityRegistry
from darztech.store import Registry, canonical


class MemorySecretStore:
    def __init__(self): self.values = {}
    def set(self, account, secret): self.values[account] = bytes(secret)
    def get(self, account): return self.values.get(account)
    def delete(self, account): self.values.pop(account, None)


class AcceptSignature:
    def verify(self, public_key, message, signature):
        return public_key == b"P" * 32 and signature == b"S" * 64


class IdentityAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.registry = Registry(self.temp.name)
        self.registry.initialize(seed_demo=False)
        self.keys = IssuerKeyManager(self.registry, MemorySecretStore())
        self.key = self.keys.create("issuer-a")
        self.evidence = self.registry.register_evidence(b"authority source", "authority.txt")["digest"]
        now = datetime.now(timezone.utc)
        self.authority = InstitutionalAuthorityRegistry(self.registry).declare(
            "Declared Person", "Credential Issuer", "publish",
            self.evidence, (now-timedelta(minutes=1)).isoformat(),
            (now+timedelta(days=1)).isoformat(), "operator-a")
        self.enrollment = InstitutionalIssuerEnrollment(self.registry, self.keys)
        self.request = self.enrollment.enroll("issuer-a", self.key["key_id"],
            self.authority["authority_id"], ["publish"], "requester")
        self.enrollment.review(self.request["enrollment_id"], "APPROVE", "reviewer", "reviewed")
        self.identity = IdentityAssertionVerifier(self.registry, self.keys, AcceptSignature())
        self.identity.register_provider("trusted-idp", b"P"*32, self.evidence, "operator-b")

    def tearDown(self): self.temp.cleanup()

    def assertion(self, challenge):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        claims = {
            "version": "1.0", "provider_id": "trusted-idp", "subject_id": "subject-123",
            "person": "Declared Person", "role": "Credential Issuer",
            "audience": "DARZ-ISSUER-ENROLLMENT", "nonce": challenge["challenge"]["nonce"],
            "enrollment_id": self.request["enrollment_id"],
            "issuer_key_fingerprint": self.key["fingerprint"],
            "issued_at": now.isoformat(), "expires_at": (now+timedelta(seconds=120)).isoformat(),
        }
        return {"claims": claims, "signature": (b"S"*64).hex()}

    def test_challenge_and_signed_assertion_verify_and_consume_once(self):
        challenge = self.identity.create_challenge(self.request["enrollment_id"], "trusted-idp")
        receipt = self.identity.verify_assertion(self.assertion(challenge))
        self.assertTrue(receipt["identity_authenticated"])
        self.assertEqual(receipt["subject_id"], "subject-123")
        self.assertIsNotNone(self.identity.current_receipt(self.request["enrollment_id"]))
        with self.assertRaises(PermissionError):
            self.identity.verify_assertion(self.assertion(challenge))

    def test_identity_receipt_is_required_for_credential_issuance_and_verification(self):
        digest = hashlib.sha256(b"exact arguments").hexdigest()
        with self.assertRaises(PermissionError):
            self.keys.issue_credential("issuer-a", "publish", digest)
        challenge = self.identity.create_challenge(self.request["enrollment_id"], "trusted-idp")
        self.identity.verify_assertion(self.assertion(challenge))
        credential = self.keys.issue_credential("issuer-a", "publish", digest)
        result = self.keys.verify_and_consume(credential, "publish", digest)
        self.assertEqual(result["status"], "AUTHORIZED_FOR_EXACT_ACTION")
        self.assertTrue(result["identity_authenticated"])
        replay = self.keys.verify_and_consume(credential, "publish", digest)
        self.assertEqual(replay["reason"], "credential_replayed")

    def test_subject_identity_cannot_change_after_first_verified_assertion(self):
        challenge = self.identity.create_challenge(self.request["enrollment_id"], "trusted-idp")
        self.identity.verify_assertion(self.assertion(challenge))
        second = self.identity.create_challenge(self.request["enrollment_id"], "trusted-idp")
        assertion = self.assertion(second)
        assertion["claims"]["subject_id"] = "different-subject"
        with self.assertRaisesRegex(PermissionError, "previously bound subject"):
            self.identity.verify_assertion(assertion)

    def test_provider_revocation_blocks_new_challenges(self):
        challenge = self.identity.create_challenge(self.request["enrollment_id"], "trusted-idp")
        self.identity.verify_assertion(self.assertion(challenge))
        self.identity.revoke_provider("trusted-idp", "operator-c", "provider retired")
        self.assertIsNone(self.identity.current_receipt(self.request["enrollment_id"]))
        with self.assertRaises(PermissionError):
            self.identity.create_challenge(self.request["enrollment_id"], "trusted-idp")
        with self.assertRaises(PermissionError):
            self.keys.issue_credential("issuer-a", "publish", hashlib.sha256(b"x").hexdigest())

    def test_bad_signature_fails_closed(self):
        challenge = self.identity.create_challenge(self.request["enrollment_id"], "trusted-idp")
        assertion = self.assertion(challenge)
        assertion["signature"] = (b"X"*64).hex()
        with self.assertRaisesRegex(PermissionError, "signature"):
            self.identity.verify_assertion(assertion)

    def test_wrong_person_or_role_binding_fails(self):
        challenge = self.identity.create_challenge(self.request["enrollment_id"], "trusted-idp")
        assertion = self.assertion(challenge)
        assertion["claims"]["person"] = "Other Person"
        with self.assertRaisesRegex(PermissionError, "do not match"):
            self.identity.verify_assertion(assertion)

    def test_wrong_audience_and_enrollment_fail(self):
        challenge = self.identity.create_challenge(self.request["enrollment_id"], "trusted-idp")
        assertion = self.assertion(challenge)
        assertion["claims"]["audience"] = "OTHER"
        with self.assertRaisesRegex(PermissionError, "binding mismatch"):
            self.identity.verify_assertion(assertion)

    def test_assertion_expiry_fails(self):
        challenge = self.identity.create_challenge(self.request["enrollment_id"], "trusted-idp")
        assertion = self.assertion(challenge)
        old = datetime.now(timezone.utc) - timedelta(minutes=10)
        assertion["claims"]["issued_at"] = old.isoformat()
        assertion["claims"]["expires_at"] = (old+timedelta(seconds=60)).isoformat()
        with self.assertRaisesRegex(PermissionError, "expired"):
            self.identity.verify_assertion(assertion)

    def test_unknown_provider_cannot_create_challenge(self):
        with self.assertRaises(PermissionError):
            self.identity.create_challenge(self.request["enrollment_id"], "unknown")

    def test_provider_registration_requires_registered_evidence(self):
        with self.assertRaises(PermissionError):
            self.identity.register_provider("other", b"Q"*32, "0"*64, "operator")

    def test_identity_provider_key_tampering_is_detected(self):
        with self.registry.connect() as db:
            db.execute("UPDATE identity_providers SET status='REVOKED'")
        with self.assertRaisesRegex(RuntimeError, "identity_providers"):
            self.identity.create_challenge(self.request["enrollment_id"], "trusted-idp")

    def test_system_ed25519_verifier_accepts_valid_signature(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            message, private, public, signature = (root / n for n in ("message", "private.pem", "public.pem", "signature"))
            message.write_bytes(b"DAR-Z Ed25519 assertion verifier test")
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(private)],
                           check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                           check=True, capture_output=True)
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(private), "-rawin",
                            "-in", str(message), "-out", str(signature)], check=True, capture_output=True)
            der = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(public), "-outform", "DER"],
                                 check=True, capture_output=True).stdout
            self.assertTrue(Ed25519Verifier().verify(der[-32:], message.read_bytes(), signature.read_bytes()))

    def test_system_ed25519_verifier_rejects_invalid_signature(self):
        verifier = Ed25519Verifier()
        self.assertFalse(verifier.verify(b"P"*32, b"test", b"S"*64))


if __name__ == "__main__":
    unittest.main()
