import base64
import hashlib
import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from darztech.agent.issuer_key_management import IssuerKeyManager
from darztech.agent.issuer_enrollment import InstitutionalIssuerEnrollment
from darztech.agent.authority_registry import InstitutionalAuthorityRegistry
from darztech.agent.oidc_identity import OIDCIdentityTokenVerifier
from darztech.agent.identity_authentication import IdentityAssertionVerifier
from darztech.store import Registry


class MemorySecretStore:
    def __init__(self): self.values = {}
    def set(self, account, secret): self.values[account] = bytes(secret)
    def get(self, account): return self.values.get(account)
    def delete(self, account): self.values.pop(account, None)


def der_read(data, offset=0):
    tag = data[offset]
    length = data[offset + 1]
    pos = offset + 2
    if length & 0x80:
        count = length & 0x7f
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    return tag, data[pos:pos + length], pos + length


def der_rsa_numbers(spki):
    _, outer, _ = der_read(spki)
    _, algorithm, pos = der_read(outer)
    _, bitstring, _ = der_read(outer, pos)
    _, rsa_seq, _ = der_read(bitstring, 1)
    _, n, pos = der_read(rsa_seq)
    _, e, _ = der_read(rsa_seq, pos)
    return int.from_bytes(n, "big"), int.from_bytes(e, "big")


def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class OIDCIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.registry = Registry(str(self.root / "registry"))
        self.registry.initialize(seed_demo=False)
        self.keys = IssuerKeyManager(self.registry, MemorySecretStore())
        self.key = self.keys.create("issuer-oidc")
        self.evidence = self.registry.register_evidence(b"OIDC trust and authority evidence", "oidc-evidence.txt")["digest"]
        from datetime import datetime, timedelta, timezone
        now = datetime.now(timezone.utc)
        authority = InstitutionalAuthorityRegistry(self.registry).declare(
            "OIDC Test Person", "Credential Issuer", "publish", self.evidence,
            (now-timedelta(minutes=1)).isoformat(), (now+timedelta(days=1)).isoformat(), "operator")
        enrollment = InstitutionalIssuerEnrollment(self.registry, self.keys)
        request = enrollment.enroll("issuer-oidc", self.key["key_id"], authority["authority_id"],
                                    ["publish"], "requester")
        enrollment.review(request["enrollment_id"], "APPROVE", "reviewer", "approved")
        self.enrollment_id = request["enrollment_id"]
        self.verifier = OIDCIdentityTokenVerifier(self.registry, self.keys)
        self.private = self.root / "private.pem"
        self.public = self.root / "public.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", str(self.private)], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(self.private), "-pubout", "-out", str(self.public)],
                       check=True, capture_output=True)
        der = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(self.public), "-outform", "DER"],
                             check=True, capture_output=True).stdout
        n, e = der_rsa_numbers(der)
        self.jwks = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test-key",
                               "n": b64u(n.to_bytes((n.bit_length()+7)//8, "big")),
                               "e": b64u(e.to_bytes((e.bit_length()+7)//8, "big"))}]}
        self.issuer = "https://identity.example.test"
        self.client_id = "darz-local-client"
        self.verifier.register_provider("test-idp", self.issuer, self.client_id, self.jwks,
                                        self.evidence, "operator")
        self.verifier.bind_subject("test-idp", self.enrollment_id, "opaque-subject-001",
                                   self.evidence, "identity-reviewer")

    def tearDown(self):
        self.temp.cleanup()

    def token(self, nonce, overrides=None):
        now = int(time.time())
        claims = {"iss": self.issuer, "sub": "opaque-subject-001", "aud": self.client_id,
                  "iat": now, "exp": now + 180, "nonce": nonce}
        claims.update(overrides or {})
        header = {"alg": "RS256", "typ": "JWT", "kid": "test-key"}
        signing = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + b64u(
            json.dumps(claims, separators=(",", ":")).encode())
        message = self.root / "message"
        signature = self.root / "signature"
        message.write_text(signing, encoding="ascii")
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(self.private),
                        "-out", str(signature), str(message)], check=True, capture_output=True)
        return signing + "." + b64u(signature.read_bytes())

    def challenge(self):
        return self.verifier.create_challenge("test-idp", self.enrollment_id)

    def test_real_rs256_token_verifies_and_creates_current_identity_receipt(self):
        challenge = self.challenge()
        receipt = self.verifier.verify_id_token("test-idp", self.enrollment_id,
            self.token(challenge["nonce"]), challenge["nonce"], "OIDC Test Person", "Credential Issuer")
        self.assertTrue(receipt["identity_authenticated"])
        self.assertIsNotNone(IdentityAssertionVerifier(self.registry, self.keys).current_receipt(self.enrollment_id))
        digest = hashlib.sha256(b"exact action").hexdigest()
        credential = self.keys.issue_credential("issuer-oidc", "publish", digest)
        self.assertEqual(self.keys.verify_and_consume(credential, "publish", digest)["status"],
                         "AUTHORIZED_FOR_EXACT_ACTION")

    def test_wrong_nonce_is_rejected(self):
        challenge = self.challenge()
        with self.assertRaisesRegex(PermissionError, "nonce mismatch"):
            self.verifier.verify_id_token("test-idp", self.enrollment_id,
                self.token("wrong-nonce"), challenge["nonce"], "OIDC Test Person", "Credential Issuer")

    def test_expired_token_is_rejected(self):
        challenge = self.challenge()
        old = int(time.time()) - 600
        with self.assertRaisesRegex(PermissionError, "expired"):
            self.verifier.verify_id_token("test-idp", self.enrollment_id,
                self.token(challenge["nonce"], {"iat": old, "exp": old + 120}),
                challenge["nonce"], "OIDC Test Person", "Credential Issuer")

    def test_unknown_key_id_is_rejected(self):
        challenge = self.challenge()
        token = self.token(challenge["nonce"])
        header, payload, signature = token.split(".")
        wrong_header = b64u(json.dumps({"alg": "RS256", "kid": "unknown"}).encode())
        with self.assertRaisesRegex(PermissionError, "signature"):
            self.verifier.verify_id_token("test-idp", self.enrollment_id,
                wrong_header + "." + payload + "." + signature, challenge["nonce"],
                "OIDC Test Person", "Credential Issuer")

    def test_standard_longer_lived_id_token_gets_short_local_receipt(self):
        challenge = self.challenge()
        token = self.token(challenge["nonce"], {"exp": int(time.time()) + 3600})
        receipt = self.verifier.verify_id_token("test-idp", self.enrollment_id, token,
            challenge["nonce"], "OIDC Test Person", "Credential Issuer")
        from datetime import datetime, timezone
        remaining = (datetime.fromisoformat(receipt["expires_at"]) - datetime.now(timezone.utc)).total_seconds()
        self.assertGreater(remaining, 0)
        self.assertLessEqual(remaining, 300)

    def test_wrong_issuer_is_rejected(self):
        challenge = self.challenge()
        with self.assertRaisesRegex(PermissionError, "issuer claim mismatch"):
            self.verifier.verify_id_token("test-idp", self.enrollment_id,
                self.token(challenge["nonce"], {"iss": "https://attacker.invalid"}),
                challenge["nonce"], "OIDC Test Person", "Credential Issuer")

    def test_wrong_audience_is_rejected(self):
        challenge = self.challenge()
        with self.assertRaisesRegex(PermissionError, "audience"):
            self.verifier.verify_id_token("test-idp", self.enrollment_id,
                self.token(challenge["nonce"], {"aud": "other-client"}),
                challenge["nonce"], "OIDC Test Person", "Credential Issuer")

    def test_subject_must_match_preapproved_identity_binding(self):
        challenge = self.challenge()
        with self.assertRaisesRegex(PermissionError, "evidence-backed"):
            self.verifier.verify_id_token("test-idp", self.enrollment_id,
                self.token(challenge["nonce"], {"sub": "other-subject"}),
                challenge["nonce"], "OIDC Test Person", "Credential Issuer")

    def test_tampered_signature_is_rejected(self):
        challenge = self.challenge()
        token = self.token(challenge["nonce"])
        a, b, c = token.split(".")
        altered = ("A" if c[0] != "A" else "B") + c[1:]
        with self.assertRaisesRegex(PermissionError, "signature"):
            self.verifier.verify_id_token("test-idp", self.enrollment_id,
                a + "." + b + "." + altered, challenge["nonce"],
                "OIDC Test Person", "Credential Issuer")

    def test_nonce_challenge_is_one_use(self):
        challenge = self.challenge()
        token = self.token(challenge["nonce"])
        self.verifier.verify_id_token("test-idp", self.enrollment_id, token, challenge["nonce"],
                                      "OIDC Test Person", "Credential Issuer")
        with self.assertRaisesRegex(PermissionError, "active, unexpired"):
            self.verifier.verify_id_token("test-idp", self.enrollment_id, token, challenge["nonce"],
                                          "OIDC Test Person", "Credential Issuer")

    def test_provider_revocation_invalidates_receipt_and_issuance(self):
        challenge = self.challenge()
        self.verifier.verify_id_token("test-idp", self.enrollment_id, self.token(challenge["nonce"]),
                                      challenge["nonce"], "OIDC Test Person", "Credential Issuer")
        self.verifier.revoke_provider("test-idp", "operator", "provider revoked")
        self.assertIsNone(IdentityAssertionVerifier(self.registry, self.keys).current_receipt(self.enrollment_id))
        with self.assertRaises(PermissionError):
            self.keys.issue_credential("issuer-oidc", "publish", hashlib.sha256(b"x").hexdigest())

    def test_unbound_subject_cannot_create_challenge(self):
        with self.registry.connect() as db:
            db.execute("DELETE FROM issuer_identity_subject_bindings WHERE enrollment_id=?", (self.enrollment_id,))
        with self.assertRaisesRegex(RuntimeError, "issuer_identity_subject_bindings"):
            self.verifier.create_challenge("test-idp", self.enrollment_id)

    def test_unpinned_provider_is_rejected(self):
        with self.assertRaises(PermissionError):
            self.verifier.create_challenge("not-registered", self.enrollment_id)

    def test_weak_rsa_jwks_is_rejected(self):
        weak = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "weak",
                          "n": b64u((65537).to_bytes(3, "big")), "e": b64u(b"\x01\x00\x01")}]}
        with self.assertRaisesRegex(ValueError, "2048"):
            self.verifier._validate_jwks(weak)

    def test_jwks_metadata_tampering_is_detected(self):
        with self.registry.connect() as db:
            db.execute("UPDATE oidc_provider_configs SET status='REVOKED' WHERE provider_id='test-idp'")
        with self.assertRaisesRegex(RuntimeError, "oidc_provider_configs"):
            self.verifier.list_providers()


if __name__ == "__main__":
    unittest.main()
