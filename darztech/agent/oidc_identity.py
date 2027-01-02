from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import secrets
import struct
from datetime import datetime, timedelta, timezone
from typing import Any

from ..store import Registry, canonical, utc_now


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not value or any(c not in
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=" for c in value):
        raise ValueError("invalid base64url value")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _der_length(length: int) -> bytes:
    if length < 128:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(value)) + value


def _der_integer(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if not raw:
        raw = b"\x00"
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der(0x02, raw)


class OIDCIdentityTokenVerifier:
    """Offline OIDC ID-token verifier using explicitly pinned RSA JWKS.

    OAuth/OIDC login and code exchange happen outside this module. This class
    validates a returned RS256 ID token against a locally pinned public key.
    """

    MAX_TOKEN_SECONDS = 300
    ALGORITHM = "RS256"
    _SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")

    def __init__(self, registry: Registry, key_manager: Any):
        self.registry = registry
        self.key_manager = key_manager
        registry.initialize(seed_demo=False)
        with registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS identity_challenges (
                nonce TEXT PRIMARY KEY, enrollment_id TEXT NOT NULL,
                provider_id TEXT NOT NULL, key_fingerprint TEXT NOT NULL,
                created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                status TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS identity_assertion_receipts (
                receipt_id TEXT PRIMARY KEY, enrollment_id TEXT NOT NULL,
                provider_id TEXT NOT NULL, subject_id TEXT NOT NULL,
                assertion_digest TEXT NOT NULL, key_fingerprint TEXT NOT NULL,
                verified_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                status TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS issuer_identity_subject_bindings (
                enrollment_id TEXT PRIMARY KEY, provider_id TEXT NOT NULL,
                subject_id TEXT NOT NULL, person TEXT NOT NULL, role TEXT NOT NULL,
                bound_at TEXT NOT NULL, evidence_digest TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS oidc_provider_configs (
                provider_id TEXT PRIMARY KEY, issuer TEXT NOT NULL, client_id TEXT NOT NULL,
                jwks_json TEXT NOT NULL, jwks_digest TEXT NOT NULL, status TEXT NOT NULL,
                registered_by TEXT NOT NULL, registered_at TEXT NOT NULL,
                evidence_digest TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS oidc_token_receipts (
                receipt_id TEXT PRIMARY KEY, provider_id TEXT NOT NULL, issuer TEXT NOT NULL,
                subject_id TEXT NOT NULL, audience TEXT NOT NULL, token_digest TEXT NOT NULL,
                enrollment_id TEXT NOT NULL, verified_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                status TEXT NOT NULL)""")

    def _integrity(self):
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before OIDC verification")
        with self.registry.connect() as db:
            for event_type, table, key in (
                ("OIDC_PROVIDER_CONFIG_CHANGED", "oidc_provider_configs", "provider_id"),
                ("OIDC_TOKEN_VERIFIED", "oidc_token_receipts", "receipt_id"),
                ("IDENTITY_CHALLENGE_STATE_CHANGED", "identity_challenges", "nonce"),
                ("IDENTITY_ASSERTION_STATE_CHANGED", "identity_assertion_receipts", "receipt_id"),
                ("IDENTITY_SUBJECT_BINDING_CHANGED", "issuer_identity_subject_bindings", "enrollment_id"),
            ):
                rows = [dict(r) for r in db.execute(f"SELECT * FROM {table} ORDER BY rowid")]
                events = [json.loads(r["payload_json"]) for r in db.execute(
                    "SELECT payload_json FROM events WHERE event_type=? ORDER BY seq", (event_type,))]
                latest = {}
                for event in events:
                    record = event.get("record")
                    if not isinstance(record, dict):
                        raise RuntimeError("OIDC audit event is malformed")
                    latest[record.get(key)] = record
                if latest != {r[key]: r for r in rows}:
                    raise RuntimeError(f"{table} records do not match audit events")
                if table == "issuer_identity_subject_bindings":
                    for binding in rows:
                        evidence = db.execute("SELECT relative_path FROM evidence WHERE digest=?",
                                              (binding["evidence_digest"],)).fetchone()
                        if evidence is None:
                            raise RuntimeError("OIDC subject binding evidence is missing")
                        source = self.registry.evidence_dir / evidence["relative_path"]
                        if hashlib.sha256(source.read_bytes()).hexdigest() != binding["evidence_digest"]:
                            raise RuntimeError("OIDC subject binding evidence digest mismatch")
                if table == "oidc_provider_configs":
                    for provider in rows:
                        evidence = db.execute("SELECT relative_path FROM evidence WHERE digest=?",
                                              (provider["evidence_digest"],)).fetchone()
                        if evidence is None:
                            raise RuntimeError("OIDC provider trust evidence is missing")
                        source = self.registry.evidence_dir / evidence["relative_path"]
                        if hashlib.sha256(source.read_bytes()).hexdigest() != provider["evidence_digest"]:
                            raise RuntimeError("OIDC provider trust evidence digest mismatch")
                        if hashlib.sha256(provider["jwks_json"].encode()).hexdigest() != provider["jwks_digest"]:
                            raise RuntimeError("OIDC provider JWKS digest mismatch")

    @staticmethod
    def _validate_jwks(jwks: dict[str, Any]) -> dict[str, dict[str, int]]:
        if not isinstance(jwks, dict) or set(jwks) != {"keys"} or not isinstance(jwks["keys"], list):
            raise ValueError("JWKS must contain exactly a keys array")
        parsed = {}
        for key in jwks["keys"]:
            if not isinstance(key, dict) or key.get("kty") != "RSA" or key.get("use", "sig") != "sig":
                continue
            if key.get("alg", "RS256") != "RS256" or not isinstance(key.get("kid"), str):
                continue
            n_bytes, e_bytes = _b64url_decode(key.get("n", "")), _b64url_decode(key.get("e", ""))
            n, e = int.from_bytes(n_bytes, "big"), int.from_bytes(e_bytes, "big")
            if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
                raise ValueError("RSA signing keys must be at least 2048 bits with a valid exponent")
            if key["kid"] in parsed:
                raise ValueError("duplicate JWKS kid")
            parsed[key["kid"]] = {"n": n, "e": e}
        if not parsed:
            raise ValueError("JWKS contains no supported RS256 signing keys")
        return parsed

    def register_provider(self, provider_id: str, issuer: str, client_id: str,
                          jwks: dict[str, Any], evidence_digest: str,
                          registered_by: str) -> dict[str, Any]:
        self._integrity()
        for name, value in (("provider_id", provider_id), ("issuer", issuer),
                            ("client_id", client_id), ("registered_by", registered_by)):
            if not isinstance(value, str) or not value.strip() or len(value) > 500:
                raise ValueError(f"{name} is required and must be bounded")
        if not issuer.startswith("https://"):
            raise ValueError("issuer must be the exact HTTPS issuer URL")
        if (not isinstance(evidence_digest, str) or len(evidence_digest) != 64
                or any(c not in "0123456789abcdef" for c in evidence_digest)):
            raise ValueError("evidence_digest must be lowercase SHA-256")
        keys = self._validate_jwks(jwks)
        serialized = canonical(jwks)
        if len(serialized.encode("utf-8")) > 1024 * 1024 or len(keys) > 50:
            raise ValueError("JWKS exceeds the 1 MiB or 50-key safety limit")
        jwks_digest = hashlib.sha256(serialized.encode()).hexdigest()
        with self.registry.connect() as db:
            source = db.execute("SELECT relative_path FROM evidence WHERE digest=?", (evidence_digest,)).fetchone()
            if source is None:
                raise PermissionError("OIDC provider trust evidence is not registered")
            path = self.registry.evidence_dir / source["relative_path"]
            if hashlib.sha256(path.read_bytes()).hexdigest() != evidence_digest:
                raise PermissionError("OIDC provider trust evidence bytes failed digest verification")
            if db.execute("SELECT 1 FROM oidc_provider_configs WHERE provider_id=?", (provider_id,)).fetchone():
                raise ValueError("OIDC provider ID already registered")
            record = {
                "provider_id": provider_id, "issuer": issuer, "client_id": client_id,
                "jwks_json": serialized, "jwks_digest": jwks_digest, "status": "ACTIVE",
                "registered_by": registered_by.strip(), "registered_at": utc_now(),
                "evidence_digest": evidence_digest,
            }
            db.execute("INSERT INTO oidc_provider_configs VALUES (?,?,?,?,?,?,?,?,?)", tuple(record.values()))
        self.registry.append_event("OIDC_PROVIDER_CONFIG_CHANGED", {"record": record})
        return {"provider_id": provider_id, "issuer": issuer, "client_id": client_id,
                "jwks_digest": jwks_digest, "key_ids": sorted(keys), "status": "ACTIVE",
                "trust_basis": "OPERATOR_PINNED_JWKS", "provider_independently_validated": False}

    def list_providers(self) -> list[dict[str, Any]]:
        self._integrity()
        with self.registry.connect() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM oidc_provider_configs ORDER BY rowid")]
        for row in rows:
            row["jwks_json"] = "[PINNED JWKS]"
        return rows

    def revoke_provider(self, provider_id: str, actor: str, note: str) -> dict[str, Any]:
        self._integrity()
        if not all(isinstance(v, str) and v.strip() for v in (provider_id, actor, note)):
            raise ValueError("provider ID, actor and note are required")
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM oidc_provider_configs WHERE provider_id=?", (provider_id,)).fetchone()
            if row is None or row["status"] != "ACTIVE":
                raise ValueError("active OIDC provider not found")
            updated = dict(row) | {"status": "REVOKED"}
            db.execute("UPDATE oidc_provider_configs SET status='REVOKED' WHERE provider_id=? AND status='ACTIVE'",
                       (provider_id,))
        self.registry.append_event("OIDC_PROVIDER_CONFIG_CHANGED", {"record": updated,
            "actor": actor.strip(), "note": note.strip()})
        return {"provider_id": provider_id, "status": "REVOKED"}

    def bind_subject(self, provider_id: str, enrollment_id: str, subject_id: str,
                     evidence_digest: str, declared_by: str) -> dict[str, Any]:
        self._integrity()
        if not all(isinstance(v, str) and v.strip() and len(v) <= 500
                   for v in (provider_id, enrollment_id, subject_id, declared_by)):
            raise ValueError("provider, enrollment, subject, and declaring operator are required")
        if (not isinstance(evidence_digest, str) or len(evidence_digest) != 64
                or any(c not in "0123456789abcdef" for c in evidence_digest)):
            raise ValueError("subject binding evidence must be a lowercase SHA-256 digest")
        with self.registry.connect() as db:
            provider = db.execute("SELECT status FROM oidc_provider_configs WHERE provider_id=?",
                                  (provider_id,)).fetchone()
            evidence = db.execute("SELECT relative_path FROM evidence WHERE digest=?",
                                  (evidence_digest,)).fetchone()
        if provider is None or provider["status"] != "ACTIVE":
            raise PermissionError("subject binding requires an active pinned OIDC provider")
        if evidence is None:
            raise PermissionError("subject binding evidence is not registered")
        path = self.registry.evidence_dir / evidence["relative_path"]
        if hashlib.sha256(path.read_bytes()).hexdigest() != evidence_digest:
            raise PermissionError("subject binding evidence bytes failed digest verification")
        from .issuer_enrollment import InstitutionalIssuerEnrollment
        enrollment = InstitutionalIssuerEnrollment(self.registry, self.key_manager)
        rows = [r for r in enrollment.list_enrollments()
                if r["enrollment_id"] == enrollment_id and r["status"] == "ENROLLED"]
        if len(rows) != 1:
            raise PermissionError("subject binding requires one enrolled issuer")
        with self.registry.connect() as db:
            if db.execute("SELECT 1 FROM issuer_identity_subject_bindings WHERE enrollment_id=?",
                          (enrollment_id,)).fetchone():
                raise ValueError("issuer already has an identity subject binding")
        record = {
            "enrollment_id": enrollment_id, "provider_id": "oidc:" + provider_id,
            "subject_id": subject_id, "person": rows[0]["declared_person"],
            "role": rows[0]["declared_role"], "bound_at": utc_now(),
            "evidence_digest": evidence_digest,
        }
        with self.registry.connect() as db:
            db.execute("INSERT INTO issuer_identity_subject_bindings VALUES (?,?,?,?,?,?,?)",
                       tuple(record.values()))
        self.registry.append_event("IDENTITY_SUBJECT_BINDING_CHANGED", {
            "record": record, "declared_by": declared_by.strip(),
            "binding_basis": "OPERATOR_DECLARED_REGISTERED_EVIDENCE"})
        return record | {"identity_subject_independently_verified": False,
                         "review_status": "OPERATOR_DECLARED"}

    def create_challenge(self, provider_id: str, enrollment_id: str) -> dict[str, Any]:
        self._integrity()
        from .issuer_enrollment import InstitutionalIssuerEnrollment
        enrollment = InstitutionalIssuerEnrollment(self.registry, self.key_manager)
        rows = [r for r in enrollment.list_enrollments()
                if r["enrollment_id"] == enrollment_id and r["status"] == "ENROLLED"]
        if len(rows) != 1:
            raise PermissionError("OIDC challenge requires one enrolled issuer")
        with self.registry.connect() as db:
            binding = db.execute("SELECT * FROM issuer_identity_subject_bindings WHERE enrollment_id=?",
                                 (enrollment_id,)).fetchone()
        if binding is None or binding["provider_id"] != "oidc:" + provider_id:
            raise PermissionError("OIDC challenge requires an evidence-backed pre-bound provider subject")
        keys = [r for r in self.key_manager.list_keys(rows[0]["issuer_id"])
                if r["key_id"] == rows[0]["key_id"] and r["status"] == "ACTIVE"]
        if len(keys) != 1 or keys[0]["fingerprint"] != rows[0]["key_fingerprint"]:
            raise PermissionError("enrolled issuer key is no longer active and fingerprint-matched")
        with self.registry.connect() as db:
            provider = db.execute("SELECT * FROM oidc_provider_configs WHERE provider_id=? AND status='ACTIVE'",
                                  (provider_id,)).fetchone()
        if provider is None:
            raise PermissionError("OIDC provider is not an active pinned trust anchor")
        now = datetime.now(timezone.utc).replace(microsecond=0)
        record = {
            "nonce": secrets.token_urlsafe(32), "enrollment_id": enrollment_id,
            "provider_id": "oidc:" + provider_id, "key_fingerprint": rows[0]["key_fingerprint"],
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=self.MAX_TOKEN_SECONDS)).isoformat(),
            "status": "PENDING",
        }
        with self.registry.connect() as db:
            db.execute("INSERT INTO identity_challenges VALUES (?,?,?,?,?,?,?)", tuple(record.values()))
        self.registry.append_event("IDENTITY_CHALLENGE_STATE_CHANGED", {"record": record})
        return {"challenge": record, "oidc_issuer": provider["issuer"],
                "client_id": provider["client_id"], "response_type": "id_token",
                "response_mode": "form_post", "nonce": record["nonce"],
                "identity_provider_must_sign": True}

    @classmethod
    def _verify_rs256(cls, jwk: dict[str, int], signing_input: bytes, signature: bytes) -> bool:
        n, e = jwk["n"], jwk["e"]
        size = (n.bit_length() + 7) // 8
        if len(signature) != size:
            return False
        encoded = pow(int.from_bytes(signature, "big"), e, n).to_bytes(size, "big")
        digest_info = cls._SHA256_DIGEST_INFO + hashlib.sha256(signing_input).digest()
        padding_length = size - len(digest_info) - 3
        if padding_length < 8:
            return False
        expected = b"\x00\x01" + b"\xff" * padding_length + b"\x00" + digest_info
        return hmac.compare_digest(encoded, expected)

    def verify_id_token(self, provider_id: str, enrollment_id: str,
                        token: str, expected_nonce: str,
                        declared_person: str, declared_role: str) -> dict[str, Any]:
        self._integrity()
        if not all(isinstance(v, str) and v.strip() for v in
                   (provider_id, enrollment_id, token, expected_nonce, declared_person, declared_role)):
            raise ValueError("provider, enrollment, token, nonce, person and role are required")
        if len(token) > 32768:
            raise ValueError("OIDC ID token exceeds the 32 KiB safety limit")
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("OIDC ID token must be a compact three-part JWT")
        try:
            header = json.loads(_b64url_decode(parts[0]))
            claims = json.loads(_b64url_decode(parts[1]))
            signature = _b64url_decode(parts[2])
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("OIDC ID token contains invalid base64url or JSON") from exc
        if (not isinstance(header, dict) or set(header) - {"alg", "kid", "typ"}
                or header.get("alg") != "RS256" or not isinstance(header.get("kid"), str)
                or not header["kid"].strip()):
            raise PermissionError("OIDC ID token must use RS256 and a pinned key ID; remote key references are forbidden")
        if not isinstance(claims, dict):
            raise ValueError("OIDC ID token claims must be an object")
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM oidc_provider_configs WHERE provider_id=? AND status='ACTIVE'",
                             (provider_id,)).fetchone()
        if row is None:
            raise PermissionError("OIDC provider is not an active pinned trust anchor")
        config = dict(row)
        with self.registry.connect() as db:
            challenge = db.execute("""SELECT * FROM identity_challenges
                WHERE nonce=? AND provider_id=? AND enrollment_id=? AND status='PENDING'""",
                (expected_nonce, "oidc:" + provider_id, enrollment_id)).fetchone()
        if challenge is None or datetime.fromisoformat(challenge["expires_at"]) <= datetime.now(timezone.utc):
            raise PermissionError("OIDC nonce is not an active, unexpired enrollment challenge")
        from .issuer_enrollment import InstitutionalIssuerEnrollment
        enrollment = InstitutionalIssuerEnrollment(self.registry, self.key_manager)
        enrolled = [r for r in enrollment.list_enrollments()
                    if r["enrollment_id"] == enrollment_id and r["status"] == "ENROLLED"]
        if len(enrolled) != 1 or challenge["key_fingerprint"] != enrolled[0]["key_fingerprint"]:
            raise PermissionError("OIDC challenge is not bound to a current enrolled issuer key")
        keys_active = [r for r in self.key_manager.list_keys(enrolled[0]["issuer_id"])
                       if r["key_id"] == enrolled[0]["key_id"] and r["status"] == "ACTIVE"]
        if len(keys_active) != 1 or keys_active[0]["fingerprint"] != challenge["key_fingerprint"]:
            raise PermissionError("OIDC challenge issuer key has been rotated or revoked")
        if claims.get("iss") != config["issuer"]:
            raise PermissionError("OIDC issuer claim mismatch")
        aud = claims.get("aud")
        audiences = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
        if (not audiences or any(not isinstance(item, str) or not item for item in audiences)
                or config["client_id"] not in audiences):
            raise PermissionError("OIDC audience does not include the configured client ID")
        if ((len(audiences) > 1 or "azp" in claims) and claims.get("azp") != config["client_id"]):
            raise PermissionError("OIDC authorized party claim mismatch")
        if claims.get("nonce") != expected_nonce:
            raise PermissionError("OIDC nonce mismatch")
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject.strip():
            raise PermissionError("OIDC subject claim is missing")
        now = datetime.now(timezone.utc).timestamp()
        try:
            if type(claims["iat"]) is not int or type(claims["exp"]) is not int:
                raise ValueError
            issued, expires = claims["iat"], claims["exp"]
            if issued > now + 30 or issued < now - self.MAX_TOKEN_SECONDS or expires <= now or expires <= issued:
                raise ValueError
            if "nbf" in claims and (type(claims["nbf"]) is not int or claims["nbf"] > now + 30):
                raise ValueError
        except (KeyError, TypeError, ValueError) as exc:
            raise PermissionError("OIDC ID token is expired or has invalid iat/exp claims") from exc
        jwks = json.loads(config["jwks_json"])
        keys = self._validate_jwks(jwks)
        jwk = keys.get(header["kid"])
        if jwk is None or not self._verify_rs256(jwk, (parts[0] + "." + parts[1]).encode("ascii"), signature):
            raise PermissionError("OIDC ID token signature verification failed")
        with self.registry.connect() as db:
            binding = db.execute("SELECT * FROM issuer_identity_subject_bindings WHERE enrollment_id=?",
                                 (enrollment_id,)).fetchone()
        if (binding is None or binding["provider_id"] != "oidc:" + provider_id
                or binding["subject_id"] != subject or binding["person"] != declared_person
                or binding["role"] != declared_role):
            raise PermissionError("OIDC subject does not match the evidence-backed enrollment identity binding")
        token_digest = hashlib.sha256(token.encode()).hexdigest()
        receipt = {
            "receipt_id": "IAR-" + secrets.token_hex(12).upper(),
            "enrollment_id": enrollment_id, "provider_id": "oidc:" + provider_id,
            "subject_id": subject, "assertion_digest": token_digest,
            "key_fingerprint": challenge["key_fingerprint"], "verified_at": utc_now(),
            "expires_at": datetime.fromtimestamp(min(expires, now + self.MAX_TOKEN_SECONDS), timezone.utc).isoformat(),
            "status": "VERIFIED",
        }
        with self.registry.connect() as db:
            cursor = db.execute("UPDATE identity_challenges SET status='CONSUMED' WHERE nonce=? AND status='PENDING'",
                                (expected_nonce,))
            if cursor.rowcount != 1:
                raise PermissionError("OIDC challenge was concurrently consumed")
            db.execute("INSERT INTO identity_assertion_receipts VALUES (?,?,?,?,?,?,?,?,?)", tuple(receipt.values()))
            db.execute("INSERT INTO oidc_token_receipts VALUES (?,?,?,?,?,?,?,?,?,?)", (
                "OIDC-" + secrets.token_hex(12).upper(), provider_id, config["issuer"], subject,
                config["client_id"], token_digest, enrollment_id, utc_now(), receipt["expires_at"], "VERIFIED"))
        self.registry.append_event("IDENTITY_CHALLENGE_STATE_CHANGED", {
            "record": dict(challenge) | {"status": "CONSUMED"}})
        self.registry.append_event("IDENTITY_ASSERTION_STATE_CHANGED", {"record": receipt})
        with self.registry.connect() as db:
            oidc_receipt = dict(db.execute("SELECT * FROM oidc_token_receipts WHERE token_digest=?",
                                           (token_digest,)).fetchone())
        self.registry.append_event("OIDC_TOKEN_VERIFIED", {"record": oidc_receipt})
        return receipt | {"identity_authenticated": True, "provider_independently_validated": False}
