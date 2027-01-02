from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from ..store import Registry, canonical, utc_now


class Ed25519Verifier:
    """Verify Ed25519 assertions with the system OpenSSL libcrypto."""

    def __init__(self):
        library = ctypes.util.find_library("crypto")
        if not library:
            raise RuntimeError("OpenSSL libcrypto is unavailable; identity verification is disabled")
        self.lib = ctypes.CDLL(library)
        self.lib.EVP_PKEY_new_raw_public_key_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t]
        self.lib.EVP_PKEY_new_raw_public_key_ex.restype = ctypes.c_void_p
        self.lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
        self.lib.EVP_DigestVerifyInit.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_void_p]
        self.lib.EVP_DigestVerifyInit.restype = ctypes.c_int
        self.lib.EVP_DigestVerify.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
        self.lib.EVP_DigestVerify.restype = ctypes.c_int
        self.lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
        self.lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        key_buffer = ctypes.create_string_buffer(public_key)
        msg_buffer = ctypes.create_string_buffer(message)
        sig_buffer = ctypes.create_string_buffer(signature)
        key = self.lib.EVP_PKEY_new_raw_public_key_ex(
            None, b"ED25519", None, ctypes.cast(key_buffer, ctypes.c_void_p), len(public_key))
        if not key:
            raise RuntimeError("OpenSSL could not load Ed25519 public key")
        ctx = self.lib.EVP_MD_CTX_new()
        if not ctx:
            self.lib.EVP_PKEY_free(key)
            raise RuntimeError("OpenSSL could not allocate signature context")
        try:
            pctx = ctypes.c_void_p()
            if self.lib.EVP_DigestVerifyInit(ctx, ctypes.byref(pctx), None, None, key) != 1:
                raise RuntimeError("OpenSSL Ed25519 verifier initialization failed")
            return self.lib.EVP_DigestVerify(
                ctx, ctypes.cast(sig_buffer, ctypes.c_void_p), len(signature),
                ctypes.cast(msg_buffer, ctypes.c_void_p), len(message)) == 1
        finally:
            self.lib.EVP_MD_CTX_free(ctx)
            self.lib.EVP_PKEY_free(key)


class IdentityAssertionVerifier:
    """Verify externally signed, challenge-bound identity assertions.

    Provider public keys are operator-pinned trust anchors. This code does not
    discover or authenticate an identity provider and does not enroll one.
    """

    VERSION = "1.0"
    MAX_ASSERTION_SECONDS = 300

    def __init__(self, registry: Registry, key_manager: Any, signature_verifier: Any | None = None):
        self.registry = registry
        self.key_manager = key_manager
        self.signature_verifier = signature_verifier or Ed25519Verifier()
        registry.initialize(seed_demo=False)
        with registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS identity_providers (
                provider_id TEXT PRIMARY KEY, public_key_hex TEXT NOT NULL,
                key_fingerprint TEXT NOT NULL, status TEXT NOT NULL,
                registered_by TEXT NOT NULL, registered_at TEXT NOT NULL,
                evidence_digest TEXT NOT NULL)""")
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
            raise RuntimeError("registry integrity must PASS before identity verification")
        with self.registry.connect() as db:
            tables = {
                "IDENTITY_PROVIDER_STATE_CHANGED": ("identity_providers", "provider_id"),
                "IDENTITY_CHALLENGE_STATE_CHANGED": ("identity_challenges", "nonce"),
                "IDENTITY_ASSERTION_STATE_CHANGED": ("identity_assertion_receipts", "receipt_id"),
                "IDENTITY_SUBJECT_BINDING_CHANGED": ("issuer_identity_subject_bindings", "enrollment_id"),
                "OIDC_PROVIDER_CONFIG_CHANGED": ("oidc_provider_configs", "provider_id"),
                "OIDC_TOKEN_VERIFIED": ("oidc_token_receipts", "receipt_id"),
            }
            for event_type, (table, key) in tables.items():
                rows = [dict(r) for r in db.execute(f"SELECT * FROM {table} ORDER BY rowid")]
                events = [json.loads(r["payload_json"]) for r in db.execute(
                    "SELECT payload_json FROM events WHERE event_type=? ORDER BY seq", (event_type,))]
                latest = {}
                for event in events:
                    record = event.get("record")
                    if not isinstance(record, dict):
                        raise RuntimeError("identity audit event is malformed")
                    latest[record.get(key)] = record
                if latest != {r[key]: r for r in rows}:
                    raise RuntimeError(f"{table} records do not match audit events")

    def register_provider(self, provider_id: str, public_key: bytes, evidence_digest: str,
                          registered_by: str) -> dict[str, Any]:
        self._integrity()
        if not isinstance(provider_id, str) or not provider_id.strip() or len(provider_id) > 120:
            raise ValueError("provider_id is required")
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            raise ValueError("Ed25519 public key must be exactly 32 bytes")
        if not all(isinstance(v, str) and v.strip() for v in (evidence_digest, registered_by)):
            raise ValueError("evidence digest and operator declaration are required")
        if len(evidence_digest) != 64 or any(c not in "0123456789abcdef" for c in evidence_digest):
            raise ValueError("evidence_digest must be lowercase SHA-256")
        with self.registry.connect() as db:
            source = db.execute("SELECT relative_path FROM evidence WHERE digest=?", (evidence_digest,)).fetchone()
            if source is None:
                raise PermissionError("provider trust evidence is not registered")
            path = self.registry.evidence_dir / source["relative_path"]
            if hashlib.sha256(path.read_bytes()).hexdigest() != evidence_digest:
                raise PermissionError("provider trust evidence bytes failed digest verification")
            if db.execute("SELECT 1 FROM identity_providers WHERE provider_id=?", (provider_id,)).fetchone():
                raise ValueError("provider_id already registered; rotation requires a separate reviewed workflow")
            record = {
                "provider_id": provider_id, "public_key_hex": public_key.hex(),
                "key_fingerprint": hashlib.sha256(public_key).hexdigest(),
                "status": "ACTIVE", "registered_by": registered_by.strip(),
                "registered_at": utc_now(), "evidence_digest": evidence_digest,
            }
            db.execute("INSERT INTO identity_providers VALUES (?,?,?,?,?,?,?)", tuple(record.values()))
        self.registry.append_event("IDENTITY_PROVIDER_STATE_CHANGED", {"record": record})
        return record | {"trust_basis": "OPERATOR_PINNED_PUBLIC_KEY", "provider_independently_validated": False}

    def list_providers(self) -> list[dict[str, Any]]:
        self._integrity()
        with self.registry.connect() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM identity_providers ORDER BY rowid")]
        for row in rows:
            row["public_key_hex"] = "[PINNED PUBLIC KEY]"
            row["trust_basis"] = "OPERATOR_PINNED_PUBLIC_KEY"
            row["provider_independently_validated"] = False
        return rows

    def revoke_provider(self, provider_id: str, actor: str, note: str) -> dict[str, Any]:
        self._integrity()
        if not all(isinstance(v, str) and v.strip() and len(v) <= 500 for v in (provider_id, actor, note)):
            raise ValueError("provider_id, actor and note are required")
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM identity_providers WHERE provider_id=?", (provider_id,)).fetchone()
            if row is None:
                raise ValueError("identity provider not found")
            current = dict(row)
            if current["status"] != "ACTIVE":
                raise ValueError("identity provider is not active")
            updated = current | {"status": "REVOKED"}
            db.execute("UPDATE identity_providers SET status='REVOKED' WHERE provider_id=? AND status='ACTIVE'",
                       (provider_id,))
            if db.execute("SELECT changes()").fetchone()[0] != 1:
                raise RuntimeError("identity provider state changed during revocation")
        self.registry.append_event("IDENTITY_PROVIDER_STATE_CHANGED", {"record": updated,
            "actor": actor.strip(), "note": note.strip()})
        return updated | {"identity_provider_independently_validated": False}

    def create_challenge(self, enrollment_id: str, provider_id: str) -> dict[str, Any]:
        self._integrity()
        from .issuer_enrollment import InstitutionalIssuerEnrollment
        enrollment = InstitutionalIssuerEnrollment(self.registry, self.key_manager)
        rows = [r for r in enrollment.list_enrollments()
                if r["enrollment_id"] == enrollment_id and r["status"] == "ENROLLED"]
        if len(rows) != 1:
            raise PermissionError("identity challenge requires an enrolled issuer")
        with self.registry.connect() as db:
            provider = db.execute("SELECT * FROM identity_providers WHERE provider_id=? AND status='ACTIVE'",
                                  (provider_id,)).fetchone()
        if provider is None:
            raise PermissionError("identity provider is not an active pinned trust anchor")
        now = datetime.now(timezone.utc).replace(microsecond=0)
        record = {
            "nonce": secrets.token_hex(32), "enrollment_id": enrollment_id,
            "provider_id": provider_id, "key_fingerprint": rows[0]["key_fingerprint"],
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=self.MAX_ASSERTION_SECONDS)).isoformat(),
            "status": "PENDING",
        }
        with self.registry.connect() as db:
            db.execute("INSERT INTO identity_challenges VALUES (?,?,?,?,?,?,?)", tuple(record.values()))
        self.registry.append_event("IDENTITY_CHALLENGE_STATE_CHANGED", {"record": record})
        return {"challenge": record, "required_signed_claims": [
            "version", "provider_id", "subject_id", "person", "role", "audience",
            "nonce", "enrollment_id", "issuer_key_fingerprint", "issued_at", "expires_at"],
            "signature_algorithm": "Ed25519", "identity_provider_must_sign": True}

    def verify_assertion(self, assertion: dict[str, Any]) -> dict[str, Any]:
        self._integrity()
        if not isinstance(assertion, dict) or set(assertion) != {"claims", "signature"}:
            raise ValueError("assertion must contain exactly claims and signature")
        claims, signature_hex = assertion["claims"], assertion["signature"]
        required = {"version", "provider_id", "subject_id", "person", "role", "audience",
                    "nonce", "enrollment_id", "issuer_key_fingerprint", "issued_at", "expires_at"}
        if not isinstance(claims, dict) or set(claims) != required or claims["version"] != self.VERSION:
            raise ValueError("identity assertion claims are incomplete or unsupported")
        if any(not isinstance(claims.get(k), str) or not claims[k].strip()
               for k in ("provider_id", "subject_id", "person", "role", "audience", "nonce",
                         "enrollment_id", "issuer_key_fingerprint", "issued_at", "expires_at")):
            raise ValueError("identity assertion contains blank or non-string claims")
        if not isinstance(signature_hex, str) or len(signature_hex) != 128:
            raise ValueError("Ed25519 signature must be 128 hexadecimal characters")
        try:
            signature = bytes.fromhex(signature_hex)
        except ValueError as exc:
            raise ValueError("identity signature is not valid hexadecimal") from exc
        with self.registry.connect() as db:
            provider = db.execute("SELECT * FROM identity_providers WHERE provider_id=? AND status='ACTIVE'",
                                  (claims["provider_id"],)).fetchone()
            challenge = db.execute("SELECT * FROM identity_challenges WHERE nonce=?",
                                   (claims["nonce"],)).fetchone()
        if provider is None or challenge is None or challenge["status"] != "PENDING":
            raise PermissionError("provider or pending challenge is missing, inactive, or already consumed")
        if (claims["audience"] != "DARZ-ISSUER-ENROLLMENT"
                or claims["enrollment_id"] != challenge["enrollment_id"]
                or claims["provider_id"] != challenge["provider_id"]
                or claims["issuer_key_fingerprint"] != challenge["key_fingerprint"]):
            raise PermissionError("identity assertion audience or challenge binding mismatch")
        from .issuer_enrollment import InstitutionalIssuerEnrollment
        enrollment = InstitutionalIssuerEnrollment(self.registry, self.key_manager)
        rows = [r for r in enrollment.list_enrollments() if r["enrollment_id"] == claims["enrollment_id"]]
        if len(rows) != 1 or claims["person"] != rows[0]["declared_person"] or claims["role"] != rows[0]["declared_role"]:
            raise PermissionError("identity provider claims do not match the reviewed authority declaration")
        now = datetime.now(timezone.utc)
        try:
            issued, expires = datetime.fromisoformat(claims["issued_at"]), datetime.fromisoformat(claims["expires_at"])
            if issued.tzinfo is None or expires.tzinfo is None or issued > now + timedelta(seconds=30):
                raise ValueError
            if expires <= now or expires > issued + timedelta(seconds=self.MAX_ASSERTION_SECONDS):
                raise ValueError
            challenge_expiry = datetime.fromisoformat(challenge["expires_at"])
            if now >= challenge_expiry:
                raise ValueError
        except (TypeError, ValueError) as exc:
            raise PermissionError("identity assertion or challenge is expired or has invalid time claims") from exc
        public_key = bytes.fromhex(provider["public_key_hex"])
        message = canonical(claims).encode("utf-8")
        if not self.signature_verifier.verify(public_key, message, signature):
            raise PermissionError("identity provider signature verification failed")
        with self.registry.connect() as db:
            binding = db.execute("SELECT * FROM issuer_identity_subject_bindings WHERE enrollment_id=?",
                                 (claims["enrollment_id"],)).fetchone()
        if binding is not None and (binding["provider_id"] != claims["provider_id"]
                or binding["subject_id"] != claims["subject_id"]
                or binding["person"] != claims["person"] or binding["role"] != claims["role"]):
            raise PermissionError("identity subject does not match the enrollment's previously bound subject")
        new_binding = None
        if binding is None:
            new_binding = {
                "enrollment_id": claims["enrollment_id"], "provider_id": claims["provider_id"],
                "subject_id": claims["subject_id"], "person": claims["person"],
                "role": claims["role"], "bound_at": utc_now(),
                "evidence_digest": rows[0]["evidence_digest"],
            }
        assertion_digest = hashlib.sha256(canonical(assertion).encode()).hexdigest()
        record = {
            "receipt_id": "IAR-" + secrets.token_hex(12).upper(),
            "enrollment_id": claims["enrollment_id"], "provider_id": claims["provider_id"],
            "subject_id": claims["subject_id"], "assertion_digest": assertion_digest,
            "key_fingerprint": claims["issuer_key_fingerprint"], "verified_at": utc_now(),
            "expires_at": claims["expires_at"], "status": "VERIFIED",
        }
        with self.registry.connect() as db:
            if new_binding is not None:
                db.execute("INSERT INTO issuer_identity_subject_bindings VALUES (?,?,?,?,?,?,?)",
                           tuple(new_binding.values()))
            cursor = db.execute("UPDATE identity_challenges SET status='CONSUMED' WHERE nonce=? AND status='PENDING'",
                                (claims["nonce"],))
            if cursor.rowcount != 1:
                raise PermissionError("identity challenge was concurrently consumed")
            db.execute("INSERT INTO identity_assertion_receipts VALUES (?,?,?,?,?,?,?,?,?)", tuple(record.values()))
        if new_binding is not None:
            self.registry.append_event("IDENTITY_SUBJECT_BINDING_CHANGED", {"record": new_binding})
        self.registry.append_event("IDENTITY_CHALLENGE_STATE_CHANGED", {
            "record": dict(challenge) | {"status": "CONSUMED"}})
        self.registry.append_event("IDENTITY_ASSERTION_STATE_CHANGED", {"record": record})
        return record | {"identity_authenticated": True, "provider_independently_validated": False}

    def current_receipt(self, enrollment_id: str) -> dict[str, Any] | None:
        self._integrity()
        with self.registry.connect() as db:
            row = db.execute("""SELECT r.*,
                COALESCE(p.status, o.status) AS provider_status
                FROM identity_assertion_receipts r
                LEFT JOIN identity_providers p ON p.provider_id=r.provider_id
                LEFT JOIN oidc_provider_configs o ON r.provider_id=('oidc:' || o.provider_id)
                WHERE r.enrollment_id=? AND r.status='VERIFIED'
                ORDER BY r.rowid DESC LIMIT 1""", (enrollment_id,)).fetchone()
            binding = db.execute("SELECT * FROM issuer_identity_subject_bindings WHERE enrollment_id=?",
                                 (enrollment_id,)).fetchone()
        if row is None or binding is None:
            return None
        record = dict(row)
        if (record["provider_status"] != "ACTIVE"
                or binding["provider_id"] != record["provider_id"]
                or binding["subject_id"] != record["subject_id"]
                or datetime.fromisoformat(record["expires_at"]) <= datetime.now(timezone.utc)):
            return None
        record.pop("provider_status", None)
        return record
