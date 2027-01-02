from __future__ import annotations

import ctypes
import hashlib
import secrets
import sys
from typing import Any, Protocol

from ..store import Registry, canonical, utc_now
from .authorization_credentials import SignedAuthorizationCredentials


class SecretStore(Protocol):
    def set(self, account: str, secret: bytes) -> None: ...
    def get(self, account: str) -> bytes | None: ...
    def delete(self, account: str) -> None: ...


class MacOSKeychainSecretStore:
    """Store issuer secrets in the user's default macOS Keychain.

    Uses Security.framework directly so key bytes are never placed in command
    arguments, environment variables, SQLite, or application log output.
    """

    SERVICE = "com.darz.technologies.execution-authorization"

    def __init__(self):
        if sys.platform != "darwin":
            raise RuntimeError("macOS Keychain is available only on macOS")
        self.security = ctypes.CDLL(
            "/System/Library/Frameworks/Security.framework/Security"
        )
        self._configure()

    def _configure(self) -> None:
        c = self.security
        c.SecKeychainFindGenericPassword.argtypes = [
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p,
            ctypes.c_uint32, ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        c.SecKeychainFindGenericPassword.restype = ctypes.c_int32
        c.SecKeychainAddGenericPassword.argtypes = [
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p,
            ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        ]
        c.SecKeychainAddGenericPassword.restype = ctypes.c_int32
        c.SecKeychainItemModifyAttributesAndData.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
        ]
        c.SecKeychainItemModifyAttributesAndData.restype = ctypes.c_int32
        c.SecKeychainItemDelete.argtypes = [ctypes.c_void_p]
        c.SecKeychainItemDelete.restype = ctypes.c_int32
        c.SecKeychainItemFreeContent.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        c.SecKeychainItemFreeContent.restype = ctypes.c_int32

    @staticmethod
    def _account(account: str) -> bytes:
        if not isinstance(account, str) or not account or len(account) > 240:
            raise ValueError("valid Keychain account identifier is required")
        return account.encode("utf-8")

    def get(self, account: str) -> bytes | None:
        account_b = self._account(account)
        length, data, item = ctypes.c_uint32(), ctypes.c_void_p(), ctypes.c_void_p()
        status = self.security.SecKeychainFindGenericPassword(
            None, len(self.SERVICE), self.SERVICE.encode(), len(account_b),
            account_b, ctypes.byref(length), ctypes.byref(data), ctypes.byref(item))
        if status == -25300:  # errSecItemNotFound
            return None
        if status != 0:
            raise RuntimeError(f"Keychain lookup failed with OSStatus {status}")
        try:
            return ctypes.string_at(data, length.value)
        finally:
            self.security.SecKeychainItemFreeContent(None, data)

    def set(self, account: str, secret: bytes) -> None:
        account_b = self._account(account)
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("issuer secret must contain at least 32 bytes")
        secret_buffer = ctypes.create_string_buffer(secret)
        item = ctypes.c_void_p()
        status = self.security.SecKeychainAddGenericPassword(
            None, len(self.SERVICE), self.SERVICE.encode(), len(account_b),
            account_b, len(secret), ctypes.cast(secret_buffer, ctypes.c_void_p),
            ctypes.byref(item))
        if status == -25299:  # errSecDuplicateItem; update the existing item.
            length, data, found = ctypes.c_uint32(), ctypes.c_void_p(), ctypes.c_void_p()
            lookup = self.security.SecKeychainFindGenericPassword(
                None, len(self.SERVICE), self.SERVICE.encode(), len(account_b),
                account_b, ctypes.byref(length), ctypes.byref(data), ctypes.byref(found))
            if lookup != 0:
                raise RuntimeError(f"Keychain update lookup failed with OSStatus {lookup}")
            self.security.SecKeychainItemFreeContent(None, data)
            status = self.security.SecKeychainItemModifyAttributesAndData(
                found, None, len(secret), ctypes.cast(secret_buffer, ctypes.c_void_p))
        if status != 0:
            raise RuntimeError(f"Keychain write failed with OSStatus {status}")

    def delete(self, account: str) -> None:
        account_b = self._account(account)
        length, data, item = ctypes.c_uint32(), ctypes.c_void_p(), ctypes.c_void_p()
        status = self.security.SecKeychainFindGenericPassword(
            None, len(self.SERVICE), self.SERVICE.encode(), len(account_b),
            account_b, ctypes.byref(length), ctypes.byref(data), ctypes.byref(item))
        if status == -25300:
            return
        if status != 0:
            raise RuntimeError(f"Keychain lookup failed with OSStatus {status}")
        self.security.SecKeychainItemFreeContent(None, data)
        status = self.security.SecKeychainItemDelete(item)
        if status != 0:
            raise RuntimeError(f"Keychain delete failed with OSStatus {status}")


class IssuerKeyManager:
    """Registry-backed issuer lifecycle with secret bytes held in macOS Keychain."""

    VERSION = "1.0"

    def __init__(self, registry: Registry, secret_store: SecretStore):
        self.registry = registry
        self.secret_store = secret_store
        self.registry.initialize(seed_demo=False)
        with self.registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS authorization_issuer_keys (
                issuer_id TEXT NOT NULL, key_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL, status TEXT NOT NULL,
                created_at TEXT NOT NULL, retired_at TEXT,
                PRIMARY KEY (issuer_id, key_id))""")

    @staticmethod
    def _account(issuer_id: str, key_id: str) -> str:
        return f"darz-auth:{issuer_id}:{key_id}"

    def _verify(self) -> None:
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before issuer key operations")
        with self.registry.connect() as db:
            rows = [dict(r) for r in db.execute(
                "SELECT * FROM authorization_issuer_keys ORDER BY rowid")]
            events = [r["payload_json"] for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='AUTHORIZATION_ISSUER_KEY_STATE_CHANGED' ORDER BY seq")]
        import json
        event_rows = [json.loads(value) for value in events]
        latest: dict[tuple[str, str], dict[str, Any]] = {}
        for event in event_rows:
            record = event.get("record")
            if not isinstance(record, dict):
                raise RuntimeError("issuer key audit event has no record")
            latest[(record.get("issuer_id"), record.get("key_id"))] = record
        expected_rows = {(r["issuer_id"], r["key_id"]): {
            k: r[k] for k in ("issuer_id", "key_id", "fingerprint", "status", "created_at", "retired_at")
        } for r in rows}
        if expected_rows != latest:
            raise RuntimeError("issuer key metadata does not match its latest audit events")

    def _record(self, record: dict[str, Any]) -> None:
        with self.registry.connect() as db:
            db.execute("INSERT INTO authorization_issuer_keys VALUES (?, ?, ?, ?, ?, ?)",
                       tuple(record[k] for k in (
                           "issuer_id", "key_id", "fingerprint", "status", "created_at", "retired_at")))
        self.registry.append_event("AUTHORIZATION_ISSUER_KEY_STATE_CHANGED", {
            "record": record, "secret_material_stored_in": "MACOS_KEYCHAIN",
            "secret_material_in_registry": False,
        })

    def list_keys(self, issuer_id: str | None = None) -> list[dict[str, Any]]:
        self._verify()
        with self.registry.connect() as db:
            if issuer_id is None:
                rows = db.execute("SELECT * FROM authorization_issuer_keys ORDER BY rowid").fetchall()
            else:
                rows = db.execute("SELECT * FROM authorization_issuer_keys WHERE issuer_id=? ORDER BY rowid",
                                  (issuer_id,)).fetchall()
        return [dict(row) for row in rows]

    def create(self, issuer_id: str) -> dict[str, Any]:
        self._verify()
        if not isinstance(issuer_id, str) or not issuer_id.strip() or len(issuer_id) > 120:
            raise ValueError("issuer_id must be a non-empty string of at most 120 characters")
        issuer_id = issuer_id.strip()
        if any(row["status"] == "ACTIVE" for row in self.list_keys(issuer_id)):
            raise ValueError("issuer already has an active key; use rotate")
        key_id = "KEY-" + secrets.token_hex(8).upper()
        secret = secrets.token_bytes(32)
        record = {"issuer_id": issuer_id, "key_id": key_id,
                  "fingerprint": hashlib.sha256(secret).hexdigest(),
                  "status": "ACTIVE", "created_at": utc_now(), "retired_at": None}
        self.secret_store.set(self._account(issuer_id, key_id), secret)
        try:
            self._record(record)
        except Exception:
            self.secret_store.delete(self._account(issuer_id, key_id))
            raise
        return record.copy()

    def rotate(self, issuer_id: str) -> dict[str, Any]:
        self._verify()
        active = [row for row in self.list_keys(issuer_id) if row["status"] == "ACTIVE"]
        if len(active) != 1:
            raise RuntimeError("rotation requires exactly one active issuer key")
        old = active[0]
        key_id = "KEY-" + secrets.token_hex(8).upper()
        secret = secrets.token_bytes(32)
        now = utc_now()
        new = {"issuer_id": issuer_id, "key_id": key_id,
               "fingerprint": hashlib.sha256(secret).hexdigest(),
               "status": "ACTIVE", "created_at": now, "retired_at": None}
        self.secret_store.set(self._account(issuer_id, key_id), secret)
        try:
            retired = old | {"status": "ROTATED", "retired_at": now}
            with self.registry.connect() as db:
                db.execute("UPDATE authorization_issuer_keys SET status='ROTATED', retired_at=? WHERE issuer_id=? AND key_id=? AND status='ACTIVE'",
                           (now, issuer_id, old["key_id"]))
                if db.total_changes != 1:
                    raise RuntimeError("active issuer key changed during rotation")
            self.registry.append_event("AUTHORIZATION_ISSUER_KEY_STATE_CHANGED", {
                "record": retired, "secret_material_stored_in": "MACOS_KEYCHAIN",
                "secret_material_in_registry": False,
            })
            self._record(new)
        except Exception:
            self.secret_store.delete(self._account(issuer_id, key_id))
            raise
        self.secret_store.delete(self._account(issuer_id, old["key_id"]))
        return new.copy()

    def revoke(self, issuer_id: str, key_id: str) -> dict[str, Any]:
        self._verify()
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM authorization_issuer_keys WHERE issuer_id=? AND key_id=?",
                             (issuer_id, key_id)).fetchone()
        if row is None:
            raise ValueError("issuer key not found")
        current = dict(row)
        if current["status"] != "ACTIVE":
            raise ValueError("only an active issuer key can be revoked")
        retired_at = utc_now()
        updated = current | {"status": "REVOKED", "retired_at": retired_at}
        with self.registry.connect() as db:
            db.execute("UPDATE authorization_issuer_keys SET status='REVOKED', retired_at=? WHERE issuer_id=? AND key_id=? AND status='ACTIVE'",
                       (retired_at, issuer_id, key_id))
            if db.total_changes != 1:
                raise RuntimeError("issuer key changed during revocation")
        self.registry.append_event("AUTHORIZATION_ISSUER_KEY_STATE_CHANGED", {
            "record": updated, "secret_material_stored_in": "MACOS_KEYCHAIN",
            "secret_material_in_registry": False,
        })
        self.secret_store.delete(self._account(issuer_id, key_id))
        return updated

    def active_keys(self) -> dict[str, bytes]:
        self._verify()
        active: dict[str, bytes] = {}
        for row in self.list_keys():
            if row["status"] != "ACTIVE":
                continue
            secret = self.secret_store.get(self._account(row["issuer_id"], row["key_id"]))
            if secret is None or hashlib.sha256(secret).hexdigest() != row["fingerprint"]:
                raise RuntimeError("active issuer key is missing or its fingerprint does not match Keychain")
            if row["issuer_id"] in active:
                raise RuntimeError("issuer has multiple active keys")
            active[row["issuer_id"]] = secret
        return active

    def issue_credential(self, issuer_id: str, tool: str, argument_digest: str,
                         *, ttl_seconds: int = 120) -> dict[str, Any]:
        """Issue only through a currently reviewed evidence-bound enrollment."""
        from .issuer_enrollment import InstitutionalIssuerEnrollment
        enrollment = InstitutionalIssuerEnrollment(self.registry, self)
        return enrollment.issue_credential(issuer_id, tool, argument_digest, ttl_seconds)

    def verify_and_consume(self, credential: dict[str, Any], tool: str,
                           argument_digest: str) -> dict[str, Any]:
        try:
            keys = self.active_keys()
            if not keys:
                return {"status": "HOLD", "reason": "no_active_trusted_issuer_keys"}
            if not isinstance(credential, dict) or not isinstance(credential.get("payload"), dict):
                return {"status": "HOLD", "reason": "invalid_credential_shape"}
            payload = credential["payload"]
            from .issuer_enrollment import InstitutionalIssuerEnrollment
            enrollment = InstitutionalIssuerEnrollment(self.registry, self)
            binding = enrollment.authorize_issuance(payload.get("issuer_id"), tool)
            if (payload.get("enrollment_id") != binding["enrollment_id"]
                    or payload.get("authority_id") != binding["authority_id"]
                    or payload.get("authority_evidence_digest") != binding["evidence_digest"]):
                return {"status": "HOLD", "reason": "issuer_enrollment_binding_mismatch"}
            from .identity_authentication import IdentityAssertionVerifier
            identity = IdentityAssertionVerifier(self.registry, self)
            receipt = identity.current_receipt(binding["enrollment_id"])
            if (receipt is None or payload.get("identity_authenticated") is not True
                    or payload.get("identity_receipt_id") != receipt["receipt_id"]
                    or payload.get("identity_assertion_digest") != receipt["assertion_digest"]):
                return {"status": "HOLD", "reason": "current_independent_identity_assertion_required"}
            verifier = SignedAuthorizationCredentials(self.registry, keys)
            return verifier.verify_and_consume(credential, tool, argument_digest)
        except Exception:
            return {"status": "HOLD", "reason": "issuer_key_management_integrity_or_keychain_failure"}
