from __future__ import annotations

import hashlib
import hmac
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from ..store import Registry, canonical, utc_now


class SignedAuthorizationCredentials:
    """HMAC-signed, exact-action, expiring, one-use authorization credentials.

    Trust is rooted in issuer keys explicitly supplied by the operator. HMAC
    authenticates possession of a shared secret; it is not public-key identity
    proof and does not independently validate the issuer's real-world claims.
    """

    VERSION = "1.0"
    MAX_TTL_SECONDS = 300

    def __init__(self, registry: Registry, trusted_issuer_keys: dict[str, bytes]):
        if not isinstance(trusted_issuer_keys, dict) or not trusted_issuer_keys:
            raise ValueError("at least one explicitly trusted issuer key is required")
        for issuer, key in trusted_issuer_keys.items():
            if not isinstance(issuer, str) or not issuer.strip() or len(issuer) > 120:
                raise ValueError("issuer IDs must be non-empty strings of at most 120 characters")
            if not isinstance(key, bytes) or len(key) < 32:
                raise ValueError("each issuer HMAC key must contain at least 32 bytes")
        self.registry = registry
        self.keys = dict(trusted_issuer_keys)
        self.registry.initialize(seed_demo=False)
        with self.registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS execution_authorization_nonces (
                credential_id TEXT PRIMARY KEY, issuer_id TEXT NOT NULL,
                nonce TEXT NOT NULL UNIQUE, credential_digest TEXT NOT NULL,
                consumed_at TEXT NOT NULL)""")

    @staticmethod
    def _signature(payload: dict[str, Any], key: bytes) -> str:
        return hmac.new(key, canonical(payload).encode("utf-8"), hashlib.sha256).hexdigest()

    def issue(self, issuer_id: str, key: bytes, tool: str, argument_digest: str,
              *, identity_authenticated: bool, authority_verified: bool,
              evidence_verified: bool, enrollment_id: str, authority_id: str,
              authority_evidence_digest: str, identity_receipt_id: str,
              identity_assertion_digest: str, decision: str = "APPROVE",
              ttl_seconds: int = 120) -> dict[str, Any]:
        """Sign an enrollment-bound credential with a referenced identity receipt."""
        if self.keys.get(issuer_id) != key:
            raise PermissionError("issuer key is not configured as trusted")
        if not isinstance(tool, str) or not tool.strip() or len(tool) > 120:
            raise ValueError("valid exact tool name is required")
        if not isinstance(argument_digest, str) or len(argument_digest) != 64 or any(c not in "0123456789abcdef" for c in argument_digest):
            raise ValueError("argument_digest must be a lowercase SHA-256 digest")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= self.MAX_TTL_SECONDS:
            raise ValueError("ttl_seconds must be between 1 and 300")
        if decision not in {"APPROVE", "REJECT", "ESCALATE"}:
            raise ValueError("decision must be APPROVE, REJECT, or ESCALATE")
        if any(type(v) is not bool for v in (identity_authenticated, authority_verified, evidence_verified)):
            raise ValueError("verification claims must be booleans")
        if type(identity_authenticated) is not bool:
            raise ValueError("identity_authenticated must be a boolean")
        if not isinstance(identity_receipt_id, str) or not identity_receipt_id.strip():
            raise ValueError("verified identity receipt ID is required")
        if (not isinstance(identity_assertion_digest, str) or len(identity_assertion_digest) != 64
                or any(c not in "0123456789abcdef" for c in identity_assertion_digest)):
            raise ValueError("identity assertion digest must be lowercase SHA-256")
        if not all(isinstance(v, str) and v.strip() for v in (enrollment_id, authority_id)):
            raise ValueError("current issuer enrollment and authority IDs are required")
        if (not isinstance(authority_evidence_digest, str) or len(authority_evidence_digest) != 64
                or any(c not in "0123456789abcdef" for c in authority_evidence_digest)):
            raise ValueError("authority_evidence_digest must be a lowercase SHA-256 digest")
        if not isinstance(identity_receipt_id, str) or not identity_receipt_id.strip():
            raise ValueError("identity_receipt_id is required")
        if (not isinstance(identity_assertion_digest, str) or len(identity_assertion_digest) != 64
                or any(c not in "0123456789abcdef" for c in identity_assertion_digest)):
            raise ValueError("identity_assertion_digest must be a lowercase SHA-256 digest")
        issued = datetime.now(timezone.utc).replace(microsecond=0)
        payload = {
            "version": self.VERSION,
            "credential_id": "EAC-" + uuid.uuid4().hex,
            "issuer_id": issuer_id,
            "enrollment_id": enrollment_id,
            "authority_id": authority_id,
            "authority_evidence_digest": authority_evidence_digest,
            "identity_receipt_id": identity_receipt_id,
            "identity_assertion_digest": identity_assertion_digest,
            "nonce": uuid.uuid4().hex,
            "tool": tool,
            "argument_digest": argument_digest,
            "decision": decision,
            "identity_authenticated": identity_authenticated,
            "authority_verified": authority_verified,
            "evidence_verified": evidence_verified,
            "explicit_action_approval_required": True,
            "issued_at": issued.isoformat(),
            "expires_at": (issued + timedelta(seconds=ttl_seconds)).isoformat(),
        }
        return {"payload": payload, "signature": self._signature(payload, key)}

    def verify_and_consume(self, credential: dict[str, Any], tool: str,
                           argument_digest: str) -> dict[str, Any]:
        """Verify signature, exact action, expiry, claims, and one-use nonce."""
        if self.registry.verify().get("overall") != "PASS":
            return {"status": "HOLD", "reason": "registry_integrity_not_pass"}
        if not isinstance(credential, dict) or set(credential) != {"payload", "signature"}:
            return {"status": "HOLD", "reason": "invalid_credential_shape"}
        payload, signature = credential["payload"], credential["signature"]
        if not isinstance(payload, dict) or not isinstance(signature, str):
            return {"status": "HOLD", "reason": "invalid_credential_shape"}
        required = {
            "version", "credential_id", "issuer_id", "enrollment_id", "authority_id",
            "authority_evidence_digest", "identity_receipt_id", "identity_assertion_digest",
            "nonce", "tool",
            "argument_digest", "decision", "identity_authenticated",
            "authority_verified", "evidence_verified",
            "explicit_action_approval_required", "issued_at", "expires_at",
        }
        if set(payload) != required or payload.get("version") != self.VERSION:
            return {"status": "HOLD", "reason": "unsupported_or_incomplete_payload"}
        if (not all(isinstance(payload.get(k), str) and payload[k]
                    for k in ("enrollment_id", "authority_id"))
                or not isinstance(payload.get("authority_evidence_digest"), str)
                or len(payload["authority_evidence_digest"]) != 64):
            return {"status": "HOLD", "reason": "invalid_enrollment_binding"}
        key = self.keys.get(payload.get("issuer_id"))
        if key is None or not hmac.compare_digest(self._signature(payload, key), signature):
            return {"status": "HOLD", "reason": "signature_invalid_or_issuer_untrusted"}
        if payload.get("tool") != tool or payload.get("argument_digest") != argument_digest:
            return {"status": "HOLD", "reason": "exact_action_mismatch"}
        if (payload.get("decision") != "APPROVE"
                or payload.get("identity_authenticated") is not True
                or payload.get("authority_verified") is not True
                or payload.get("evidence_verified") is not True
                or payload.get("explicit_action_approval_required") is not True):
            return {"status": "HOLD", "reason": "required_authorization_claim_missing"}
        try:
            issued = datetime.fromisoformat(payload["issued_at"])
            expires = datetime.fromisoformat(payload["expires_at"])
            now = datetime.now(timezone.utc)
            if issued.tzinfo is None or expires.tzinfo is None:
                raise ValueError("timezone required")
            lifetime = (expires - issued).total_seconds()
            if issued > now + timedelta(seconds=30) or expires <= now or not 1 <= lifetime <= self.MAX_TTL_SECONDS:
                return {"status": "HOLD", "reason": "credential_expired_or_time_invalid"}
        except (TypeError, ValueError, OverflowError):
            return {"status": "HOLD", "reason": "credential_time_invalid"}
        if not all(isinstance(payload.get(k), str) and payload[k] for k in ("credential_id", "nonce")):
            return {"status": "HOLD", "reason": "credential_identifier_missing"}
        digest = hashlib.sha256(canonical(credential).encode("utf-8")).hexdigest()
        consumed_at = utc_now()
        try:
            with self.registry.connect() as db:
                db.execute("INSERT INTO execution_authorization_nonces VALUES (?, ?, ?, ?, ?)",
                           (payload["credential_id"], payload["issuer_id"], payload["nonce"], digest, consumed_at))
        except sqlite3.IntegrityError:
            return {"status": "HOLD", "reason": "credential_replayed"}
        self.registry.append_event("EXECUTION_AUTHORIZATION_CREDENTIAL_CONSUMED", {
            "credential_id": payload["credential_id"], "issuer_id": payload["issuer_id"],
            "credential_digest": digest, "tool": tool, "argument_digest": argument_digest,
            "consumed_at": consumed_at,
        })
        return {
            "status": "AUTHORIZED_FOR_EXACT_ACTION",
            "tool": tool,
            "argument_digest": argument_digest,
            "identity_authenticated": True,
            "authority_verified": True,
            "evidence_verified": True,
            "decision": "APPROVE",
            "explicit_action_approval_required": True,
            "credential_id": payload["credential_id"],
            "issuer_id": payload["issuer_id"],
            "credential_digest": digest,
        }
