from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from ..store import Registry, canonical, utc_now


class InstitutionalIssuerEnrollment:
    """Evidence-bound issuer enrollment with explicit, separate human review.

    Identity is operator-declared only. This module never authenticates a person.
    """

    VERSION = "1.0"
    STATUSES = {"PENDING_REVIEW", "ENROLLED", "REJECTED", "SUSPENDED", "REVOKED"}

    def __init__(self, registry: Registry, key_manager: Any):
        self.registry = registry
        self.key_manager = key_manager
        registry.initialize(seed_demo=False)
        with registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS issuer_enrollments (
                enrollment_id TEXT PRIMARY KEY, issuer_id TEXT NOT NULL,
                key_id TEXT NOT NULL, key_fingerprint TEXT NOT NULL,
                authority_id TEXT NOT NULL, evidence_digest TEXT NOT NULL,
                allowed_tools_json TEXT NOT NULL, declared_person TEXT NOT NULL,
                declared_role TEXT NOT NULL, requested_by TEXT NOT NULL,
                status TEXT NOT NULL, created_at TEXT NOT NULL,
                reviewed_by TEXT, reviewed_at TEXT, review_note TEXT)""")

    def _integrity(self) -> None:
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before issuer enrollment operations")
        with self.registry.connect() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM issuer_enrollments ORDER BY rowid")]
            events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='ISSUER_ENROLLMENT_STATE_CHANGED' ORDER BY seq")]
        latest = {}
        for event in events:
            record = event.get("record")
            if not isinstance(record, dict):
                raise RuntimeError("issuer enrollment event is malformed")
            latest[record.get("enrollment_id")] = record
        actual = {r["enrollment_id"]: r for r in rows}
        if latest != actual:
            raise RuntimeError("issuer enrollment records do not match their audit events")

    def _authority(self, authority_id: str) -> dict[str, Any]:
        from .authority_registry import InstitutionalAuthorityRegistry
        authority = InstitutionalAuthorityRegistry(self.registry)
        records = authority.list_records(500)
        matches = [r for r in records if r["authority_id"] == authority_id]
        if len(matches) != 1:
            raise PermissionError("authority record is missing or ambiguous")
        record = matches[0]
        now = datetime.now(timezone.utc)
        start = datetime.fromisoformat(record["valid_from"])
        end = datetime.fromisoformat(record["expires_at"])
        if record["status"] != "ACTIVE" or not start <= now < end:
            raise PermissionError("authority record is revoked, not yet valid, or expired")
        return record

    def _evidence(self, digest: str) -> None:
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("evidence_digest must be a lowercase SHA-256 digest")
        with self.registry.connect() as db:
            row = db.execute("SELECT relative_path FROM evidence WHERE digest=?", (digest,)).fetchone()
        if row is None:
            raise PermissionError("authority evidence digest is not registered")
        path = self.registry.evidence_dir / row["relative_path"]
        try:
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as exc:
            raise PermissionError("authority evidence bytes are unavailable") from exc
        if actual != digest:
            raise PermissionError("authority evidence bytes do not match the registered digest")

    def enroll(self, issuer_id: str, key_id: str, authority_id: str,
               allowed_tools: list[str], requested_by: str) -> dict[str, Any]:
        self._integrity()
        if not isinstance(requested_by, str) or not requested_by.strip() or len(requested_by) > 120:
            raise ValueError("requested_by is required (max 120 characters)")
        if not isinstance(allowed_tools, list) or not allowed_tools or len(allowed_tools) > 50:
            raise ValueError("allowed_tools must contain 1 to 50 exact tool names")
        if any(not isinstance(x, str) or not x.strip() or len(x) > 120 for x in allowed_tools):
            raise ValueError("each allowed tool must be a non-empty exact tool name")
        if len(set(allowed_tools)) != len(allowed_tools):
            raise ValueError("allowed_tools cannot contain duplicates")
        keys = [r for r in self.key_manager.list_keys(issuer_id) if r["key_id"] == key_id and r["status"] == "ACTIVE"]
        if len(keys) != 1:
            raise PermissionError("enrollment requires one active issuer key")
        secret = self.key_manager.active_keys().get(issuer_id)
        if secret is None or hashlib.sha256(secret).hexdigest() != keys[0]["fingerprint"]:
            raise PermissionError("issuer key fingerprint does not match active Keychain secret")
        authority = self._authority(authority_id)
        self._evidence(authority["source_digest"])
        authority_scope = set(authority["scope"].split())
        if not set(allowed_tools).issubset(authority_scope):
            raise PermissionError("requested exact-tool scope exceeds the authority record scope")
        with self.registry.connect() as db:
            existing = db.execute(
                "SELECT 1 FROM issuer_enrollments WHERE issuer_id=? AND status IN ('PENDING_REVIEW','ENROLLED')",
                (issuer_id,)).fetchone()
            if existing:
                raise ValueError("issuer already has a pending or enrolled record")
            record = {
                "enrollment_id": "IEN-" + uuid.uuid4().hex[:16].upper(),
                "issuer_id": issuer_id, "key_id": key_id,
                "key_fingerprint": keys[0]["fingerprint"],
                "authority_id": authority_id, "evidence_digest": authority["source_digest"],
                "allowed_tools_json": canonical(sorted(allowed_tools)),
                "declared_person": authority["person"], "declared_role": authority["role"],
                "requested_by": requested_by.strip(), "status": "PENDING_REVIEW",
                "created_at": utc_now(), "reviewed_by": None, "reviewed_at": None,
                "review_note": None,
            }
            db.execute("INSERT INTO issuer_enrollments VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       tuple(record.values()))
        self.registry.append_event("ISSUER_ENROLLMENT_STATE_CHANGED", {"record": record})
        return record | {"identity_authentication": "NOT_ESTABLISHED"}

    def review(self, enrollment_id: str, decision: str, reviewer: str, note: str) -> dict[str, Any]:
        self._integrity()
        if decision not in {"APPROVE", "REJECT"}:
            raise ValueError("decision must be APPROVE or REJECT")
        if not all(isinstance(x, str) and x.strip() and len(x) <= 500 for x in (reviewer, note)):
            raise ValueError("reviewer and note are required (max 500 characters)")
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM issuer_enrollments WHERE enrollment_id=?", (enrollment_id,)).fetchone()
        if row is None:
            raise ValueError("issuer enrollment not found")
        current = dict(row)
        if current["status"] != "PENDING_REVIEW":
            raise ValueError("only pending enrollment can be reviewed")
        if reviewer.strip() == current["requested_by"]:
            raise PermissionError("requester cannot review their own issuer enrollment")
        if decision == "APPROVE":
            authority = self._authority(current["authority_id"])
            self._evidence(current["evidence_digest"])
            keys = [r for r in self.key_manager.list_keys(current["issuer_id"])
                    if r["key_id"] == current["key_id"] and r["status"] == "ACTIVE"]
            secret = self.key_manager.active_keys().get(current["issuer_id"])
            if len(keys) != 1 or secret is None or hashlib.sha256(secret).hexdigest() != current["key_fingerprint"]:
                raise PermissionError("enrolled key is no longer active or fingerprint-matched")
            if authority["source_digest"] != current["evidence_digest"]:
                raise PermissionError("authority evidence digest changed")
        updated = current | {"status": "ENROLLED" if decision == "APPROVE" else "REJECTED",
                             "reviewed_by": reviewer.strip(), "reviewed_at": utc_now(),
                             "review_note": note.strip()}
        with self.registry.connect() as db:
            db.execute("""UPDATE issuer_enrollments SET status=?, reviewed_by=?, reviewed_at=?, review_note=?
                          WHERE enrollment_id=? AND status='PENDING_REVIEW'""",
                       (updated["status"], updated["reviewed_by"], updated["reviewed_at"],
                        updated["review_note"], enrollment_id))
            if db.total_changes != 1:
                raise RuntimeError("enrollment state changed during review")
        self.registry.append_event("ISSUER_ENROLLMENT_STATE_CHANGED", {"record": updated})
        return updated | {"identity_authentication": "NOT_ESTABLISHED", "execution_authorized": False}

    def change_status(self, enrollment_id: str, action: str, actor: str, note: str) -> dict[str, Any]:
        self._integrity()
        targets = {"SUSPEND": "SUSPENDED", "REVOKE": "REVOKED"}
        if action not in targets:
            raise ValueError("action must be SUSPEND or REVOKE")
        if not all(isinstance(x, str) and x.strip() and len(x) <= 500 for x in (actor, note)):
            raise ValueError("actor and note are required (max 500 characters)")
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM issuer_enrollments WHERE enrollment_id=?", (enrollment_id,)).fetchone()
        if row is None:
            raise ValueError("issuer enrollment not found")
        current = dict(row)
        if current["status"] != "ENROLLED":
            raise ValueError("only an enrolled issuer can be suspended or revoked")
        updated = current | {"status": targets[action], "reviewed_by": actor.strip(),
                             "reviewed_at": utc_now(), "review_note": note.strip()}
        with self.registry.connect() as db:
            db.execute("""UPDATE issuer_enrollments SET status=?, reviewed_by=?, reviewed_at=?, review_note=?
                          WHERE enrollment_id=? AND status='ENROLLED'""",
                       (updated["status"], updated["reviewed_by"], updated["reviewed_at"],
                        updated["review_note"], enrollment_id))
            if db.total_changes != 1:
                raise RuntimeError("enrollment state changed during status update")
        self.registry.append_event("ISSUER_ENROLLMENT_STATE_CHANGED", {"record": updated})
        return updated | {"identity_authentication": "NOT_ESTABLISHED", "execution_authorized": False}

    def list_enrollments(self) -> list[dict[str, Any]]:
        self._integrity()
        with self.registry.connect() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM issuer_enrollments ORDER BY rowid")]
        for row in rows:
            row["allowed_tools"] = json.loads(row.pop("allowed_tools_json"))
            row["identity_authentication"] = "NOT_ESTABLISHED"
        return rows

    def authorize_issuance(self, issuer_id: str, tool: str) -> dict[str, Any]:
        self._integrity()
        rows = [r for r in self.list_enrollments()
                if r["issuer_id"] == issuer_id and r["status"] == "ENROLLED"]
        if len(rows) != 1:
            raise PermissionError("issuer does not have exactly one enrolled authority record")
        row = rows[0]
        authority = self._authority(row["authority_id"])
        self._evidence(row["evidence_digest"])
        keys = [r for r in self.key_manager.list_keys(issuer_id)
                if r["key_id"] == row["key_id"] and r["status"] == "ACTIVE"]
        secret = self.key_manager.active_keys().get(issuer_id)
        if len(keys) != 1 or secret is None or hashlib.sha256(secret).hexdigest() != row["key_fingerprint"]:
            raise PermissionError("enrolled issuer key is inactive or fingerprint mismatch")
        if authority["source_digest"] != row["evidence_digest"]:
            raise PermissionError("authority evidence binding mismatch")
        if tool not in row["allowed_tools"]:
            raise PermissionError("exact tool is outside enrolled issuer scope")
        return {"enrollment_id": row["enrollment_id"], "authority_id": row["authority_id"],
                "evidence_digest": row["evidence_digest"], "key_id": row["key_id"],
                "tool": tool, "authority_verified": True, "evidence_verified": True,
                "identity_authenticated": False, "explicit_action_approval_required": True}

    def issue_credential(self, issuer_id: str, tool: str, argument_digest: str,
                         ttl_seconds: int = 120) -> dict[str, Any]:
        binding = self.authorize_issuance(issuer_id, tool)
        from .identity_authentication import IdentityAssertionVerifier
        identity = IdentityAssertionVerifier(self.registry, self.key_manager)
        receipt = identity.current_receipt(binding["enrollment_id"])
        key_records = [r for r in self.key_manager.list_keys(issuer_id)
                       if r["key_id"] == binding["key_id"] and r["status"] == "ACTIVE"]
        if receipt is None or len(key_records) != 1 or receipt["key_fingerprint"] != key_records[0]["fingerprint"]:
            raise PermissionError("a current independently signed identity assertion is required")
        keys = self.key_manager.active_keys()
        from .authorization_credentials import SignedAuthorizationCredentials
        signer = SignedAuthorizationCredentials(self.registry, keys)
        return signer.issue(
            issuer_id, keys[issuer_id], tool, argument_digest,
            identity_authenticated=True, authority_verified=True, evidence_verified=True,
            enrollment_id=binding["enrollment_id"], authority_id=binding["authority_id"],
            authority_evidence_digest=binding["evidence_digest"],
            identity_receipt_id=receipt["receipt_id"],
            identity_assertion_digest=receipt["assertion_digest"], ttl_seconds=ttl_seconds)
