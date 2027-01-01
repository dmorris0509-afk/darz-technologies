from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from ..store import Registry, canonical, utc_now

_ID = re.compile(r"^[A-Z0-9][A-Z0-9_.-]{2,79}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class InstitutionalAuthorityRegistry:
    """Evidence-referenced, operator-declared authority and bounded delegation records."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS authority_records (
                authority_id TEXT PRIMARY KEY, person TEXT NOT NULL, role TEXT NOT NULL,
                scope TEXT NOT NULL, source_digest TEXT NOT NULL, valid_from TEXT NOT NULL,
                expires_at TEXT NOT NULL, delegated_by TEXT NOT NULL, status TEXT NOT NULL,
                recorded_at TEXT NOT NULL)""")

    def _integrity(self) -> None:
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before authority operations")
        with self.registry.connect() as db:
            rows = db.execute("SELECT * FROM authority_records").fetchall()
            events = db.execute("SELECT payload_json FROM events WHERE event_type IN ('AUTHORITY_DECLARED','AUTHORITY_REVOKED')").fetchall()
        event_payloads = []
        for event in events:
            try:
                event_payloads.append(json.loads(event["payload_json"]))
            except (TypeError, json.JSONDecodeError):
                raise RuntimeError("authority audit event payload is invalid")
        declared = [x for x in event_payloads if x.get("event_action") == "DECLARE"]
        revoked = [x for x in event_payloads if x.get("event_action") == "REVOKE"]
        issues = []
        for row in rows:
            item = dict(row)
            matches = [x for x in declared if x.get("authority_id") == item["authority_id"]]
            if len(matches) != 1:
                issues.append(item["authority_id"])
            else:
                source = {k: v for k, v in matches[0].items() if k != "event_action"}
                if source != item:
                    issues.append(item["authority_id"])
            revocations = [x for x in revoked if x.get("authority_id") == item["authority_id"]]
            if len(revocations) > 1:
                issues.append(item["authority_id"])
        if len(declared) != len(rows) or any(x.get("authority_id") not in {r["authority_id"] for r in rows} for x in revoked):
            issues.append("EVENT_COUNT_MISMATCH")
        if issues:
            raise RuntimeError("authority records do not match their audit events")

    @staticmethod
    def _timestamp(value: str, label: str) -> str:
        if not isinstance(value, str) or not value:
            raise ValueError(f"{label} must be an ISO-8601 timestamp with timezone")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"{label} must be an ISO-8601 timestamp with timezone") from exc
        if parsed.tzinfo is None:
            raise ValueError(f"{label} must include a timezone")
        return parsed.astimezone(timezone.utc).isoformat()

    def declare(self, person: str, role: str, scope: str, source_digest: str,
                valid_from: str, expires_at: str, declared_by: str,
                delegated_by: str = "") -> dict[str, Any]:
        fields = (person, role, scope, declared_by)
        if any(not isinstance(x, str) or not x.strip() or len(x.strip()) > 160 for x in fields):
            raise ValueError("person, role, scope, and declaring operator are required (max 160 chars)")
        if not isinstance(source_digest, str) or not _DIGEST.fullmatch(source_digest):
            raise ValueError("source_digest must be a lowercase SHA-256 digest")
        start, end = self._timestamp(valid_from, "valid_from"), self._timestamp(expires_at, "expires_at")
        if end <= start:
            raise ValueError("expires_at must be later than valid_from")
        self._integrity()
        with self.registry.connect() as db:
            if not db.execute("SELECT 1 FROM evidence WHERE digest=?", (source_digest,)).fetchone():
                raise ValueError("authority source digest is not registered evidence")
            if delegated_by:
                parent = db.execute("SELECT person, role, scope, status, valid_from, expires_at FROM authority_records WHERE authority_id=?", (delegated_by,)).fetchone()
                now = datetime.now(timezone.utc).isoformat()
                if parent is None or parent["status"] != "ACTIVE" or not parent["valid_from"] <= now < parent["expires_at"]:
                    raise PermissionError("delegating authority is not currently active")
                if not set(scope.casefold().split()).issubset(set(parent["scope"].casefold().split())):
                    raise PermissionError("delegated scope exceeds delegator scope")
                if end > parent["expires_at"]:
                    raise PermissionError("delegation cannot outlast delegator authority")
            record = {"authority_id": "AUTH-" + uuid.uuid4().hex[:16].upper(), "person": person.strip(),
                "role": role.strip(), "scope": scope.strip(), "source_digest": source_digest,
                "valid_from": start, "expires_at": end, "delegated_by": delegated_by,
                "status": "ACTIVE", "recorded_at": utc_now()}
            db.execute("INSERT INTO authority_records VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", tuple(record.values()))
        self.registry.append_event("AUTHORITY_DECLARED", record | {"event_action": "DECLARE"})
        return record | {"authority_basis": "OPERATOR_DECLARED_EVIDENCE_REFERENCED", "identity_authenticated": False}

    def revoke(self, authority_id: str, revoked_by: str, reason: str) -> dict[str, Any]:
        if not isinstance(authority_id, str) or not _ID.fullmatch(authority_id):
            raise ValueError("valid authority ID is required")
        if not all(isinstance(x, str) and x.strip() and len(x) <= 500 for x in (revoked_by, reason)):
            raise ValueError("revoked_by and reason are required (max 500 chars)")
        self._integrity()
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM authority_records WHERE authority_id=?", (authority_id,)).fetchone()
            if row is None:
                raise ValueError("authority record not found")
            record = dict(row)
            prior = db.execute("SELECT payload_json FROM events WHERE event_type='AUTHORITY_REVOKED'").fetchall()
            if any(json.loads(x["payload_json"]).get("authority_id") == authority_id for x in prior):
                raise ValueError("authority record is already revoked")
        event = record | {"event_action": "REVOKE", "revoked_by": revoked_by.strip(), "reason": reason.strip(), "revoked_at": utc_now()}
        self.registry.append_event("AUTHORITY_REVOKED", event)
        return {"authority_id": authority_id, "status": "REVOKED", "revoked_by": revoked_by.strip(), "reason": reason.strip(), "execution_authorized": False}

    def list_records(self, limit: int = 100) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        self._integrity()
        with self.registry.connect() as db:
            rows = db.execute("SELECT authority_id, person, role, scope, source_digest, valid_from, expires_at, delegated_by, status, recorded_at FROM authority_records ORDER BY recorded_at DESC LIMIT ?", (limit,)).fetchall()
            revocations = db.execute("SELECT payload_json FROM events WHERE event_type='AUTHORITY_REVOKED'").fetchall()
        revoked_ids = {json.loads(row["payload_json"]).get("authority_id") for row in revocations}
        return [dict(row) | {"status": "REVOKED" if row["authority_id"] in revoked_ids else "ACTIVE", "identity_authenticated": False} for row in rows]

    def assess(self) -> dict[str, Any]:
        records = self.list_records(500)
        now = datetime.now(timezone.utc).isoformat()
        active = [r for r in records if r["status"] == "ACTIVE" and r["valid_from"] <= now < r["expires_at"]]
        expired = [r["authority_id"] for r in records if r["status"] == "ACTIVE" and r["expires_at"] <= now]
        return {"engine": "DAR-Z Institutional Authority Registry", "version": "2.7",
            "status": "PASS" if not expired else "HOLD", "record_count": len(records),
            "currently_active_count": len(active), "expired_unrevoked_ids": expired,
            "authority_basis": "OPERATOR_DECLARED_EVIDENCE_REFERENCED",
            "identity_authentication": "NOT_ESTABLISHED", "delegation_chain_authentication": "NOT_ESTABLISHED",
            "execution_authorized": False}
