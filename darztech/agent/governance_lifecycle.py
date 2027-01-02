from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from ..store import Registry, canonical, utc_now

_ID = re.compile(r"^[A-Z0-9][A-Z0-9_.-]{2,79}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class GovernanceLifecycleEngine:
    """Append-only policy lifecycle, succession, and evidence review intelligence."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS governance_lifecycle (
                lifecycle_id TEXT PRIMARY KEY, record_type TEXT NOT NULL, subject_id TEXT NOT NULL,
                action TEXT NOT NULL, source_digest TEXT NOT NULL, actor TEXT NOT NULL,
                details_json TEXT NOT NULL, recorded_at TEXT NOT NULL)""")

    def _integrity(self) -> None:
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before lifecycle operations")
        with self.registry.connect() as db:
            rows = db.execute("SELECT * FROM governance_lifecycle").fetchall()
            events = db.execute("SELECT payload_json FROM events WHERE event_type='GOVERNANCE_LIFECYCLE_RECORDED'").fetchall()
        payloads = [json.loads(row["payload_json"]) for row in events]
        if len(rows) != len(payloads):
            raise RuntimeError("lifecycle record and event counts differ")
        for row in rows:
            item = dict(row)
            matches = [p for p in payloads if p.get("lifecycle_id") == item["lifecycle_id"]]
            if len(matches) != 1 or {k: v for k, v in matches[0].items() if k != "event_action"} != item:
                raise RuntimeError("lifecycle record does not match its audit event")

    def _record(self, record_type: str, subject_id: str, action: str,
                source_digest: str, actor: str, details: dict[str, Any]) -> dict[str, Any]:
        if not _ID.fullmatch(subject_id or ""):
            raise ValueError("subject ID must be a valid 3-80 character identifier")
        if not isinstance(source_digest, str) or not _DIGEST.fullmatch(source_digest):
            raise ValueError("source_digest must be a lowercase SHA-256 digest")
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 160:
            raise ValueError("actor is required (max 160 chars)")
        self._integrity()
        with self.registry.connect() as db:
            if not db.execute("SELECT 1 FROM evidence WHERE digest=?", (source_digest,)).fetchone():
                raise ValueError("lifecycle action requires registered evidence")
            record = {"lifecycle_id": "LIFE-" + uuid.uuid4().hex[:16].upper(),
                "record_type": record_type, "subject_id": subject_id, "action": action,
                "source_digest": source_digest, "actor": actor.strip(),
                "details_json": canonical(details), "recorded_at": utc_now()}
            db.execute("INSERT INTO governance_lifecycle VALUES (?, ?, ?, ?, ?, ?, ?, ?)", tuple(record.values()))
        event = self.registry.append_event("GOVERNANCE_LIFECYCLE_RECORDED", record | {"event_action": "RECORD"})
        return record | {"event_hash": event["event_hash"]}

    def policy_transition(self, policy_id: str, version: int, action: str,
                          source_digest: str, actor: str, reason: str) -> dict[str, Any]:
        policy_id = policy_id.strip().upper() if isinstance(policy_id, str) else ""
        if not _ID.fullmatch(policy_id) or not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise ValueError("valid policy ID and positive version are required")
        action = action.strip().upper() if isinstance(action, str) else ""
        allowed = {"SUSPEND", "RETIRE", "REACTIVATE"}
        if action not in allowed or not isinstance(reason, str) or not reason.strip():
            raise ValueError("action must be SUSPEND, RETIRE, or REACTIVATE and reason is required")
        self._integrity()
        with self.registry.connect() as db:
            if not db.execute("SELECT 1 FROM governance_policies WHERE policy_id=? AND version=?", (policy_id, version)).fetchone():
                raise ValueError("policy version is not registered")
        prior = [r for r in self.list_records() if r["record_type"] == "POLICY" and r["subject_id"] == f"{policy_id}-{version}"]
        last_action = prior[-1]["action"] if prior else "ACTIVE"
        current = {"SUSPEND": "SUSPENDED", "RETIRE": "RETIRED", "REACTIVATE": "REACTIVATED"}.get(last_action, last_action)
        valid = {"SUSPEND": {"ACTIVE", "REACTIVATED"}, "RETIRE": {"ACTIVE", "REACTIVATED", "SUSPENDED"}, "REACTIVATE": {"SUSPENDED"}}
        if current not in valid[action]:
            raise ValueError(f"cannot {action.lower()} policy from state {current}")
        return self._record("POLICY", f"{policy_id}-{version}", action, source_digest, actor, {"policy_id": policy_id, "version": version, "reason": reason.strip()})

    def succession(self, authority_id: str, successor_person: str, successor_role: str,
                   source_digest: str, actor: str, reason: str) -> dict[str, Any]:
        if not _ID.fullmatch(authority_id or "") or not all(isinstance(x, str) and x.strip() for x in (successor_person, successor_role, reason)):
            raise ValueError("authority ID, successor person, role, and reason are required")
        self._integrity()
        with self.registry.connect() as db:
            parent = db.execute("SELECT authority_id, role, scope FROM authority_records WHERE authority_id=?", (authority_id,)).fetchone()
            if parent is None:
                raise ValueError("source authority record is not registered")
        return self._record("SUCCESSION", authority_id, "SUCCESSOR_NOMINATED", source_digest, actor,
            {"successor_person": successor_person.strip(), "successor_role": successor_role.strip(),
             "source_role": parent["role"], "source_scope": parent["scope"], "reason": reason.strip(),
             "authority_granted": False, "independent_review_required": True})

    def evidence_review(self, source_digest: str, actor: str, outcome: str, note: str,
                        authority_basis: str = "") -> dict[str, Any]:
        """Record a human source assessment after rechecking the exact stored bytes."""
        outcome = outcome.strip().upper() if isinstance(outcome, str) else ""
        allowed = {"REVALIDATED", "REVIEW_REQUIRED", "SUPERSEDED", "ACCEPT_FOR_CONTEXT",
                   "ACCEPT_AS_SUPPORTING_EVIDENCE", "REJECT"}
        if outcome not in allowed or not isinstance(note, str) or not note.strip() or len(note) > 4000:
            raise ValueError("valid evidence outcome and non-empty note (max 4000 chars) are required")
        if not isinstance(authority_basis, str) or len(authority_basis) > 2000:
            raise ValueError("authority_basis must be text (max 2000 chars)")
        if outcome == "ACCEPT_AS_SUPPORTING_EVIDENCE" and not authority_basis.strip():
            raise ValueError("authority_basis is required when accepting a source as supporting evidence")
        self._integrity()
        with self.registry.connect() as db:
            source = db.execute("SELECT * FROM evidence WHERE digest=?", (source_digest,)).fetchone()
        if source is None:
            raise ValueError("evidence digest is not registered")
        root = self.registry.evidence_dir.resolve()
        candidate = root / source["relative_path"]
        path = candidate.resolve()
        if candidate.is_symlink() or root not in path.parents or not path.is_file():
            raise RuntimeError("registered evidence path is unsafe or unavailable")
        content = path.read_bytes()
        actual = hashlib.sha256(content).hexdigest()
        if actual != source_digest or len(content) != source["size_bytes"]:
            raise RuntimeError("registered evidence bytes do not match the exact source digest and size")
        return self._record("EVIDENCE", "EVIDENCE-" + source_digest[:16].upper(), outcome,
            source_digest, actor, {"note": note.strip(), "authority_basis": authority_basis.strip(),
            "source_bytes_rechecked": True, "source_authenticity_verified": False,
            "source_authority_verified": False, "source_truth_verified": False,
            "independent_review_verified": False})

    def list_records(self, limit: int = 500) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        self._integrity()
        with self.registry.connect() as db:
            rows = db.execute("SELECT * FROM governance_lifecycle ORDER BY recorded_at, lifecycle_id LIMIT ?", (limit,)).fetchall()
        return [{"lifecycle_id": r["lifecycle_id"], "record_type": r["record_type"],
            "subject_id": r["subject_id"], "action": r["action"], "source_digest": r["source_digest"],
            "actor": r["actor"], "details": json.loads(r["details_json"]), "recorded_at": r["recorded_at"]} for r in rows]

    def assess(self) -> dict[str, Any]:
        self._integrity()
        records = self.list_records()
        with self.registry.connect() as db:
            authority_rows = db.execute("SELECT authority_id, delegated_by, expires_at FROM authority_records").fetchall()
            revoked = {json.loads(r["payload_json"]).get("authority_id") for r in db.execute("SELECT payload_json FROM events WHERE event_type='AUTHORITY_REVOKED'")}
            evidence = {r["digest"] for r in db.execute("SELECT digest FROM evidence")}
        invalid_delegations = [r["authority_id"] for r in authority_rows if r["delegated_by"] in revoked]
        now = datetime.now(timezone.utc).isoformat()
        expired = [r["authority_id"] for r in authority_rows if r["authority_id"] not in revoked and r["expires_at"] <= now]
        evidence_latest: dict[str, str] = {}
        policy_states: dict[str, str] = {}
        succession_count = 0
        for record in records:
            if record["record_type"] == "EVIDENCE":
                evidence_latest[record["source_digest"]] = record["action"]
            elif record["record_type"] == "POLICY":
                policy_states[record["subject_id"]] = {"SUSPEND": "SUSPENDED", "RETIRE": "RETIRED", "REACTIVATE": "REACTIVATED"}.get(record["action"], record["action"])
            elif record["record_type"] == "SUCCESSION":
                succession_count += 1
        return {"engine": "DAR-Z Governance Lifecycle & Succession Intelligence", "version": "3.0",
            "status": "HOLD" if invalid_delegations or expired else "PASS",
            "lifecycle_record_count": len(records), "policy_lifecycle_states": policy_states,
            "expired_authority_ids": expired, "delegations_with_revoked_parent": invalid_delegations,
            "succession_nominations": succession_count, "evidence_review_states": evidence_latest,
            "evidence_review_references_registered": all(d in evidence for d in evidence_latest),
            "succession_grants_authority": False, "execution_authorized": False}
