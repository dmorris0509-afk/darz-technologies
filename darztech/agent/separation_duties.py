from __future__ import annotations

import hashlib
import json
import re
import uuid
from typing import Any

from ..store import Registry, canonical, utc_now

_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_ID = re.compile(r"^[A-Z0-9][A-Z0-9_.-]{2,79}$")


class SeparationOfDutiesEngine:
    """Evidence-referenced conflict declarations and distinct-person approval checks."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS governance_conflicts (
                conflict_id TEXT PRIMARY KEY, person TEXT NOT NULL, related_party TEXT NOT NULL,
                relationship TEXT NOT NULL, scope TEXT NOT NULL, source_digest TEXT NOT NULL,
                declared_by TEXT NOT NULL, status TEXT NOT NULL, recorded_at TEXT NOT NULL)""")

    def _integrity(self) -> None:
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before conflict operations")
        with self.registry.connect() as db:
            rows = db.execute("SELECT * FROM governance_conflicts").fetchall()
            events = db.execute("SELECT payload_json FROM events WHERE event_type='GOVERNANCE_CONFLICT_DECLARED'").fetchall()
        payloads = [json.loads(row["payload_json"]) for row in events]
        declarations = [p for p in payloads if p.get("event_action") == "DECLARE"]
        if len(declarations) != len(rows):
            raise RuntimeError("conflict declaration event count mismatch")
        for row in rows:
            item = dict(row)
            matches = [p for p in declarations if p.get("conflict_id") == item["conflict_id"]]
            if len(matches) != 1 or {k: v for k, v in matches[0].items() if k != "event_action"} != item:
                raise RuntimeError("conflict declaration does not match its audit event")

    def declare(self, person: str, related_party: str, relationship: str, scope: str,
                source_digest: str, declared_by: str) -> dict[str, Any]:
        fields = (person, related_party, relationship, scope, declared_by)
        if any(not isinstance(x, str) or not x.strip() or len(x.strip()) > 200 for x in fields):
            raise ValueError("all conflict declaration fields are required (max 200 chars)")
        if not isinstance(source_digest, str) or not _DIGEST.fullmatch(source_digest):
            raise ValueError("source_digest must be a lowercase SHA-256 digest")
        self._integrity()
        with self.registry.connect() as db:
            if not db.execute("SELECT 1 FROM evidence WHERE digest=?", (source_digest,)).fetchone():
                raise ValueError("conflict declaration source must be registered evidence")
            record = {"conflict_id": "COI-" + uuid.uuid4().hex[:16].upper(),
                "person": person.strip(), "related_party": related_party.strip(),
                "relationship": relationship.strip(), "scope": scope.strip(),
                "source_digest": source_digest, "declared_by": declared_by.strip(),
                "status": "DECLARED", "recorded_at": utc_now()}
            db.execute("INSERT INTO governance_conflicts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", tuple(record.values()))
        self.registry.append_event("GOVERNANCE_CONFLICT_DECLARED", record | {"event_action": "DECLARE"})
        return record | {"independently_verified": False}

    def list_declarations(self, limit: int = 100) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        self._integrity()
        with self.registry.connect() as db:
            rows = db.execute("SELECT * FROM governance_conflicts ORDER BY recorded_at DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) | {"independently_verified": False} for row in rows]

    def assess(self, policy_id: str, version: int, assessment_digest: str) -> dict[str, Any]:
        policy_id = policy_id.strip().upper() if isinstance(policy_id, str) else ""
        if not _ID.fullmatch(policy_id) or not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise ValueError("valid policy ID and positive version are required")
        if not isinstance(assessment_digest, str) or not _DIGEST.fullmatch(assessment_digest):
            raise ValueError("assessment_digest must be a lowercase SHA-256 digest")
        self._integrity()
        with self.registry.connect() as db:
            policy = db.execute("SELECT required_roles_json FROM governance_policies WHERE policy_id=? AND version=? AND status='ACTIVE'", (policy_id, version)).fetchone()
            if policy is None:
                raise ValueError("active policy version is not registered")
            decisions = db.execute("SELECT approver, approver_role, decision FROM governance_decisions WHERE policy_id=? AND policy_version=? AND assessment_digest=?", (policy_id, version, assessment_digest)).fetchall()
            conflicts = db.execute("SELECT person, related_party, relationship, scope FROM governance_conflicts").fetchall()
        required = json.loads(policy["required_roles_json"])
        role_people: dict[str, set[str]] = {role: set() for role in required}
        for row in decisions:
            for role in required:
                if row["approver_role"].casefold() == role.casefold() and row["decision"] == "APPROVE":
                    role_people[role].add(row["approver"].strip().casefold())
        assigned = {person for people in role_people.values() for person in people}
        conflicts_found = []
        for conflict in conflicts:
            person = conflict["person"].strip().casefold()
            scope = conflict["scope"].strip().casefold()
            if person in assigned and (scope in {"*", "all"} or scope == policy_id.casefold() or scope == " ".join(required).casefold()):
                conflicts_found.append({"person": conflict["person"], "related_party": conflict["related_party"], "relationship": conflict["relationship"], "scope": conflict["scope"]})
        shared_people = sorted(person for person in assigned if sum(person in people for people in role_people.values()) > 1)
        missing_roles = [role for role, people in role_people.items() if not people]
        complete = not missing_roles
        status = "HOLD" if shared_people or conflicts_found else ("READY_FOR_INDEPENDENT_REVIEW" if complete else "INCOMPLETE_APPROVALS")
        report = {"engine": "DAR-Z Separation of Duties & Conflict Intelligence", "version": "2.8",
            "status": status, "policy_id": policy_id, "policy_version": version,
            "assessment_digest": assessment_digest, "required_roles": required,
            "roles_with_approvals": [role for role in required if role_people[role]],
            "missing_roles": missing_roles, "same_person_across_roles": shared_people,
            "declared_conflicts": conflicts_found, "conflict_declarations_self_reported": True,
            "independent_review_required": True, "execution_authorized": False}
        report_digest = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("GOVERNANCE_SOD_ASSESSED", {"report_digest": report_digest,
            "policy_id": policy_id, "policy_version": version, "assessment_digest": assessment_digest,
            "status": status, "same_person_count": len(shared_people), "declared_conflict_count": len(conflicts_found)})
        return report | {"report_digest": report_digest, "event_hash": event["event_hash"]}
