from __future__ import annotations

import json
import re
import uuid
from typing import Any

from ..store import Registry, canonical, utc_now


_ID = re.compile(r"^[A-Z0-9][A-Z0-9_.-]{2,79}$")


class GovernanceControlPlane:
    """Operator-authored policy records and human decision receipts; never authorizes execution."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with self.registry.connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS governance_policies (
                    policy_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    category TEXT NOT NULL,
                    required_roles_json TEXT NOT NULL,
                    required_topics_json TEXT NOT NULL,
                    source_digest TEXT NOT NULL,
                    authored_by TEXT NOT NULL,
                    policy_text TEXT NOT NULL,
                    status TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    PRIMARY KEY(policy_id, version)
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS governance_decisions (
                    receipt_id TEXT PRIMARY KEY,
                    policy_id TEXT NOT NULL,
                    policy_version INTEGER NOT NULL,
                    assessment_digest TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    approver TEXT NOT NULL,
                    approver_role TEXT NOT NULL,
                    note TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                )
            """)

    def _integrity(self) -> None:
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before governance operations")

    def register_policy(self, policy_id: str, category: str, required_roles: list[str],
                        required_topics: list[str], source_digest: str, authored_by: str,
                        policy_text: str, version: int = 1) -> dict[str, Any]:
        fields = (policy_id, category, source_digest, authored_by, policy_text)
        if not all(isinstance(x, str) and x.strip() for x in fields):
            raise ValueError("policy ID, category, source digest, author, and policy text are required")
        policy_id = policy_id.strip().upper()
        if not _ID.fullmatch(policy_id):
            raise ValueError("policy ID must be 3-80 characters: letters, digits, dot, underscore, hyphen")
        if not isinstance(version, int) or isinstance(version, bool) or not 1 <= version <= 9999:
            raise ValueError("version must be an integer from 1 to 9999")
        if len(category) > 120 or len(authored_by) > 120 or len(policy_text) > 4000:
            raise ValueError("policy metadata exceeds field bounds")
        if not isinstance(source_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", source_digest):
            raise ValueError("source_digest must be a lowercase SHA-256 digest")
        for label, values, maximum in (("required_roles", required_roles, 20),
                                       ("required_topics", required_topics, 20)):
            if not isinstance(values, list) or not 1 <= len(values) <= maximum:
                raise ValueError(f"{label} must contain 1-20 entries")
            if any(not isinstance(x, str) or not x.strip() or len(x.strip()) > 160 for x in values):
                raise ValueError(f"{label} entries must be non-empty strings of at most 160 characters")
        self._integrity()
        with self.registry.connect() as db:
            if db.execute("SELECT 1 FROM evidence WHERE digest=?", (source_digest,)).fetchone() is None:
                raise ValueError("policy source digest is not registered evidence")
            if db.execute("SELECT 1 FROM governance_policies WHERE policy_id=? AND version=?",
                          (policy_id, version)).fetchone():
                raise ValueError("policy version already exists; versions are immutable")
            record = {
                "policy_id": policy_id, "version": version, "category": category.strip(),
                "required_roles": sorted({x.strip() for x in required_roles}),
                "required_topics": [x.strip() for x in required_topics],
                "source_digest": source_digest, "authored_by": authored_by.strip(),
                "policy_text": policy_text.strip(), "status": "ACTIVE", "recorded_at": utc_now()
            }
            db.execute("INSERT INTO governance_policies VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (record["policy_id"], version, record["category"],
                        canonical(record["required_roles"]), canonical(record["required_topics"]),
                        source_digest, record["authored_by"], record["policy_text"],
                        "ACTIVE", record["recorded_at"]))
        event = self.registry.append_event("GOVERNANCE_POLICY_REGISTERED", record)
        record["event_hash"] = event["event_hash"]
        return record

    def list_policies(self, limit: int = 100) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        self._integrity()
        with self.registry.connect() as db:
            rows = db.execute("""SELECT * FROM governance_policies
                ORDER BY policy_id, version DESC LIMIT ?""", (limit,)).fetchall()
        return [{
            "policy_id": r["policy_id"], "version": r["version"], "category": r["category"],
            "required_roles": json.loads(r["required_roles_json"]),
            "required_topics": json.loads(r["required_topics_json"]),
            "source_digest": r["source_digest"], "authored_by": r["authored_by"],
            "status": r["status"], "recorded_at": r["recorded_at"]
        } for r in rows]

    def record_decision(self, policy_id: str, version: int, assessment_digest: str,
                        decision: str, approver: str, approver_role: str, note: str) -> dict[str, Any]:
        policy_id = policy_id.strip().upper() if isinstance(policy_id, str) else ""
        if not _ID.fullmatch(policy_id):
            raise ValueError("valid policy ID is required")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise ValueError("policy version must be a positive integer")
        if not isinstance(assessment_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", assessment_digest):
            raise ValueError("assessment_digest must be a lowercase SHA-256 digest")
        decision = decision.strip().upper() if isinstance(decision, str) else ""
        if decision not in {"APPROVE", "REJECT", "ESCALATE", "EXCEPTION_REQUESTED"}:
            raise ValueError("decision must be APPROVE, REJECT, ESCALATE, or EXCEPTION_REQUESTED")
        if not all(isinstance(x, str) and x.strip() for x in (approver, approver_role, note)):
            raise ValueError("approver, approver role, and note are required")
        if any(len(x) > 1000 for x in (approver, approver_role, note)):
            raise ValueError("decision receipt fields exceed bounds")
        self._integrity()
        with self.registry.connect() as db:
            policy = db.execute("""SELECT required_roles_json, status FROM governance_policies
                WHERE policy_id=? AND version=?""", (policy_id, version)).fetchone()
            if policy is None:
                raise ValueError("policy version is not registered")
            if policy["status"] != "ACTIVE":
                raise RuntimeError("policy is not active")
            assessment_found = False
            for row in db.execute("SELECT payload_json FROM events WHERE event_type='AGENT_DECISION_ASSURANCE_ASSESSED'"):
                try:
                    payload = json.loads(row["payload_json"])
                except (TypeError, json.JSONDecodeError):
                    continue
                if payload.get("report_digest") == assessment_digest:
                    assessment_found = True
                    break
            if not assessment_found:
                raise ValueError("assessment digest does not match a recorded decision-assurance event")
            roles = {x.casefold() for x in json.loads(policy["required_roles_json"])}
            if approver_role.strip().casefold() not in roles:
                raise PermissionError("approver role is not listed as a required policy role")
            receipt = {
                "receipt_id": str(uuid.uuid4()), "policy_id": policy_id, "policy_version": version,
                "assessment_digest": assessment_digest, "decision": decision,
                "approver": approver.strip(), "approver_role": approver_role.strip(),
                "note": note.strip(), "recorded_at": utc_now()
            }
            db.execute("INSERT INTO governance_decisions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       tuple(receipt.values()))
        event = self.registry.append_event("GOVERNANCE_HUMAN_DECISION_RECORDED", receipt)
        receipt["event_hash"] = event["event_hash"]
        receipt["execution_authorized"] = False
        return receipt

    def list_decisions(self, limit: int = 100) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        self._integrity()
        with self.registry.connect() as db:
            rows = db.execute("SELECT * FROM governance_decisions ORDER BY recorded_at DESC LIMIT ?",
                              (limit,)).fetchall()
        return [dict(r) | {"execution_authorized": False} for r in rows]
