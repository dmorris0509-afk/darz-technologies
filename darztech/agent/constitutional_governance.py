from __future__ import annotations

import json
import re
import uuid
from typing import Any

from ..store import Registry, canonical, utc_now
from .governance_control import GovernanceControlPlane
from .governance_lifecycle import GovernanceLifecycleEngine
from .authority_registry import InstitutionalAuthorityRegistry
from .separation_duties import SeparationOfDutiesEngine

_ID = re.compile(r"^[A-Z0-9][A-Z0-9_.-]{2,79}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class ConstitutionalGovernanceEngine:
    """Evidence-linked constitutional charter and read-only governance assurance."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS constitutional_charters (
                charter_id TEXT NOT NULL, version INTEGER NOT NULL, title TEXT NOT NULL,
                principles_json TEXT NOT NULL, permitted_categories_json TEXT NOT NULL,
                required_policy_ids_json TEXT NOT NULL, source_digest TEXT NOT NULL,
                authored_by TEXT NOT NULL, recorded_at TEXT NOT NULL,
                PRIMARY KEY(charter_id, version))""")

    def verify(self) -> dict[str, Any]:
        if self.registry.verify().get("overall") != "PASS":
            return {"status": "HOLD", "issues": ["REGISTRY_INTEGRITY_FAILED"],
                    "execution_authorized": False}
        with self.registry.connect() as db:
            rows = db.execute("SELECT * FROM constitutional_charters").fetchall()
            events = db.execute("SELECT payload_json FROM events WHERE event_type='CONSTITUTIONAL_CHARTER_REGISTERED'").fetchall()
        payloads = [json.loads(row["payload_json"]) for row in events]
        issues = []
        if len(rows) != len(payloads):
            issues.append("CHARTER_RECORD_EVENT_COUNT_MISMATCH")
        for row in rows:
            item = dict(row)
            matches = [p for p in payloads if p.get("charter_id") == item["charter_id"] and p.get("version") == item["version"]]
            if len(matches) != 1 or {k: v for k, v in matches[0].items() if k != "event_hash"} != item:
                issues.append("CHARTER_RECORD_EVENT_MISMATCH:" + item["charter_id"])
        for payload in payloads:
            if not any(r["charter_id"] == payload.get("charter_id") and r["version"] == payload.get("version") for r in rows):
                issues.append("ORPHAN_CHARTER_EVENT:" + str(payload.get("charter_id")))
        return {"status": "PASS" if not issues else "HOLD", "charter_count": len(rows),
                "issues": issues, "execution_authorized": False}

    def register(self, charter_id: str, version: int, title: str, principles: list[str],
                 permitted_categories: list[str], required_policy_ids: list[str],
                 source_digest: str, authored_by: str) -> dict[str, Any]:
        charter_id = charter_id.strip().upper() if isinstance(charter_id, str) else ""
        if not _ID.fullmatch(charter_id):
            raise ValueError("charter ID must be a valid 3-80 character identifier")
        if not isinstance(version, int) or isinstance(version, bool) or not 1 <= version <= 9999:
            raise ValueError("version must be an integer from 1 to 9999")
        if not all(isinstance(x, str) and x.strip() for x in (title, authored_by)):
            raise ValueError("title and author are required")
        for name, values in (("principles", principles), ("permitted_categories", permitted_categories),
                             ("required_policy_ids", required_policy_ids)):
            minimum = 0 if name == "required_policy_ids" else 1
            if not isinstance(values, list) or not minimum <= len(values) <= 30 or any(
                not isinstance(x, str) or not x.strip() or len(x.strip()) > 160 for x in values
            ):
                raise ValueError(f"{name} must contain 1-30 non-empty strings (max 160 chars)")
        if not isinstance(source_digest, str) or not _DIGEST.fullmatch(source_digest):
            raise ValueError("source digest must be lowercase SHA-256")
        if self.verify()["status"] != "PASS":
            raise RuntimeError("constitutional charter integrity must PASS")
        with self.registry.connect() as db:
            if not db.execute("SELECT 1 FROM evidence WHERE digest=?", (source_digest,)).fetchone():
                raise ValueError("charter source digest is not registered evidence")
            if db.execute("SELECT 1 FROM constitutional_charters WHERE charter_id=? AND version=?",
                          (charter_id, version)).fetchone():
                raise ValueError("charter versions are immutable")
            record = {"charter_id": charter_id, "version": version, "title": title.strip(),
                      "principles_json": canonical([x.strip() for x in principles]),
                      "permitted_categories_json": canonical(sorted({x.strip().casefold() for x in permitted_categories})),
                      "required_policy_ids_json": canonical(sorted({x.strip().upper() for x in required_policy_ids})),
                      "source_digest": source_digest, "authored_by": authored_by.strip(),
                      "recorded_at": utc_now()}
            db.execute("INSERT INTO constitutional_charters VALUES (?,?,?,?,?,?,?,?,?)", tuple(record.values()))
        event = self.registry.append_event("CONSTITUTIONAL_CHARTER_REGISTERED", record)
        return {"charter_id": charter_id, "version": version, "title": title.strip(),
                "principles": json.loads(record["principles_json"]),
                "permitted_categories": json.loads(record["permitted_categories_json"]),
                "required_policy_ids": json.loads(record["required_policy_ids_json"]),
                "source_digest": source_digest, "authored_by": authored_by.strip(),
                "recorded_at": record["recorded_at"], "event_hash": event["event_hash"]}

    def list_charters(self) -> list[dict[str, Any]]:
        if self.verify()["status"] != "PASS":
            raise RuntimeError("constitutional charter integrity must PASS")
        with self.registry.connect() as db:
            rows = db.execute("SELECT * FROM constitutional_charters ORDER BY charter_id, version DESC").fetchall()
        return [{"charter_id": r["charter_id"], "version": r["version"], "title": r["title"],
                 "principles": json.loads(r["principles_json"]),
                 "permitted_categories": json.loads(r["permitted_categories_json"]),
                 "required_policy_ids": json.loads(r["required_policy_ids_json"]),
                 "source_digest": r["source_digest"], "authored_by": r["authored_by"],
                 "recorded_at": r["recorded_at"]} for r in rows]

    def assess(self) -> dict[str, Any]:
        integrity = self.verify()
        if integrity["status"] != "PASS":
            return {"engine": "DAR-Z Constitutional Governance Intelligence", "version": "3.0",
                    "status": "HOLD", "integrity": integrity, "execution_authorized": False}
        charters = self.list_charters()
        if not charters:
            return {"engine": "DAR-Z Constitutional Governance Intelligence", "version": "3.0",
                    "status": "HOLD", "issues": ["NO_CONSTITUTIONAL_CHARTER_REGISTERED"],
                    "execution_authorized": False}
        charter = {}
        for item in charters:
            if item["charter_id"] not in charter or item["version"] > charter[item["charter_id"]]["version"]:
                charter[item["charter_id"]] = item
        latest = max(charter.values(), key=lambda x: (x["version"], x["charter_id"]))
        governance = GovernanceControlPlane(self.registry).verify()
        authority_engine = InstitutionalAuthorityRegistry(self.registry)
        lifecycle = GovernanceLifecycleEngine(self.registry).assess()
        authority = authority_engine.assess()
        with self.registry.connect() as db:
            policies = db.execute("SELECT policy_id, version, category, status, source_digest FROM governance_policies").fetchall()
        permitted = set(latest["permitted_categories"])
        policy_ids = {row["policy_id"] for row in policies}
        category_violations = [{"policy_id": row["policy_id"], "version": row["version"],
                                "category": row["category"]} for row in policies
                               if row["category"].casefold() not in permitted]
        missing = sorted(set(latest["required_policy_ids"]) - policy_ids)
        unregistered_sources = [row["policy_id"] for row in policies
                                if not self._evidence_exists(row["source_digest"])]
        issues = []
        if governance["status"] != "PASS": issues.append("GOVERNANCE_INTEGRITY_NOT_PASS")
        if lifecycle["status"] != "PASS": issues.append("GOVERNANCE_LIFECYCLE_NOT_PASS")
        if authority["status"] != "PASS": issues.append("AUTHORITY_REGISTRY_NOT_PASS")
        if category_violations: issues.append("POLICY_CATEGORY_OUTSIDE_CHARTER")
        if missing: issues.append("REQUIRED_POLICY_COVERAGE_GAPS")
        if unregistered_sources: issues.append("POLICY_SOURCE_EVIDENCE_MISSING")
        return {"engine": "DAR-Z Constitutional Governance Intelligence", "version": "3.0",
                "status": "PASS" if not issues else "HOLD", "charter": {
                    "charter_id": latest["charter_id"], "version": latest["version"],
                    "title": latest["title"], "principle_count": len(latest["principles"])},
                "policy_count": len(policies), "required_policy_ids": latest["required_policy_ids"],
                "missing_required_policy_ids": missing, "category_violations": category_violations,
                "policies_with_unregistered_sources": unregistered_sources,
                "subsystem_status": {"governance": governance["status"],
                    "lifecycle": lifecycle["status"], "authority": authority["status"]},
                "issues": issues, "authority_authentication": "NOT_ESTABLISHED",
                "execution_authorized": False, "human_review_required": True}

    def _evidence_exists(self, digest: str) -> bool:
        with self.registry.connect() as db:
            return db.execute("SELECT 1 FROM evidence WHERE digest=?", (digest,)).fetchone() is not None
