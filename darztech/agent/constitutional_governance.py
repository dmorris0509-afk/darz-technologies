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
            db.execute("""CREATE TABLE IF NOT EXISTS constitutional_amendments (
                proposal_id TEXT PRIMARY KEY, charter_id TEXT NOT NULL, base_version INTEGER NOT NULL,
                title TEXT NOT NULL, principles_json TEXT NOT NULL, permitted_categories_json TEXT NOT NULL,
                required_policy_ids_json TEXT NOT NULL, source_digest TEXT NOT NULL,
                proposed_by TEXT NOT NULL, reason TEXT NOT NULL, recorded_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS constitutional_amendment_reviews (
                proposal_id TEXT PRIMARY KEY, decision TEXT NOT NULL, reviewer TEXT NOT NULL,
                note TEXT NOT NULL, resulting_version INTEGER, recorded_at TEXT NOT NULL)""")

    def verify(self) -> dict[str, Any]:
        if self.registry.verify().get("overall") != "PASS":
            return {"status": "HOLD", "issues": ["REGISTRY_INTEGRITY_FAILED"],
                    "execution_authorized": False}
        with self.registry.connect() as db:
            rows = db.execute("SELECT * FROM constitutional_charters").fetchall()
            events = db.execute("SELECT payload_json FROM events WHERE event_type='CONSTITUTIONAL_CHARTER_REGISTERED'").fetchall()
            proposals = db.execute("SELECT * FROM constitutional_amendments").fetchall()
            proposal_events = db.execute("SELECT payload_json FROM events WHERE event_type='CONSTITUTIONAL_AMENDMENT_PROPOSED'").fetchall()
            reviews = db.execute("SELECT * FROM constitutional_amendment_reviews").fetchall()
            review_events = db.execute("SELECT payload_json FROM events WHERE event_type='CONSTITUTIONAL_AMENDMENT_REVIEWED'").fetchall()
        payloads = [json.loads(row["payload_json"]) for row in events]
        proposal_payloads = [json.loads(row["payload_json"]) for row in proposal_events]
        review_payloads = [json.loads(row["payload_json"]) for row in review_events]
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
        if len(proposals) != len(proposal_payloads):
            issues.append("AMENDMENT_PROPOSAL_EVENT_COUNT_MISMATCH")
        for row in proposals:
            item = dict(row)
            matches = [p for p in proposal_payloads if p.get("proposal_id") == item["proposal_id"]]
            if len(matches) != 1 or {k: v for k, v in matches[0].items() if k != "event_hash"} != item:
                issues.append("AMENDMENT_PROPOSAL_EVENT_MISMATCH:" + item["proposal_id"])
        if len(reviews) != len(review_payloads):
            issues.append("AMENDMENT_REVIEW_EVENT_COUNT_MISMATCH")
        for row in reviews:
            item = dict(row)
            matches = [p for p in review_payloads if p.get("proposal_id") == item["proposal_id"]]
            if len(matches) != 1 or {k: v for k, v in matches[0].items() if k != "event_hash"} != item:
                issues.append("AMENDMENT_REVIEW_EVENT_MISMATCH:" + item["proposal_id"])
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

    def propose_amendment(self, charter_id: str, base_version: int, title: str,
                          principles: list[str], permitted_categories: list[str],
                          required_policy_ids: list[str], source_digest: str,
                          proposed_by: str, reason: str) -> dict[str, Any]:
        charter_id = charter_id.strip().upper() if isinstance(charter_id, str) else ""
        if not _ID.fullmatch(charter_id):
            raise ValueError("charter ID must be a valid 3-80 character identifier")
        if not isinstance(base_version, int) or isinstance(base_version, bool) or base_version < 1:
            raise ValueError("base version must be a positive integer")
        if not all(isinstance(x, str) and x.strip() for x in (title, proposed_by, reason)):
            raise ValueError("title, proposer, and reason are required")
        for name, values in (("principles", principles), ("permitted_categories", permitted_categories),
                             ("required_policy_ids", required_policy_ids)):
            minimum = 0 if name == "required_policy_ids" else 1
            if not isinstance(values, list) or not minimum <= len(values) <= 30 or any(
                not isinstance(x, str) or not x.strip() or len(x.strip()) > 160 for x in values
            ):
                raise ValueError(f"{name} must contain valid strings")
        if not isinstance(source_digest, str) or not _DIGEST.fullmatch(source_digest):
            raise ValueError("source digest must be lowercase SHA-256")
        if self.verify()["status"] != "PASS":
            raise RuntimeError("constitutional integrity must PASS before proposing amendments")
        with self.registry.connect() as db:
            current = db.execute("SELECT MAX(version) AS version FROM constitutional_charters WHERE charter_id=?",
                                 (charter_id,)).fetchone()["version"]
            if current is None or current != base_version:
                raise ValueError("amendment base version must match the current charter version")
            if not db.execute("SELECT 1 FROM evidence WHERE digest=?", (source_digest,)).fetchone():
                raise ValueError("amendment source digest is not registered evidence")
            record = {"proposal_id": "CAM-" + uuid.uuid4().hex[:16].upper(),
                      "charter_id": charter_id, "base_version": base_version, "title": title.strip(),
                      "principles_json": canonical([x.strip() for x in principles]),
                      "permitted_categories_json": canonical(sorted({x.strip().casefold() for x in permitted_categories})),
                      "required_policy_ids_json": canonical(sorted({x.strip().upper() for x in required_policy_ids})),
                      "source_digest": source_digest, "proposed_by": proposed_by.strip(),
                      "reason": reason.strip(), "recorded_at": utc_now()}
            db.execute("INSERT INTO constitutional_amendments VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                       tuple(record.values()))
        event = self.registry.append_event("CONSTITUTIONAL_AMENDMENT_PROPOSED", record)
        return {"proposal_id": record["proposal_id"], "charter_id": charter_id,
                "base_version": base_version, "status": "PENDING_HUMAN_REVIEW",
                "title": record["title"], "source_digest": source_digest,
                "proposed_by": record["proposed_by"], "reason": record["reason"],
                "recorded_at": record["recorded_at"], "event_hash": event["event_hash"]}

    def list_amendments(self) -> list[dict[str, Any]]:
        if self.verify()["status"] != "PASS":
            raise RuntimeError("constitutional integrity must PASS")
        with self.registry.connect() as db:
            rows = db.execute("""SELECT p.*, r.decision, r.reviewer, r.note,
                r.resulting_version, r.recorded_at AS reviewed_at
                FROM constitutional_amendments p LEFT JOIN constitutional_amendment_reviews r
                ON p.proposal_id=r.proposal_id ORDER BY p.recorded_at DESC""").fetchall()
        return [{"proposal_id": r["proposal_id"], "charter_id": r["charter_id"],
                 "base_version": r["base_version"], "title": r["title"],
                 "principles": json.loads(r["principles_json"]),
                 "permitted_categories": json.loads(r["permitted_categories_json"]),
                 "required_policy_ids": json.loads(r["required_policy_ids_json"]),
                 "source_digest": r["source_digest"], "proposed_by": r["proposed_by"],
                 "reason": r["reason"], "status": r["decision"] or "PENDING_HUMAN_REVIEW",
                 "reviewer": r["reviewer"], "review_note": r["note"],
                 "resulting_version": r["resulting_version"], "reviewed_at": r["reviewed_at"]}
                for r in rows]

    def review_amendment(self, proposal_id: str, decision: str, reviewer: str,
                         note: str) -> dict[str, Any]:
        if not isinstance(proposal_id, str) or not re.fullmatch(r"CAM-[A-F0-9]{16}", proposal_id):
            raise ValueError("invalid amendment proposal ID")
        decision = decision.upper() if isinstance(decision, str) else ""
        if decision not in {"APPROVE", "REJECT"}:
            raise ValueError("decision must be APPROVE or REJECT")
        if not all(isinstance(x, str) and x.strip() for x in (reviewer, note)):
            raise ValueError("reviewer and review note are required")
        if self.verify()["status"] != "PASS":
            raise RuntimeError("constitutional integrity must PASS before review")
        with self.registry.connect() as db:
            proposal = db.execute("SELECT * FROM constitutional_amendments WHERE proposal_id=?",
                                  (proposal_id,)).fetchone()
            if not proposal:
                raise ValueError("amendment proposal not found")
            if db.execute("SELECT 1 FROM constitutional_amendment_reviews WHERE proposal_id=?",
                          (proposal_id,)).fetchone():
                raise ValueError("amendment proposal already reviewed")
            current = db.execute("SELECT MAX(version) AS version FROM constitutional_charters WHERE charter_id=?",
                                 (proposal["charter_id"],)).fetchone()["version"]
            if current != proposal["base_version"]:
                raise ValueError("amendment base version is stale; create a new proposal against the current version")
        resulting_version = None
        if decision == "APPROVE":
            resulting_version = proposal["base_version"] + 1
            self.register(proposal["charter_id"], resulting_version, proposal["title"],
                json.loads(proposal["principles_json"]), json.loads(proposal["permitted_categories_json"]),
                json.loads(proposal["required_policy_ids_json"]), proposal["source_digest"], reviewer)
        record = {"proposal_id": proposal_id, "decision": decision, "reviewer": reviewer.strip(),
                  "note": note.strip(), "resulting_version": resulting_version, "recorded_at": utc_now()}
        with self.registry.connect() as db:
            db.execute("INSERT INTO constitutional_amendment_reviews VALUES (?,?,?,?,?,?)",
                       tuple(record.values()))
        event = self.registry.append_event("CONSTITUTIONAL_AMENDMENT_REVIEWED", record)
        return {**record, "status": "APPROVED_NEW_CHARTER_VERSION" if decision == "APPROVE" else "REJECTED",
                "execution_authorized": False, "event_hash": event["event_hash"]}

    def _evidence_exists(self, digest: str) -> bool:
        with self.registry.connect() as db:
            return db.execute("SELECT 1 FROM evidence WHERE digest=?", (digest,)).fetchone() is not None
