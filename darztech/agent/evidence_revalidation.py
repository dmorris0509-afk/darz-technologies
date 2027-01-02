from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from ..store import Registry, canonical, utc_now
from .evidence_impact import EvidenceImpactEngine


class EvidenceRevalidationWorkflow:
    """Append-only human review queue for evidence-dependent institutional records."""

    VERSION = "4.7"
    DECISIONS = {"REVIEWED_NO_CHANGE", "REASSESSMENT_REQUIRED", "ESCALATED"}

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS evidence_impact_cases (
                case_id TEXT PRIMARY KEY, source_digest TEXT NOT NULL,
                dependent_type TEXT NOT NULL, dependent_id TEXT NOT NULL,
                dependent_status TEXT NOT NULL, dependency_relation TEXT NOT NULL,
                lifecycle_outcome TEXT NOT NULL, snapshot_digest TEXT NOT NULL,
                status TEXT NOT NULL, created_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS evidence_impact_reviews (
                review_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, sequence INTEGER NOT NULL,
                decision TEXT NOT NULL, reviewer TEXT NOT NULL, note TEXT NOT NULL,
                recorded_at TEXT NOT NULL, UNIQUE(case_id, sequence))""")

    def _integrity(self) -> None:
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before impact review workflow")
        with self.registry.connect() as db:
            cases = [dict(r) for r in db.execute("SELECT * FROM evidence_impact_cases")]
            reviews = [dict(r) for r in db.execute("SELECT * FROM evidence_impact_reviews")]
            case_events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='EVIDENCE_IMPACT_CASE_OPENED'")]
            review_events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='EVIDENCE_IMPACT_CASE_REVIEWED'")]
        if len(cases) != len(case_events) or len(reviews) != len(review_events):
            raise RuntimeError("impact review records do not match their audit event counts")
        for case in cases:
            matches = [p for p in case_events if p.get("case_id") == case["case_id"]]
            expected = {k: v for k, v in case.items() if k != "status"}
            if len(matches) != 1 or any(matches[0].get(k) != v for k, v in expected.items()):
                raise RuntimeError("impact case does not match its audit event")
        for review in reviews:
            matches = [p for p in review_events if p.get("review_id") == review["review_id"]]
            expected = {k: v for k, v in review.items()}
            if len(matches) != 1 or any(matches[0].get(k) != v for k, v in expected.items()):
                raise RuntimeError("impact review does not match its audit event")

    def open_cases(self, limit: int = 500) -> dict[str, Any]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        self._integrity()
        report = EvidenceImpactEngine(self.registry).assess(limit)
        if report.get("status") == "HOLD":
            return {"status": "HOLD", "opened": 0, "issues": report.get("issues", [])}
        created = []
        with self.registry.connect() as db:
            for source in report["sources"]:
                if source["impact_status"] not in {
                    "DEPENDENCY_REVIEW_REQUIRED", "DEPENDENCY_REASSESSMENT_RECOMMENDED"
                }:
                    continue
                for dependent in source["dependents"]:
                    snapshot = {
                        "source_digest": source["source_digest"],
                        "lifecycle_outcome": source["latest_human_review_outcome"],
                        "dependent_type": dependent["record_type"],
                        "dependent_id": dependent["record_id"],
                        "dependent_status": dependent["record_status"],
                        "dependency_relation": dependent["dependency"],
                    }
                    snapshot_digest = hashlib.sha256(canonical(snapshot).encode("utf-8")).hexdigest()
                    existing = db.execute(
                        "SELECT case_id FROM evidence_impact_cases WHERE source_digest=? AND dependent_type=? AND dependent_id=? AND snapshot_digest=?",
                        (source["source_digest"], dependent["record_type"], dependent["record_id"], snapshot_digest)
                    ).fetchone()
                    if existing:
                        continue
                    case = {
                        "case_id": "IMPACT-" + uuid.uuid4().hex[:16].upper(),
                        "source_digest": source["source_digest"],
                        "dependent_type": dependent["record_type"],
                        "dependent_id": dependent["record_id"],
                        "dependent_status": dependent["record_status"],
                        "dependency_relation": dependent["dependency"],
                        "lifecycle_outcome": source["latest_human_review_outcome"],
                        "snapshot_digest": snapshot_digest,
                        "status": "OPEN",
                        "created_at": utc_now(),
                    }
                    db.execute("INSERT INTO evidence_impact_cases VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                               tuple(case.values()))
                    created.append(case)
        for case in created:
            self.registry.append_event("EVIDENCE_IMPACT_CASE_OPENED", case)
        return {
            "engine": "DAR-Z Evidence Dependency Revalidation Workflow",
            "version": self.VERSION, "status": "CASES_OPENED" if created else "NO_NEW_CASES",
            "opened_count": len(created), "cases": created,
            "impact_assessment_digest": report.get("report_digest"),
            "mutations": {"evidence": 0, "dependent_records": 0},
            "execution_authorized": False,
        }

    def list_cases(self, limit: int = 500) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        self._integrity()
        with self.registry.connect() as db:
            cases = [dict(r) for r in db.execute(
                "SELECT * FROM evidence_impact_cases ORDER BY created_at, case_id LIMIT ?", (limit,))]
            reviews = [dict(r) for r in db.execute(
                "SELECT * FROM evidence_impact_reviews ORDER BY sequence")]
        latest: dict[str, dict[str, Any]] = {}
        for review in reviews:
            latest[review["case_id"]] = review
        result = []
        for case in cases:
            review = latest.get(case["case_id"])
            case_status = "OPEN" if review is None else (
                "CLOSED" if review["decision"] == "REVIEWED_NO_CHANGE" else
                "ESCALATED" if review["decision"] == "ESCALATED" else "OPEN")
            result.append((case | {"status": case_status}) | {
                "latest_review": None if review is None else {
                    "review_id": review["review_id"], "sequence": review["sequence"],
                    "decision": review["decision"], "reviewer": review["reviewer"],
                    "recorded_at": review["recorded_at"],
                }
            })
        return result

    def _latest_decision(self, case_id: str) -> str | None:
        with self.registry.connect() as db:
            row = db.execute(
                "SELECT decision FROM evidence_impact_reviews WHERE case_id=? ORDER BY sequence DESC LIMIT 1",
                (case_id,)).fetchone()
        return row["decision"] if row else None

    def review(self, case_id: str, decision: str, reviewer: str, note: str) -> dict[str, Any]:
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("case_id is required")
        decision = decision.strip().upper() if isinstance(decision, str) else ""
        if decision not in self.DECISIONS:
            raise ValueError("decision must be REVIEWED_NO_CHANGE, REASSESSMENT_REQUIRED, or ESCALATED")
        if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer) > 120:
            raise ValueError("reviewer is required (max 120 chars)")
        if not isinstance(note, str) or not note.strip() or len(note) > 4000:
            raise ValueError("review note is required (max 4000 chars)")
        self._integrity()
        with self.registry.connect() as db:
            case_row = db.execute("SELECT * FROM evidence_impact_cases WHERE case_id=?", (case_id.strip(),)).fetchone()
            if case_row is None:
                raise ValueError("unknown impact case")
            case = dict(case_row)
            latest = db.execute(
                "SELECT sequence FROM evidence_impact_reviews WHERE case_id=? ORDER BY sequence DESC LIMIT 1",
                (case_id.strip(),)).fetchone()
            sequence = (latest["sequence"] if latest else 0) + 1
        if latest and self._latest_decision(case["case_id"]) == "REVIEWED_NO_CHANGE":
            raise ValueError("closed impact cases cannot be reviewed again")
        current = EvidenceImpactEngine(self.registry).assess()
        if current.get("status") == "HOLD":
            raise RuntimeError("current evidence impact assessment is on HOLD")
        still_present = any(
            s["source_digest"] == case["source_digest"]
            and s["latest_human_review_outcome"] == case["lifecycle_outcome"]
            and any(d["record_type"] == case["dependent_type"]
                    and d["record_id"] == case["dependent_id"]
                    and d["record_status"] == case["dependent_status"]
                    and d["dependency"] == case["dependency_relation"]
                    for d in s["dependents"])
            for s in current["sources"])
        if not still_present:
            raise RuntimeError("impact case is stale; refresh the queue and review the current dependency state")
        status = "CLOSED" if decision == "REVIEWED_NO_CHANGE" else (
            "ESCALATED" if decision == "ESCALATED" else "OPEN")
        review = {
            "review_id": "IMPREV-" + uuid.uuid4().hex[:16].upper(),
            "case_id": case["case_id"], "sequence": sequence,
            "decision": decision, "reviewer": reviewer.strip(),
            "note": note.strip(), "recorded_at": utc_now(),
        }
        with self.registry.connect() as db:
            db.execute("INSERT INTO evidence_impact_reviews VALUES (?, ?, ?, ?, ?, ?, ?)",
                       tuple(review.values()))
        event = self.registry.append_event("EVIDENCE_IMPACT_CASE_REVIEWED", review | {
            "resulting_case_status": status,
            "dependent_record_mutated": False,
            "source_record_mutated": False,
        })
        return {
            "status": status, "review": review, "event_hash": event["event_hash"],
            "dependent_record_mutated": False, "source_record_mutated": False,
            "execution_authorized": False,
        }
