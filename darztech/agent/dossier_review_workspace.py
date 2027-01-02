from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from ..store import Registry, canonical, utc_now


class DossierReviewWorkspace:
    """Local dossier inventory and append-only human review receipts."""

    VERSION = "5.1"
    DECISIONS = {"REVIEWED_WITH_GAPS", "ACCEPTED_FOR_REVIEW", "ESCALATED", "REJECTED"}

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS institutional_evidence_dossiers (
                dossier_id TEXT PRIMARY KEY, dossier_digest TEXT NOT NULL,
                decision_question_digest TEXT NOT NULL, profile_id TEXT NOT NULL,
                status TEXT NOT NULL, source_count INTEGER NOT NULL,
                report_json TEXT NOT NULL, recorded_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS institutional_dossier_reviews (
                review_id TEXT PRIMARY KEY, dossier_id TEXT NOT NULL,
                dossier_digest TEXT NOT NULL, decision TEXT NOT NULL,
                reviewer TEXT NOT NULL, note TEXT NOT NULL, recorded_at TEXT NOT NULL)""")

    def create(self, question: str, required_topics: list[str], profile_id: str,
               limit: int = 100) -> dict[str, Any]:
        from .institutional_evidence_dossier import InstitutionalEvidenceDossier
        report = InstitutionalEvidenceDossier(self.registry).build(question, required_topics, profile_id, limit)
        if report.get("status") == "HOLD":
            return report
        dossier_id = "DOS-" + uuid.uuid4().hex[:16].upper()
        recorded_at = utc_now()
        summary = {k: v for k, v in report.items() if k not in {"relevant_passages"}}
        record = {"dossier_id": dossier_id, "dossier_digest": report["dossier_digest"],
                  "decision_question_digest": hashlib.sha256(question.strip().encode("utf-8")).hexdigest(),
                  "profile_id": profile_id, "status": report["status"],
                  "source_count": report["source_count"], "report_json": canonical(summary),
                  "recorded_at": recorded_at}
        with self.registry.connect() as db:
            db.execute("INSERT INTO institutional_evidence_dossiers VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       tuple(record.values()))
        event = self.registry.append_event("INSTITUTIONAL_EVIDENCE_DOSSIER_REGISTERED", {
            "dossier_id": dossier_id, "dossier_digest": record["dossier_digest"],
            "decision_question_digest": record["decision_question_digest"],
            "profile_id": profile_id, "status": record["status"],
            "source_count": record["source_count"], "recorded_at": recorded_at})
        return {"status": "REGISTERED_FOR_HUMAN_REVIEW", "dossier_id": dossier_id,
                "dossier_digest": record["dossier_digest"], "dossier_status": record["status"],
                "source_count": record["source_count"], "issues": report.get("issues", []),
                "event_hash": event["event_hash"], "execution_authorized": False}

    def list(self) -> dict[str, Any]:
        if self.registry.verify().get("overall") != "PASS":
            return {"status": "HOLD", "dossiers": [], "reviews": [],
                    "issues": ["REGISTRY_INTEGRITY_NOT_PASS"], "execution_authorized": False}
        with self.registry.connect() as db:
            dossiers = [dict(r) for r in db.execute(
                "SELECT dossier_id, dossier_digest, decision_question_digest, profile_id, status, source_count, recorded_at FROM institutional_evidence_dossiers ORDER BY recorded_at DESC LIMIT 100")]
            reviews = [dict(r) for r in db.execute(
                "SELECT review_id, dossier_id, dossier_digest, decision, reviewer, note, recorded_at FROM institutional_dossier_reviews ORDER BY recorded_at DESC LIMIT 200")]
        integrity = self.verify_reviews()
        return {"version": self.VERSION, "status": "PASS" if integrity["status"] == "PASS" else "HOLD",
                "dossiers": dossiers, "reviews": reviews, "review_integrity": integrity,
                "review_decisions": sorted(self.DECISIONS), "source_content_exposed": False,
                "execution_authorized": False}

    def record_review(self, dossier_id: str, dossier_digest: str, decision: str,
                      reviewer: str, note: str) -> dict[str, Any]:
        if not isinstance(dossier_id, str) or not dossier_id.startswith("DOS-") or len(dossier_id) > 40:
            raise ValueError("valid dossier_id is required")
        if not isinstance(dossier_digest, str) or len(dossier_digest) != 64 or any(c not in "0123456789abcdef" for c in dossier_digest):
            raise ValueError("dossier_digest must be a lowercase SHA-256 digest")
        if decision not in self.DECISIONS:
            raise ValueError("unsupported dossier review decision")
        if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer.strip()) > 120:
            raise ValueError("reviewer is required and must be at most 120 characters")
        if not isinstance(note, str) or not note.strip() or len(note.strip()) > 2000:
            raise ValueError("review note is required and must be at most 2000 characters")
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before dossier review")
        with self.registry.connect() as db:
            row = db.execute("SELECT dossier_digest FROM institutional_evidence_dossiers WHERE dossier_id=?", (dossier_id,)).fetchone()
        if row is None or row["dossier_digest"] != dossier_digest:
            raise ValueError("dossier ID and exact digest do not match a registered dossier")
        review = {"review_id": "DSR-" + uuid.uuid4().hex,
                  "dossier_id": dossier_id, "dossier_digest": dossier_digest,
                  "decision": decision, "reviewer": reviewer.strip(),
                  "note": note.strip(), "recorded_at": utc_now()}
        review_digest = hashlib.sha256(canonical(review).encode("utf-8")).hexdigest()
        with self.registry.connect() as db:
            db.execute("INSERT INTO institutional_dossier_reviews VALUES (?, ?, ?, ?, ?, ?, ?)",
                       tuple(review.values()))
        event = self.registry.append_event("INSTITUTIONAL_DOSSIER_HUMAN_REVIEW_RECORDED", {
            "review_id": review["review_id"], "review_digest": review_digest,
            "dossier_id": dossier_id, "dossier_digest": dossier_digest,
            "decision": decision, "reviewer": reviewer.strip()})
        return {"status": "RECORDED", "review": review, "review_digest": review_digest,
                "event_hash": event["event_hash"], "execution_authorized": False}

    def verify_reviews(self) -> dict[str, Any]:
        with self.registry.connect() as db:
            dossier_rows = [dict(r) for r in db.execute("SELECT dossier_id, dossier_digest, decision_question_digest, profile_id, status, source_count, recorded_at FROM institutional_evidence_dossiers")]
            dossier_events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='INSTITUTIONAL_EVIDENCE_DOSSIER_REGISTERED'")]
            rows = [dict(r) for r in db.execute("SELECT * FROM institutional_dossier_reviews ORDER BY recorded_at, review_id")]
            events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='INSTITUTIONAL_DOSSIER_HUMAN_REVIEW_RECORDED'")]
        issues = []
        if len(dossier_rows) != len(dossier_events):
            issues.append("DOSSIER_EVENT_COUNT_MISMATCH")
        dossier_event_by_id = {e.get("dossier_id"): e for e in dossier_events if isinstance(e, dict)}
        for row in dossier_rows:
            event = dossier_event_by_id.get(row["dossier_id"])
            if not event or any(event.get(k) != row[k] for k in ("dossier_digest", "decision_question_digest", "profile_id", "status", "source_count", "recorded_at")):
                issues.append("DOSSIER_EVENT_MISSING_OR_MISMATCH:" + row["dossier_id"])
        if len(rows) != len(events):
            issues.append("REVIEW_EVENT_COUNT_MISMATCH")
        event_by_id = {e.get("review_id"): e for e in events if isinstance(e, dict)}
        for row in rows:
            review = {k: row[k] for k in ("review_id", "dossier_id", "dossier_digest", "decision", "reviewer", "note", "recorded_at")}
            expected = hashlib.sha256(canonical(review).encode("utf-8")).hexdigest()
            event = event_by_id.get(row["review_id"])
            if not event or event.get("review_digest") != expected:
                issues.append("REVIEW_EVENT_MISSING_OR_MISMATCH:" + row["review_id"])
        return {"status": "PASS" if not issues else "HOLD", "review_count": len(rows),
                "event_count": len(events), "issues": issues, "execution_authorized": False}
