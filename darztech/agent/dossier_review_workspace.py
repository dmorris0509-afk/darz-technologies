from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from ..store import Registry, canonical, utc_now


class DossierReviewWorkspace:
    """Local dossier inventory and append-only human review receipts."""

    VERSION = "5.3"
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
            db.execute("""CREATE TABLE IF NOT EXISTS institutional_dossier_decision_links (
                link_id TEXT PRIMARY KEY, dossier_id TEXT NOT NULL, dossier_digest TEXT NOT NULL,
                decision_receipt_id TEXT NOT NULL, decision_receipt_digest TEXT NOT NULL,
                linked_by TEXT NOT NULL, note TEXT NOT NULL, recorded_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS institutional_dossier_closures (
                closure_id TEXT PRIMARY KEY, dossier_id TEXT NOT NULL, dossier_digest TEXT NOT NULL,
                decision_receipt_id TEXT NOT NULL, decision_receipt_digest TEXT NOT NULL,
                closed_by TEXT NOT NULL, rationale TEXT NOT NULL, recorded_at TEXT NOT NULL)""")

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
            decision_links = [dict(r) for r in db.execute(
                "SELECT link_id, dossier_id, dossier_digest, decision_receipt_id, decision_receipt_digest, linked_by, note, recorded_at FROM institutional_dossier_decision_links ORDER BY recorded_at DESC LIMIT 200")]
            closures = [dict(r) for r in db.execute(
                "SELECT closure_id, dossier_id, dossier_digest, decision_receipt_id, decision_receipt_digest, closed_by, rationale, recorded_at FROM institutional_dossier_closures ORDER BY recorded_at DESC LIMIT 200")]
        integrity = self.verify_reviews()
        return {"version": self.VERSION, "status": "PASS" if integrity["status"] == "PASS" else "HOLD",
                "dossiers": dossiers, "reviews": reviews, "decision_links": decision_links, "closures": closures, "review_integrity": integrity,
                "review_decisions": sorted(self.DECISIONS), "accountability_audit": self.audit(),
                "source_content_exposed": False, "execution_authorized": False}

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

    def link_decision(self, dossier_id: str, dossier_digest: str, receipt_id: str,
                      linked_by: str, note: str) -> dict[str, Any]:
        if not isinstance(dossier_id, str) or not dossier_id.startswith("DOS-") or len(dossier_id) > 40:
            raise ValueError("valid dossier_id is required")
        if not isinstance(dossier_digest, str) or len(dossier_digest) != 64 or any(c not in "0123456789abcdef" for c in dossier_digest):
            raise ValueError("dossier_digest must be a lowercase SHA-256 digest")
        if not isinstance(receipt_id, str) or not receipt_id.strip() or len(receipt_id) > 100:
            raise ValueError("decision receipt ID is required")
        if not isinstance(linked_by, str) or not linked_by.strip() or len(linked_by.strip()) > 120:
            raise ValueError("linking operator is required and must be at most 120 characters")
        if not isinstance(note, str) or not note.strip() or len(note.strip()) > 2000:
            raise ValueError("linkage rationale is required and must be at most 2000 characters")
        if self.registry.verify().get("overall") != "PASS" or self.verify_reviews()["status"] != "PASS":
            raise RuntimeError("registry and dossier review integrity must PASS before decision linkage")
        with self.registry.connect() as db:
            dossier = db.execute("SELECT dossier_digest FROM institutional_evidence_dossiers WHERE dossier_id=?", (dossier_id,)).fetchone()
            prior_review = db.execute("SELECT 1 FROM institutional_dossier_reviews WHERE dossier_id=? AND dossier_digest=?", (dossier_id, dossier_digest)).fetchone()
            receipt = db.execute("SELECT * FROM governance_decisions WHERE receipt_id=?", (receipt_id.strip(),)).fetchone()
        if dossier is None or dossier["dossier_digest"] != dossier_digest:
            raise ValueError("dossier ID and exact digest do not match a registered dossier")
        if prior_review is None:
            raise ValueError("a human dossier review receipt is required before decision linkage")
        if receipt is None:
            raise ValueError("governance decision receipt was not found")
        receipt_record = dict(receipt)
        receipt_digest = hashlib.sha256(canonical(receipt_record).encode("utf-8")).hexdigest()
        with self.registry.connect() as db:
            duplicate = db.execute("SELECT 1 FROM institutional_dossier_decision_links WHERE dossier_id=? AND decision_receipt_id=?", (dossier_id, receipt_id.strip())).fetchone()
        if duplicate:
            raise ValueError("this dossier is already linked to that decision receipt")
        link = {"link_id": "DSL-" + uuid.uuid4().hex, "dossier_id": dossier_id,
                "dossier_digest": dossier_digest, "decision_receipt_id": receipt_id.strip(),
                "decision_receipt_digest": receipt_digest, "linked_by": linked_by.strip(),
                "note": note.strip(), "recorded_at": utc_now()}
        link_digest = hashlib.sha256(canonical(link).encode("utf-8")).hexdigest()
        with self.registry.connect() as db:
            db.execute("INSERT INTO institutional_dossier_decision_links VALUES (?, ?, ?, ?, ?, ?, ?, ?)", tuple(link.values()))
        event = self.registry.append_event("INSTITUTIONAL_DOSSIER_DECISION_LINKED", {
            "link_id": link["link_id"], "link_digest": link_digest,
            "dossier_id": dossier_id, "dossier_digest": dossier_digest,
            "decision_receipt_id": receipt_id.strip(), "decision_receipt_digest": receipt_digest,
            "linked_by": linked_by.strip(), "recorded_at": link["recorded_at"]})
        return {"status": "LINKED_FOR_TRACEABILITY", "link": link,
                "link_digest": link_digest, "event_hash": event["event_hash"],
                "execution_authorized": False}

    def close_case(self, dossier_id: str, dossier_digest: str, receipt_id: str,
                   closed_by: str, rationale: str) -> dict[str, Any]:
        if not isinstance(dossier_id, str) or not dossier_id.startswith("DOS-") or len(dossier_id) > 40:
            raise ValueError("valid dossier_id is required")
        if not isinstance(dossier_digest, str) or len(dossier_digest) != 64 or any(c not in "0123456789abcdef" for c in dossier_digest):
            raise ValueError("dossier_digest must be a lowercase SHA-256 digest")
        if not isinstance(receipt_id, str) or not receipt_id.strip() or len(receipt_id) > 100:
            raise ValueError("decision receipt ID is required")
        if not isinstance(closed_by, str) or not closed_by.strip() or len(closed_by.strip()) > 120:
            raise ValueError("closing operator is required and must be at most 120 characters")
        if not isinstance(rationale, str) or not rationale.strip() or len(rationale.strip()) > 2000:
            raise ValueError("closure rationale is required and must be at most 2000 characters")
        if self.registry.verify().get("overall") != "PASS" or self.verify_reviews()["status"] != "PASS":
            raise RuntimeError("registry and dossier accountability integrity must PASS before closure")
        with self.registry.connect() as db:
            dossier = db.execute("SELECT dossier_digest FROM institutional_evidence_dossiers WHERE dossier_id=?", (dossier_id,)).fetchone()
            reviews = db.execute("SELECT decision FROM institutional_dossier_reviews WHERE dossier_id=? AND dossier_digest=? ORDER BY recorded_at DESC, review_id DESC", (dossier_id, dossier_digest)).fetchall()
            link = db.execute("SELECT * FROM institutional_dossier_decision_links WHERE dossier_id=? AND dossier_digest=? AND decision_receipt_id=?", (dossier_id, dossier_digest, receipt_id.strip())).fetchone()
            receipt = db.execute("SELECT * FROM governance_decisions WHERE receipt_id=?", (receipt_id.strip(),)).fetchone()
            prior = db.execute("SELECT 1 FROM institutional_dossier_closures WHERE dossier_id=?", (dossier_id,)).fetchone()
        if dossier is None or dossier["dossier_digest"] != dossier_digest:
            raise ValueError("dossier ID and exact digest do not match a registered dossier")
        if not reviews or reviews[0]["decision"] not in {"ACCEPTED_FOR_REVIEW", "REJECTED"}:
            raise ValueError("latest dossier review must be ACCEPTED_FOR_REVIEW or REJECTED before closure")
        if link is None or receipt is None:
            raise ValueError("an exact linked governance decision receipt is required before closure")
        if receipt["decision"] not in {"APPROVE", "REJECT"}:
            raise ValueError("only a final APPROVE or REJECT decision receipt can support closure")
        receipt_record = dict(receipt)
        receipt_digest = hashlib.sha256(canonical(receipt_record).encode("utf-8")).hexdigest()
        if receipt_digest != link["decision_receipt_digest"]:
            raise RuntimeError("linked decision receipt digest changed; closure held")
        if prior:
            raise ValueError("dossier case already has a closure receipt")
        closure = {"closure_id": "DSC-" + uuid.uuid4().hex, "dossier_id": dossier_id,
                   "dossier_digest": dossier_digest, "decision_receipt_id": receipt_id.strip(),
                   "decision_receipt_digest": receipt_digest, "closed_by": closed_by.strip(),
                   "rationale": rationale.strip(), "recorded_at": utc_now()}
        closure_digest = hashlib.sha256(canonical(closure).encode("utf-8")).hexdigest()
        with self.registry.connect() as db:
            db.execute("INSERT INTO institutional_dossier_closures VALUES (?, ?, ?, ?, ?, ?, ?, ?)", tuple(closure.values()))
        event = self.registry.append_event("INSTITUTIONAL_DOSSIER_CASE_CLOSED", {
            "closure_id": closure["closure_id"], "closure_digest": closure_digest,
            "dossier_id": dossier_id, "dossier_digest": dossier_digest,
            "decision_receipt_id": receipt_id.strip(), "decision_receipt_digest": receipt_digest,
            "closed_by": closed_by.strip(), "recorded_at": closure["recorded_at"]})
        return {"status": "CLOSED_BY_HUMAN_RECEIPT", "closure": closure,
                "closure_digest": closure_digest, "event_hash": event["event_hash"],
                "execution_authorized": False}

    def audit(self) -> dict[str, Any]:
        if self.registry.verify().get("overall") != "PASS":
            return {"version": self.VERSION, "status": "HOLD",
                    "issues": ["REGISTRY_INTEGRITY_NOT_PASS"], "execution_authorized": False}
        integrity = self.verify_reviews()
        with self.registry.connect() as db:
            dossiers = [dict(r) for r in db.execute("SELECT dossier_id, dossier_digest, status, source_count, recorded_at FROM institutional_evidence_dossiers ORDER BY recorded_at, dossier_id LIMIT 1000")]
            reviews = [dict(r) for r in db.execute("SELECT review_id, dossier_id, dossier_digest, decision, reviewer, recorded_at FROM institutional_dossier_reviews ORDER BY recorded_at, review_id LIMIT 2000")]
            links = [dict(r) for r in db.execute("SELECT link_id, dossier_id, dossier_digest, decision_receipt_id, decision_receipt_digest, recorded_at FROM institutional_dossier_decision_links ORDER BY recorded_at, link_id LIMIT 2000")]
            closures = [dict(r) for r in db.execute("SELECT closure_id, dossier_id, dossier_digest, decision_receipt_id, decision_receipt_digest, closed_by, rationale, recorded_at FROM institutional_dossier_closures ORDER BY recorded_at, closure_id LIMIT 1000")]
            table = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_decisions'").fetchone()
            decisions = [dict(r) for r in db.execute("SELECT receipt_id, policy_id, policy_version, assessment_digest, decision, approver, approver_role, recorded_at FROM governance_decisions ORDER BY recorded_at, receipt_id LIMIT 2000")] if table else []
        latest_review = {}
        for item in reviews:
            latest_review[item["dossier_id"]] = item
        linked_dossiers = {x["dossier_id"] for x in links}
        closed_ids = {x["dossier_id"] for x in closures}
        decision_ids = {x["receipt_id"] for x in decisions}
        linked_decisions = {x["decision_receipt_id"] for x in links}
        cases = []
        counts = {"OPEN_REVIEW": 0, "REVIEWED_WITH_GAPS": 0, "ESCALATED": 0,
                  "AWAITING_DECISION_LINK": 0, "LINKED_FOR_TRACEABILITY": 0,
                  "CLOSED_BY_HUMAN_RECEIPT": 0, "REJECTED_REVIEW": 0}
        for dossier in dossiers:
            review = latest_review.get(dossier["dossier_id"])
            if dossier["dossier_id"] in closed_ids:
                state = "CLOSED_BY_HUMAN_RECEIPT"
            elif review is None:
                state = "OPEN_REVIEW"
            elif review["decision"] == "REVIEWED_WITH_GAPS":
                state = "REVIEWED_WITH_GAPS"
            elif review["decision"] == "ESCALATED":
                state = "ESCALATED"
            elif review["decision"] == "REJECTED":
                state = "REJECTED_REVIEW"
            elif dossier["dossier_id"] not in linked_dossiers:
                state = "AWAITING_DECISION_LINK"
            else:
                state = "LINKED_FOR_TRACEABILITY"
            counts[state] += 1
            cases.append({"dossier_id": dossier["dossier_id"], "dossier_digest": dossier["dossier_digest"],
                          "case_state": state, "latest_review_id": review["review_id"] if review else None,
                          "latest_review_decision": review["decision"] if review else None,
                          "linked_decision_receipts": [x["decision_receipt_id"] for x in links if x["dossier_id"] == dossier["dossier_id"]],
                          "closure_receipt_id": next((x["closure_id"] for x in closures if x["dossier_id"] == dossier["dossier_id"]), None)})
        issues = []
        if len(dossiers) >= 1000 or len(reviews) >= 2000 or len(links) >= 2000 or len(closures) >= 1000 or len(decisions) >= 2000:
            issues.append("AUDIT_RESULT_LIMIT_REACHED")
        if integrity["status"] != "PASS":
            issues.append("DOSSIER_ACCOUNTABILITY_INTEGRITY_HOLD")
        unlinked = [x for x in decisions if x["receipt_id"] not in linked_decisions]
        return {"version": self.VERSION, "status": "PASS" if not issues else "HOLD",
                "integrity": integrity, "case_counts": counts, "cases": cases,
                "unlinked_decision_receipts": unlinked,
                "unlinked_decision_count": len(unlinked),
                "closure_count": len(closures), "decision_receipt_count": len(decisions),
                "human_review_required": True, "audit_is_read_only": True,
                "identity_authenticated": False, "execution_authorized": False,
                "issues": issues}

    def verify_reviews(self) -> dict[str, Any]:
        with self.registry.connect() as db:
            dossier_rows = [dict(r) for r in db.execute("SELECT dossier_id, dossier_digest, decision_question_digest, profile_id, status, source_count, recorded_at FROM institutional_evidence_dossiers")]
            dossier_events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='INSTITUTIONAL_EVIDENCE_DOSSIER_REGISTERED'")]
            rows = [dict(r) for r in db.execute("SELECT * FROM institutional_dossier_reviews ORDER BY recorded_at, review_id")]
            events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='INSTITUTIONAL_DOSSIER_HUMAN_REVIEW_RECORDED'")]
            link_rows = [dict(r) for r in db.execute("SELECT * FROM institutional_dossier_decision_links ORDER BY recorded_at, link_id")]
            link_events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='INSTITUTIONAL_DOSSIER_DECISION_LINKED'")]
            closure_rows = [dict(r) for r in db.execute("SELECT * FROM institutional_dossier_closures ORDER BY recorded_at, closure_id")]
            closure_events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='INSTITUTIONAL_DOSSIER_CASE_CLOSED'")]
            decision_table = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_decisions'").fetchone()
            decisions = ({r["receipt_id"]: dict(r) for r in db.execute("SELECT * FROM governance_decisions")}
                         if decision_table else {})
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
        if len(link_rows) != len(link_events):
            issues.append("DECISION_LINK_EVENT_COUNT_MISMATCH")
        link_event_by_id = {e.get("link_id"): e for e in link_events if isinstance(e, dict)}
        for row in link_rows:
            link = {k: row[k] for k in ("link_id", "dossier_id", "dossier_digest", "decision_receipt_id", "decision_receipt_digest", "linked_by", "note", "recorded_at")}
            expected = hashlib.sha256(canonical(link).encode("utf-8")).hexdigest()
            event = link_event_by_id.get(row["link_id"])
            if not event or event.get("link_digest") != expected:
                issues.append("DECISION_LINK_EVENT_MISSING_OR_MISMATCH:" + row["link_id"])
            receipt = decisions.get(row["decision_receipt_id"])
            if receipt is None or hashlib.sha256(canonical(receipt).encode("utf-8")).hexdigest() != row["decision_receipt_digest"]:
                issues.append("LINKED_DECISION_RECEIPT_MISSING_OR_CHANGED:" + row["link_id"])
            dossier = next((d for d in dossier_rows if d["dossier_id"] == row["dossier_id"]), None)
            if dossier is None or dossier["dossier_digest"] != row["dossier_digest"]:
                issues.append("LINKED_DOSSIER_MISSING_OR_CHANGED:" + row["link_id"])
            if not any(r["dossier_id"] == row["dossier_id"] and r["dossier_digest"] == row["dossier_digest"] for r in rows):
                issues.append("LINKED_DOSSIER_HAS_NO_HUMAN_REVIEW:" + row["link_id"])
        if len(closure_rows) != len(closure_events):
            issues.append("CASE_CLOSURE_EVENT_COUNT_MISMATCH")
        closure_event_by_id = {e.get("closure_id"): e for e in closure_events if isinstance(e, dict)}
        for row in closure_rows:
            closure = {k: row[k] for k in ("closure_id", "dossier_id", "dossier_digest", "decision_receipt_id", "decision_receipt_digest", "closed_by", "rationale", "recorded_at")}
            expected = hashlib.sha256(canonical(closure).encode("utf-8")).hexdigest()
            event = closure_event_by_id.get(row["closure_id"])
            if not event or event.get("closure_digest") != expected:
                issues.append("CASE_CLOSURE_EVENT_MISSING_OR_MISMATCH:" + row["closure_id"])
            receipt = decisions.get(row["decision_receipt_id"])
            if receipt is None or hashlib.sha256(canonical(receipt).encode("utf-8")).hexdigest() != row["decision_receipt_digest"]:
                issues.append("CLOSED_DECISION_RECEIPT_MISSING_OR_CHANGED:" + row["closure_id"])
            if not any(x["dossier_id"] == row["dossier_id"] and x["dossier_digest"] == row["dossier_digest"] and x["decision_receipt_id"] == row["decision_receipt_id"] for x in link_rows):
                issues.append("CLOSURE_LINKAGE_MISSING:" + row["closure_id"])
        return {"status": "PASS" if not issues else "HOLD", "review_count": len(rows),
                "decision_link_count": len(link_rows), "closure_count": len(closure_rows),
                "event_count": len(events), "decision_link_event_count": len(link_events),
                "closure_event_count": len(closure_events), "issues": issues, "execution_authorized": False}
