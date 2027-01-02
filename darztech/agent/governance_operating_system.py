from __future__ import annotations

import hashlib
import json
import re
import uuid
from typing import Any

from ..store import Registry, canonical, utc_now
from .constitutional_governance import ConstitutionalGovernanceEngine
from .governance_control import GovernanceControlPlane
from .evidence_intelligence import EvidenceIntelligenceEngine

_ID = re.compile(r"^[A-Z0-9][A-Z0-9_.-]{2,79}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class GovernanceOperatingSystem:
    """Controlled evidence-backed drafting, independent human review, registration and assurance."""

    VERSION = "4.2"

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        ConstitutionalGovernanceEngine(registry)
        GovernanceControlPlane(registry)
        with registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS governance_operating_drafts (
                draft_id TEXT PRIMARY KEY, draft_type TEXT NOT NULL, payload_json TEXT NOT NULL,
                payload_digest TEXT NOT NULL, author TEXT NOT NULL, status TEXT NOT NULL,
                recorded_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS governance_operating_reviews (
                draft_id TEXT PRIMARY KEY, decision TEXT NOT NULL, reviewer TEXT NOT NULL,
                note TEXT NOT NULL, registered_id TEXT NOT NULL, registered_version INTEGER NOT NULL,
                recorded_at TEXT NOT NULL)""")

    def verify(self) -> dict[str, Any]:
        if self.registry.verify().get("overall") != "PASS":
            return {"status": "HOLD", "issues": ["REGISTRY_INTEGRITY_NOT_PASS"]}
        with self.registry.connect() as db:
            drafts = [dict(r) for r in db.execute("SELECT * FROM governance_operating_drafts")]
            reviews = [dict(r) for r in db.execute("SELECT * FROM governance_operating_reviews")]
            draft_events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='GOVERNANCE_OS_DRAFT_CREATED'")]
            review_events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='GOVERNANCE_OS_DRAFT_REVIEWED'")]
        issues = []
        if len(drafts) != len(draft_events): issues.append("DRAFT_EVENT_COUNT_MISMATCH")
        if len(reviews) != len(review_events): issues.append("REVIEW_EVENT_COUNT_MISMATCH")
        for row in drafts:
            matches = [e for e in draft_events if e.get("draft_id") == row["draft_id"]]
            if len(matches) != 1 or {k: v for k, v in matches[0].items() if k != "event_hash"} != row:
                issues.append("DRAFT_EVENT_MISMATCH:" + row["draft_id"])
            try:
                payload = json.loads(row["payload_json"])
                if hashlib.sha256(canonical(payload).encode()).hexdigest() != row["payload_digest"]:
                    issues.append("DRAFT_DIGEST_MISMATCH:" + row["draft_id"])
            except (TypeError, json.JSONDecodeError):
                issues.append("DRAFT_PAYLOAD_INVALID:" + row["draft_id"])
        draft_by_id = {r["draft_id"]: r for r in drafts}
        with self.registry.connect() as db:
            for row in reviews:
                matches = [e for e in review_events if e.get("draft_id") == row["draft_id"]]
                if len(matches) != 1 or {k: v for k, v in matches[0].items() if k != "event_hash"} != row:
                    issues.append("REVIEW_EVENT_MISMATCH:" + row["draft_id"])
                draft = draft_by_id.get(row["draft_id"])
                if draft is None:
                    continue
                payload = json.loads(draft["payload_json"])
                if row["decision"] == "REJECT":
                    if row["registered_id"] or row["registered_version"] != 0:
                        issues.append("REJECTED_DRAFT_HAS_REGISTRATION_REFERENCE:" + row["draft_id"])
                    continue
                if row["decision"] != "APPROVE":
                    issues.append("INVALID_REVIEW_DECISION:" + row["draft_id"])
                    continue
                expected_id = payload.get("charter_id") if draft["draft_type"] == "CHARTER" else payload.get("policy_id")
                if row["registered_id"] != expected_id or row["registered_version"] < 1:
                    issues.append("APPROVAL_REGISTRATION_REFERENCE_MISMATCH:" + row["draft_id"])
                    continue
                if draft["draft_type"] == "CHARTER":
                    target = db.execute("SELECT * FROM constitutional_charters WHERE charter_id=? AND version=?",
                        (row["registered_id"], row["registered_version"])).fetchone()
                    expected = target is not None and target["title"] == payload["title"] and target["source_digest"] == payload["source_digest"] and target["authored_by"] == draft["author"] and json.loads(target["principles_json"]) == payload["principles"] and json.loads(target["permitted_categories_json"]) == sorted({x.casefold() for x in payload["permitted_categories"]}) and json.loads(target["required_policy_ids_json"]) == sorted({x.upper() for x in payload["required_policy_ids"]})
                elif draft["draft_type"] == "POLICY":
                    target = db.execute("SELECT * FROM governance_policies WHERE policy_id=? AND version=?",
                        (row["registered_id"], row["registered_version"])).fetchone()
                    expected = target is not None and target["category"] == payload["category"] and target["source_digest"] == payload["source_digest"] and target["authored_by"] == draft["author"] and target["policy_text"] == payload["policy_text"] and json.loads(target["required_roles_json"]) == sorted(set(payload["required_roles"])) and json.loads(target["required_topics_json"]) == payload["required_topics"]
                else:
                    expected = False
                if not expected:
                    issues.append("APPROVAL_REGISTRATION_CONTENT_MISMATCH:" + row["draft_id"])
        if any(e.get("draft_id") not in {r["draft_id"] for r in drafts} for e in draft_events + review_events):
            issues.append("ORPHAN_OPERATING_SYSTEM_EVENT")
        return {"status": "PASS" if not issues else "HOLD", "draft_count": len(drafts),
                "review_count": len(reviews), "issues": issues, "execution_authorized": False}

    def _create(self, draft_type: str, payload: dict[str, Any], author: str) -> dict[str, Any]:
        if not isinstance(author, str) or not author.strip() or len(author.strip()) > 160:
            raise ValueError("author is required (max 160 characters)")
        if self.verify()["status"] != "PASS":
            raise RuntimeError("governance operating system integrity must PASS")
        digest = hashlib.sha256(canonical(payload).encode()).hexdigest()
        record = {"draft_id": "GOS-" + uuid.uuid4().hex[:16].upper(), "draft_type": draft_type,
                  "payload_json": canonical(payload), "payload_digest": digest,
                  "author": author.strip(), "status": "PENDING_HUMAN_REVIEW", "recorded_at": utc_now()}
        with self.registry.connect() as db:
            db.execute("INSERT INTO governance_operating_drafts VALUES (?,?,?,?,?,?,?)", tuple(record.values()))
        event = self.registry.append_event("GOVERNANCE_OS_DRAFT_CREATED", record)
        return {"draft_id": record["draft_id"], "draft_type": draft_type,
                "payload_digest": digest, "author": record["author"],
                "status": record["status"], "recorded_at": record["recorded_at"],
                "event_hash": event["event_hash"], "registration_performed": False}

    def draft_charter(self, charter_id: str, title: str, principles: list[str],
                      permitted_categories: list[str], required_policy_ids: list[str],
                      source_digest: str, author: str) -> dict[str, Any]:
        charter_id = charter_id.strip().upper() if isinstance(charter_id, str) else ""
        if not _ID.fullmatch(charter_id): raise ValueError("invalid charter ID")
        if not isinstance(title, str) or not title.strip(): raise ValueError("charter title is required")
        for label, values, minimum in (("principles", principles, 1), ("permitted categories", permitted_categories, 1), ("required policies", required_policy_ids, 0)):
            if not isinstance(values, list) or not minimum <= len(values) <= 30 or any(not isinstance(x, str) or not x.strip() or len(x) > 160 for x in values):
                raise ValueError(f"{label} must contain {minimum}-30 valid entries")
        self._require_evidence(source_digest)
        payload = {"charter_id": charter_id, "title": title.strip(),
            "principles": [x.strip() for x in principles],
            "permitted_categories": [x.strip() for x in permitted_categories],
            "required_policy_ids": [x.strip().upper() for x in required_policy_ids],
            "source_digest": source_digest}
        return self._create("CHARTER", payload, author)

    def draft_policy(self, policy_id: str, category: str, required_roles: list[str],
                     required_topics: list[str], source_digest: str, author: str,
                     policy_text: str) -> dict[str, Any]:
        policy_id = policy_id.strip().upper() if isinstance(policy_id, str) else ""
        if not _ID.fullmatch(policy_id): raise ValueError("invalid policy ID")
        if not isinstance(category, str) or not category.strip() or not isinstance(policy_text, str) or not policy_text.strip() or len(policy_text) > 4000:
            raise ValueError("policy category and policy text are required (text max 4000 characters)")
        for label, values in (("required roles", required_roles), ("required topics", required_topics)):
            if not isinstance(values, list) or not 1 <= len(values) <= 20 or any(not isinstance(x, str) or not x.strip() or len(x) > 160 for x in values):
                raise ValueError(f"{label} must contain 1-20 valid entries")
        self._require_evidence(source_digest)
        payload = {"policy_id": policy_id, "category": category.strip(),
            "required_roles": [x.strip() for x in required_roles],
            "required_topics": [x.strip() for x in required_topics],
            "source_digest": source_digest, "policy_text": policy_text.strip()}
        return self._create("POLICY", payload, author)

    def _require_evidence(self, digest: str) -> None:
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise ValueError("source digest must be lowercase SHA-256")
        with self.registry.connect() as db:
            if not db.execute("SELECT 1 FROM evidence WHERE digest=?", (digest,)).fetchone():
                raise ValueError("draft requires registered evidence")

    def list_drafts(self) -> list[dict[str, Any]]:
        if self.verify()["status"] != "PASS": raise RuntimeError("operating system integrity must PASS")
        with self.registry.connect() as db:
            rows = db.execute("""SELECT d.*, r.decision, r.reviewer, r.note, r.registered_id,
                r.registered_version, r.recorded_at AS reviewed_at FROM governance_operating_drafts d
                LEFT JOIN governance_operating_reviews r ON d.draft_id=r.draft_id
                ORDER BY d.recorded_at, d.draft_id""").fetchall()
        result = []
        for row in rows:
            item = dict(row); item["payload"] = json.loads(item.pop("payload_json"))
            if item.get("decision"):
                item["status"] = "REGISTERED" if item["decision"] == "APPROVE" else "REJECTED"
            result.append(item)
        return result

    def review(self, draft_id: str, decision: str, reviewer: str, note: str) -> dict[str, Any]:
        decision = decision.upper() if isinstance(decision, str) else ""
        if decision not in {"APPROVE", "REJECT"}: raise ValueError("decision must be APPROVE or REJECT")
        if not isinstance(reviewer, str) or not reviewer.strip() or not isinstance(note, str) or not note.strip():
            raise ValueError("reviewer and note are required")
        if self.verify()["status"] != "PASS": raise RuntimeError("operating system integrity must PASS")
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM governance_operating_drafts WHERE draft_id=?", (draft_id,)).fetchone()
            prior = db.execute("SELECT 1 FROM governance_operating_reviews WHERE draft_id=?", (draft_id,)).fetchone()
        if row is None: raise ValueError("draft not found")
        if prior: raise ValueError("draft already has a final review receipt")
        if reviewer.strip().casefold() == row["author"].strip().casefold():
            raise PermissionError("draft author cannot review their own draft")
        payload = json.loads(row["payload_json"])
        registered_id = ""
        registered_version = 0
        if decision == "APPROVE":
            if row["draft_type"] == "CHARTER":
                engine = ConstitutionalGovernanceEngine(self.registry)
                with self.registry.connect() as db:
                    current = db.execute("SELECT MAX(version) AS version FROM constitutional_charters WHERE charter_id=?", (payload["charter_id"],)).fetchone()["version"]
                registered_version = (current or 0) + 1
                engine.register(payload["charter_id"], registered_version, payload["title"],
                    payload["principles"], payload["permitted_categories"], payload["required_policy_ids"],
                    payload["source_digest"], row["author"])
                registered_id = payload["charter_id"]
            elif row["draft_type"] == "POLICY":
                engine = GovernanceControlPlane(self.registry)
                with self.registry.connect() as db:
                    current = db.execute("SELECT MAX(version) AS version FROM governance_policies WHERE policy_id=?", (payload["policy_id"],)).fetchone()["version"]
                registered_version = (current or 0) + 1
                engine.register_policy(payload["policy_id"], payload["category"], payload["required_roles"],
                    payload["required_topics"], payload["source_digest"], row["author"], payload["policy_text"], registered_version)
                registered_id = payload["policy_id"]
            else:
                raise RuntimeError("unsupported draft type")
        review_record = {"draft_id": draft_id, "decision": decision, "reviewer": reviewer.strip(),
            "note": note.strip(), "registered_id": registered_id, "registered_version": registered_version,
            "recorded_at": utc_now()}
        with self.registry.connect() as db:
            db.execute("INSERT INTO governance_operating_reviews VALUES (?,?,?,?,?,?,?)", tuple(review_record.values()))
        event = self.registry.append_event("GOVERNANCE_OS_DRAFT_REVIEWED", review_record)
        return review_record | {"event_hash": event["event_hash"],
            "registration_performed": decision == "APPROVE", "execution_authorized": False}

    def assess_charter_foundation(self, title: str, principles: list[str],
                                  source_digests: list[str], limit: int = 100) -> dict[str, Any]:
        """Build a non-authoritative, passage-linked foundation assessment; never drafts or registers."""
        if not isinstance(title, str) or not title.strip() or len(title) > 200:
            raise ValueError("charter title is required (max 200 characters)")
        if not isinstance(principles, list) or not 1 <= len(principles) <= 30:
            raise ValueError("principles must contain 1-30 entries")
        if any(not isinstance(x, str) or not x.strip() or len(x) > 300 for x in principles):
            raise ValueError("each principle must be non-empty and at most 300 characters")
        if not isinstance(source_digests, list) or not 1 <= len(source_digests) <= 50:
            raise ValueError("source digests must contain 1-50 entries")
        if len(set(source_digests)) != len(source_digests) or any(
                not isinstance(x, str) or not _DIGEST.fullmatch(x) for x in source_digests):
            raise ValueError("source digests must be unique lowercase SHA-256 values")
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        report = EvidenceIntelligenceEngine(self.registry).inspect(limit=limit)
        source_by_digest = {x["digest"]: x for x in report["sources"]}
        missing = [x for x in source_digests if x not in source_by_digest]
        if missing:
            raise ValueError("one or more source digests are not registered and inspectable")
        selected = [source_by_digest[x] for x in source_digests]
        passages = [p for p in report["passages"] if p["source_digest"] in set(source_digests)]
        stop = {"the", "and", "for", "with", "from", "that", "this", "are", "was",
                "were", "into", "before", "after", "must", "shall", "should", "will",
                "can", "may", "not", "all", "any", "each", "their", "they", "them",
                "our", "its", "through", "under", "over", "between", "within"}
        def terms(value: str) -> set[str]:
            return {x for x in re.findall(r"[a-z0-9]+", value.casefold())
                    if len(x) > 2 and x not in stop}
        mapped = []
        gaps = []
        for principle in principles:
            wanted = terms(principle)
            hits = []
            for passage in passages:
                found = wanted & terms(passage["text"])
                if found:
                    hits.append({"source_digest": passage["source_digest"],
                        "line_start": passage["line_start"], "line_end": passage["line_end"],
                        "passage_digest": passage["passage_digest"],
                        "matched_terms": sorted(found), "match_method": "LEXICAL_OVERLAP_ONLY"})
            mapped.append({"principle": principle, "supporting_passages": hits,
                           "status": "PASSAGE_MATCH_FOUND" if hits else "NO_LEXICAL_PASSAGE_MATCH"})
            if not hits:
                gaps.append(principle)
        source_warnings = []
        for item in selected:
            if item["classification"] in {"PUBLIC_DEMO", "PRIVATE_LOCAL"}:
                source_warnings.append({"source_digest": item["digest"],
                    "classification": item["classification"],
                    "warning": "NON_INSTITUTIONAL_SOURCE_CLASSIFICATION_REQUIRES_HUMAN_JUSTIFICATION"})
            if item["extraction_method"] not in {"EXTRACTED_UTF8_TEXT", "PARSED_JSON_UTF8"}:
                source_warnings.append({"source_digest": item["digest"],
                    "classification": item["classification"],
                    "warning": "SOURCE_CONTENT_NOT_EXTRACTED"})
        report_out = {"version": "4.2", "title": title.strip(),
            "status": "FOUNDATION_GAPS" if gaps or source_warnings else "FOUNDATION_FOR_HUMAN_REVIEW",
            "principle_count": len(principles), "mapped_principle_count": len(principles) - len(gaps),
            "unmapped_principles": gaps, "principle_assessments": mapped,
            "sources": [{"digest": x["digest"], "original_name": x["original_name"],
                "media_type": x["media_type"], "classification": x["classification"],
                "extraction_method": x["extraction_method"], "line_count": x["line_count"]}
                for x in selected],
            "source_warnings": source_warnings,
            "limitations": ["Lexical overlap is not semantic support or proof.",
                "A passage match does not establish authority, authenticity, currency, legal sufficiency, or truth.",
                "Source classification warnings require human justification; no source is certified as authoritative.",
                "This assessment does not create a charter draft, register a charter, or authorize execution."],
            "draft_created": False, "registration_performed": False,
            "execution_authorized": False}
        report_out["report_digest"] = hashlib.sha256(canonical(report_out).encode()).hexdigest()
        event = self.registry.append_event("GOVERNANCE_CHARTER_FOUNDATION_ASSESSED", {
            "version": "4.2", "status": report_out["status"],
            "source_digests": source_digests, "principle_count": len(principles),
            "mapped_principle_count": report_out["mapped_principle_count"],
            "unmapped_principle_count": len(gaps), "report_digest": report_out["report_digest"]})
        report_out["event_hash"] = event["event_hash"]
        return report_out

    def assess(self) -> dict[str, Any]:
        integrity = self.verify()
        with self.registry.connect() as db:
            counts = {"charters": db.execute("SELECT COUNT(*) FROM constitutional_charters").fetchone()[0],
                "policies": db.execute("SELECT COUNT(*) FROM governance_policies").fetchone()[0],
                "pending_drafts": db.execute("SELECT COUNT(*) FROM governance_operating_drafts d LEFT JOIN governance_operating_reviews r ON d.draft_id=r.draft_id WHERE r.draft_id IS NULL").fetchone()[0],
                "registered_drafts": db.execute("SELECT COUNT(*) FROM governance_operating_reviews WHERE decision='APPROVE'").fetchone()[0],
                "rejected_drafts": db.execute("SELECT COUNT(*) FROM governance_operating_reviews WHERE decision='REJECT'").fetchone()[0]}
        blockers = []
        if integrity["status"] != "PASS": blockers.append("OPERATING_SYSTEM_INTEGRITY_NOT_PASS")
        if counts["charters"] == 0: blockers.append("NO_REGISTERED_CHARTER")
        if counts["policies"] == 0: blockers.append("NO_REGISTERED_POLICIES")
        report = {"version": self.VERSION, "status": "HOLD" if integrity["status"] != "PASS" else ("INCOMPLETE" if blockers else "READY_FOR_HUMAN_REVIEW"),
            "integrity": integrity["status"], "counts": counts, "blockers": blockers,
            "human_review_required": True, "author_reviewer_separation_enforced": True,
            "identity_authentication": "NOT_ESTABLISHED", "execution_authorized": False}
        report["report_digest"] = hashlib.sha256(canonical(report).encode()).hexdigest()
        return report
