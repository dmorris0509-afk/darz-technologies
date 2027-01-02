from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from ..store import Registry, canonical
from .evidence_intelligence import EvidenceIntelligenceEngine
from .governance_lifecycle import GovernanceLifecycleEngine


class EvidenceConflictCurrencyEngine:
    """Deterministic source conflict and review-age screening; never infers truth or currency."""

    VERSION = "4.5"

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)

    def assess(self, stale_after_days: int = 90, limit: int = 100) -> dict[str, Any]:
        if not isinstance(stale_after_days, int) or isinstance(stale_after_days, bool) or not 1 <= stale_after_days <= 3650:
            raise ValueError("stale_after_days must be between 1 and 3650")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before source intelligence")
        inspection = EvidenceIntelligenceEngine(self.registry).inspect(limit=limit)
        lifecycle = GovernanceLifecycleEngine(self.registry).list_records()
        latest: dict[str, dict[str, Any]] = {}
        for record in lifecycle:
            if record["record_type"] == "EVIDENCE":
                latest[record["source_digest"]] = record
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=stale_after_days)
        with self.registry.connect() as db:
            rows = db.execute(
                "SELECT digest, original_name, classification, stored_at FROM evidence ORDER BY stored_at"
            ).fetchall()
        sources = []
        for row in rows:
            item = dict(row)
            try:
                registered = datetime.fromisoformat(item["stored_at"])
                if registered.tzinfo is None:
                    registered = registered.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                raise RuntimeError("registered evidence has an invalid registration timestamp")
            review = latest.get(item["digest"])
            age = max(0, (now - registered).days)
            sources.append({
                "source_digest": item["digest"],
                "original_name": item["original_name"],
                "classification": item["classification"],
                "registered_at": item["stored_at"],
                "registration_age_days": age,
                "review_age_screen": "STALE_REVIEW_CANDIDATE" if registered < cutoff else "WITHIN_REVIEW_WINDOW",
                "latest_human_review_outcome": review["action"] if review else "NO_REVIEW_RECEIPT",
                "latest_review_recorded_at": review["recorded_at"] if review else None,
                "supersession_status": "MARKED_SUPERSEDED" if review and review["action"] == "SUPERSEDED" else "NOT_MARKED_SUPERSEDED",
            })
        contradictions = [{
            "normalized_proposition": item["normalized_proposition"],
            "supporting_refs": item["supporting_refs"],
            "refuting_refs": item["refuting_refs"],
            "method": "EXPLICIT_STRUCTURED_STANCE_ONLY",
            "status": "CONFLICT_FLAG_FOR_HUMAN_REVIEW",
        } for item in inspection["contradictions"]]
        report = {
            "engine": "DAR-Z Evidence Conflict, Currency & Supersession Intelligence",
            "version": self.VERSION,
            "status": "CONFLICTS_FLAGGED" if contradictions else "ASSESSED",
            "source_count": len(sources),
            "sources": sources,
            "explicit_conflict_count": len(contradictions),
            "explicit_conflicts": contradictions,
            "stale_review_candidate_count": sum(x["review_age_screen"] == "STALE_REVIEW_CANDIDATE" for x in sources),
            "superseded_source_count": sum(x["supersession_status"] == "MARKED_SUPERSEDED" for x in sources),
            "sources_without_review_receipt": sum(x["latest_human_review_outcome"] == "NO_REVIEW_RECEIPT" for x in sources),
            "source_currency": "NOT_ESTABLISHED",
            "source_authenticity": "NOT_ESTABLISHED",
            "source_authority": "NOT_ESTABLISHED",
            "source_truth": "NOT_ESTABLISHED",
            "limitations": [
                "Age is measured from local registration time, not publication, effective, or modification date.",
                "A stale review candidate is not evidence that a source is outdated or invalid.",
                "Supersession is an operator-recorded lifecycle label, not an independently verified fact.",
                "Conflict detection is limited to explicit structured CLAIM [SUPPORTS] and CLAIM [REFUTES] statements with identical normalized propositions.",
                "No semantic contradiction, source currency, authority, authenticity, truth, or source independence is inferred.",
                "This assessment does not alter evidence, review receipts, claims, knowledge, charters, or policies.",
            ],
            "mutations": {"evidence": 0, "reviews": 0, "claims": 0, "knowledge": 0, "charters": 0, "policies": 0},
            "execution_authorized": False,
        }
        report["report_digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("GOVERNANCE_EVIDENCE_CONFLICT_CURRENCY_ASSESSED", {
            "version": self.VERSION, "source_count": len(sources),
            "explicit_conflict_count": len(contradictions),
            "stale_review_candidate_count": report["stale_review_candidate_count"],
            "superseded_source_count": report["superseded_source_count"],
            "report_digest": report["report_digest"],
        })
        report["event_hash"] = event["event_hash"]
        return report
