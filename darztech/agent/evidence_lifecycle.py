from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from ..store import Registry, canonical


class EvidenceLifecycleEngine:
    """Read-only lifecycle assessment across evidence, origins, claims, and knowledge."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        from .claim_intelligence import ClaimIntelligenceEngine
        from .knowledge import KnowledgeEngine
        from .source_origin import SourceOriginEngine
        ClaimIntelligenceEngine(registry)
        KnowledgeEngine(registry)
        SourceOriginEngine(registry)

    def assess(self, stale_after_days: int = 90) -> dict[str, Any]:
        if not 1 <= stale_after_days <= 3650:
            raise ValueError("stale_after_days must be between 1 and 3650")
        integrity = self.registry.verify()
        if integrity.get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before lifecycle assessment")
        with self.registry.connect() as db:
            evidence = db.execute(
                "SELECT digest, original_name, media_type, size_bytes, classification, stored_at FROM evidence ORDER BY stored_at"
            ).fetchall()
            origin_rows = db.execute("SELECT * FROM evidence_origins").fetchall()
            claim_rows = db.execute("SELECT claim_id, source_digest, status FROM agent_claims").fetchall()
            knowledge_rows = db.execute(
                "SELECT knowledge_id, status, source_refs_json, created_at FROM agent_knowledge"
            ).fetchall()
            origin_events = db.execute(
                "SELECT payload_json FROM events WHERE event_type='EVIDENCE_ORIGIN_DECLARED'"
            ).fetchall()
        event_origins = {}
        for row in origin_events:
            payload = json.loads(row["payload_json"])
            event_origins[payload.get("origin_record_id")] = payload
        origins_by_digest: dict[str, list[dict[str, Any]]] = {}
        for row in origin_rows:
            item = dict(row)
            event = event_origins.get(item["origin_record_id"])
            fields = ("origin_record_id", "evidence_digest", "origin_type", "origin_label",
                      "source_family", "declared_by", "recorded_at")
            if event is None or any(event.get(key) != item.get(key) for key in fields):
                raise RuntimeError("origin metadata does not match its hash-linked declaration event")
            origins_by_digest.setdefault(item["evidence_digest"], []).append(item)
        if len(event_origins) != len(origin_rows):
            raise RuntimeError("origin event and metadata record counts do not match")

        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=stale_after_days)
        source_items = []
        for row in evidence:
            item = dict(row)
            try:
                stored = datetime.fromisoformat(item["stored_at"])
                if stored.tzinfo is None:
                    stored = stored.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                raise RuntimeError("registered evidence has an invalid stored_at timestamp")
            age_days = max(0, (now - stored).days)
            source_claims = [dict(x) for x in claim_rows if x["source_digest"] == item["digest"]]
            declarations = origins_by_digest.get(item["digest"], [])
            source_items.append({
                "digest": item["digest"],
                "original_name": item["original_name"],
                "media_type": item["media_type"],
                "classification": item["classification"],
                "stored_at": item["stored_at"],
                "age_days": age_days,
                "freshness": "STALE_REVIEW_CANDIDATE" if stored < cutoff else "WITHIN_REVIEW_WINDOW",
                "origin_status": "DECLARED" if declarations else "UNDECLARED",
                "claim_count": len(source_claims),
                "claim_review_statuses": sorted({x["status"] for x in source_claims})
            })
        claim_counts: dict[str, int] = {}
        for row in claim_rows:
            claim_counts[row["status"]] = claim_counts.get(row["status"], 0) + 1
        knowledge_counts: dict[str, int] = {}
        knowledge_source_refs = 0
        for row in knowledge_rows:
            knowledge_counts[row["status"]] = knowledge_counts.get(row["status"], 0) + 1
            knowledge_source_refs += len(json.loads(row["source_refs_json"]))
        report: dict[str, Any] = {
            "engine": "DAR-Z Knowledge Provenance & Evidence Lifecycle Intelligence",
            "version": "2.3",
            "status": "ASSESSED",
            "assessment_time": now.isoformat(timespec="seconds"),
            "stale_review_threshold_days": stale_after_days,
            "evidence": {
                "registered_count": len(evidence),
                "origin_declared_count": sum(1 for x in source_items if x["origin_status"] == "DECLARED"),
                "origin_undeclared_count": sum(1 for x in source_items if x["origin_status"] == "UNDECLARED"),
                "stale_review_candidate_count": sum(1 for x in source_items if x["freshness"] == "STALE_REVIEW_CANDIDATE"),
                "sources": source_items
            },
            "claims": {"recorded_count": len(claim_rows), "status_counts": claim_counts},
            "knowledge": {"recorded_count": len(knowledge_rows), "status_counts": knowledge_counts,
                          "source_event_reference_count": knowledge_source_refs},
            "governance": {
                "registry_integrity": "PASS",
                "origin_declarations_event_verified": True,
                "automatic_stale_actions": 0,
                "automatic_claim_verifications": 0,
                "automatic_knowledge_promotions": 0,
                "automatic_memory_writes": 0
            },
            "limitations": [
                "Age is measured from local registration time, not the source publication or modification date.",
                "Stale status is a review candidate only and does not mean evidence is invalid.",
                "Origin declarations are operator-provided and not independently authenticated.",
                "Claim source-statement verification does not establish real-world truth.",
                "Knowledge promotion remains governed by the existing human-review and distinct-run requirements.",
                "This assessment does not mutate evidence, claims, knowledge, or memory."
            ]
        }
        report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("AGENT_EVIDENCE_LIFECYCLE_ASSESSED", {
            "version": "2.3", "evidence_count": len(evidence),
            "claim_count": len(claim_rows), "knowledge_count": len(knowledge_rows),
            "stale_review_candidate_count": report["evidence"]["stale_review_candidate_count"],
            "report_digest": report["digest"]
        })
        report["event_hash"] = event["event_hash"]
        return report
