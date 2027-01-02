from __future__ import annotations

import hashlib
import json
from typing import Any

from ..store import Registry, canonical
from .governance_lifecycle import GovernanceLifecycleEngine


class EvidenceImpactEngine:
    """Exact-digest evidence dependency and human-review impact screening."""

    VERSION = "4.6"

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)

    def assess(self, limit: int = 500) -> dict[str, Any]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        integrity = self.registry.verify()
        if integrity.get("overall") != "PASS":
            return {"engine": "DAR-Z Evidence Dependency & Constitutional Impact Intelligence",
                    "version": self.VERSION, "status": "HOLD",
                    "integrity": integrity.get("overall"), "issues": ["REGISTRY_INTEGRITY_NOT_PASS"],
                    "execution_authorized": False}
        with self.registry.connect() as db:
            sources = [dict(r) for r in db.execute(
                "SELECT digest, original_name, classification, stored_at FROM evidence ORDER BY stored_at LIMIT ?", (limit,))]
            tables = {r["name"] for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            dependents: dict[str, list[dict[str, Any]]] = {s["digest"]: [] for s in sources}

            def add(digest: Any, kind: str, record_id: str, status: str, relation: str = "DIRECT"):
                if isinstance(digest, str) and digest in dependents:
                    dependents[digest].append({"record_type": kind, "record_id": str(record_id),
                                               "record_status": status, "dependency": relation})

            if "agent_claims" in tables:
                for r in db.execute("SELECT claim_id, source_digest, status FROM agent_claims ORDER BY claim_id LIMIT ?", (limit,)):
                    add(r["source_digest"], "CLAIM", r["claim_id"], r["status"])
            if "governance_operating_drafts" in tables:
                for r in db.execute("SELECT draft_id, draft_type, payload_json, status FROM governance_operating_drafts ORDER BY recorded_at LIMIT ?", (limit,)):
                    try:
                        p = json.loads(r["payload_json"])
                    except (TypeError, ValueError):
                        continue
                    add(p.get("source_digest"), "GOVERNANCE_DRAFT_" + str(r["draft_type"]).upper(),
                        r["draft_id"], r["status"])
            if "constitutional_charters" in tables:
                for r in db.execute("SELECT charter_id, version, source_digest FROM constitutional_charters ORDER BY recorded_at LIMIT ?", (limit,)):
                    add(r["source_digest"], "CONSTITUTIONAL_CHARTER",
                        f'{r["charter_id"]}:v{r["version"]}', "REGISTERED")
            if "constitutional_amendments" in tables:
                for r in db.execute("SELECT proposal_id, source_digest FROM constitutional_amendments ORDER BY recorded_at LIMIT ?", (limit,)):
                    add(r["source_digest"], "CHARTER_AMENDMENT_PROPOSAL", r["proposal_id"], "PROPOSED")
            policy_by_key: dict[tuple[str, int], str] = {}
            if "governance_policies" in tables:
                for r in db.execute("SELECT policy_id, version, source_digest FROM governance_policies ORDER BY recorded_at LIMIT ?", (limit,)):
                    key = (r["policy_id"], r["version"])
                    policy_by_key[key] = r["source_digest"]
                    add(r["source_digest"], "GOVERNANCE_POLICY", f'{r["policy_id"]}:v{r["version"]}', "REGISTERED")
            if "governance_decisions" in tables and "governance_policies" in tables:
                for r in db.execute("SELECT receipt_id, policy_id, policy_version, decision FROM governance_decisions ORDER BY recorded_at LIMIT ?", (limit,)):
                    digest = policy_by_key.get((r["policy_id"], r["policy_version"]))
                    add(digest, "GOVERNANCE_DECISION", r["receipt_id"], r["decision"],
                        "INDIRECT_VIA_EXACT_POLICY_VERSION")

        lifecycle = GovernanceLifecycleEngine(self.registry).list_records()
        latest: dict[str, dict[str, Any]] = {}
        for rec in lifecycle:
            if rec.get("record_type") == "EVIDENCE":
                latest[rec["source_digest"]] = rec

        impact_sources = []
        total_dependents = 0
        for source in sources:
            digest = source["digest"]
            refs = dependents[digest]
            review = latest.get(digest)
            outcome = review.get("action") if review else "NO_REVIEW_RECEIPT"
            if outcome in {"REJECT", "SUPERSEDED"}:
                impact = "DEPENDENCY_REVIEW_REQUIRED"
            elif outcome == "REVIEW_REQUIRED":
                impact = "DEPENDENCY_REASSESSMENT_RECOMMENDED"
            elif outcome == "ACCEPT_FOR_CONTEXT":
                impact = "CONTEXT_ONLY_NOT_SUPPORTING_EVIDENCE"
            elif outcome == "ACCEPT_AS_SUPPORTING_EVIDENCE":
                impact = "OPERATOR_ACCEPTED_SUPPORTING_EVIDENCE"
            elif outcome == "NO_REVIEW_RECEIPT":
                impact = "DEPENDENCY_REVIEW_STATUS_UNKNOWN"
            else:
                impact = "NO_ADDITIONAL_LIFECYCLE_FLAG"
            total_dependents += len(refs)
            impact_sources.append({
                "source_digest": digest, "original_name": source["original_name"],
                "classification": source["classification"], "registered_at": source["stored_at"],
                "latest_human_review_outcome": outcome,
                "dependency_count": len(refs), "dependents": refs,
                "impact_status": impact,
            })

        counts: dict[str, int] = {}
        for item in impact_sources:
            counts[item["impact_status"]] = counts.get(item["impact_status"], 0) + 1
        report: dict[str, Any] = {
            "engine": "DAR-Z Evidence Dependency & Constitutional Impact Intelligence",
            "version": self.VERSION, "status": "IMPACT_REVIEW_REQUIRED" if any(
                x["impact_status"] in {"DEPENDENCY_REVIEW_REQUIRED", "DEPENDENCY_REASSESSMENT_RECOMMENDED"}
                and x["dependency_count"] for x in impact_sources) else "ASSESSED",
            "source_count": len(sources), "direct_and_explicit_dependency_count": total_dependents,
            "impact_status_counts": counts, "sources": impact_sources,
            "unresolved_source_references": "NOT_INFERRED",
            "limitations": [
                "Dependencies are recorded only where an exact registered source SHA-256 digest is stored in a supported record field.",
                "Knowledge source_refs are event hashes, not evidence digests; no evidence dependency is inferred from them.",
                "Governance decisions are linked indirectly only through their exact policy ID and version.",
                "No lexical, semantic, or conceptual dependency is inferred.",
                "A dependency flag requests human review; it does not invalidate a claim, charter, policy, or decision.",
                "Operator-recorded lifecycle outcomes are not independently authenticated or verified as true.",
                "Source authority, authenticity, currency, sufficiency, and real-world truth are not established.",
            ],
            "mutations": {"evidence": 0, "claims": 0, "knowledge": 0, "drafts": 0,
                          "charters": 0, "policies": 0, "decisions": 0},
            "execution_authorized": False,
        }
        report["report_digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("GOVERNANCE_EVIDENCE_DEPENDENCY_IMPACT_ASSESSED", {
            "version": self.VERSION, "source_count": len(sources),
            "dependency_count": total_dependents, "impact_status_counts": counts,
            "report_digest": report["report_digest"]})
        report["event_hash"] = event["event_hash"]
        return report
