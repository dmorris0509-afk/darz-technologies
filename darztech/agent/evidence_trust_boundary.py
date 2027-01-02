from __future__ import annotations

import hashlib
from typing import Any

from ..store import Registry, canonical
from .evidence_intelligence import EvidenceIntelligenceEngine
from .governance_lifecycle import GovernanceLifecycleEngine
from .source_origin import SourceOriginEngine


class EvidenceTrustBoundaryEngine:
    """Separate byte integrity, declared provenance, review, and admissibility."""

    VERSION = "4.8"

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)

    def assess(self, limit: int = 500) -> dict[str, Any]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        integrity = self.registry.verify()
        if integrity.get("overall") != "PASS":
            return {
                "engine": "DAR-Z Evidence Authority & Institutional Trust Boundary Intelligence",
                "version": self.VERSION, "status": "HOLD",
                "issues": ["REGISTRY_INTEGRITY_NOT_PASS"],
                "execution_authorized": False,
            }

        # Each underlying assessment independently rechecks its supported records.
        extraction = EvidenceIntelligenceEngine(self.registry).inspect(limit=limit)
        origins = SourceOriginEngine(self.registry).assess()
        lifecycle = GovernanceLifecycleEngine(self.registry).list_records(limit)
        latest_reviews: dict[str, dict[str, Any]] = {}
        for item in lifecycle:
            if item.get("record_type") == "EVIDENCE":
                latest_reviews[item["source_digest"]] = item

        origin_by_digest = {item["evidence_digest"]: item for item in origins["sources"]}
        extracted_by_digest = {item["digest"]: item for item in extraction["sources"]}
        with self.registry.connect() as db:
            rows = [dict(r) for r in db.execute(
                "SELECT digest, original_name, media_type, size_bytes, classification, stored_at FROM evidence ORDER BY stored_at DESC LIMIT ?",
                (limit,))]
        sources = []
        for row in rows:
            digest = row["digest"]
            extraction_record = extracted_by_digest.get(digest, {})
            origin = origin_by_digest.get(digest, {})
            review = latest_reviews.get(digest)
            outcome = review.get("action") if review else "NO_REVIEW_RECEIPT"
            authority_basis_present = bool(review and review.get("details", {}).get("authority_basis"))
            if extraction_record.get("extraction_method") in {"EXTRACTED_UTF8_TEXT", "PARSED_JSON_UTF8"}:
                byte_integrity = "PASS_AT_ASSESSMENT"
            elif extraction_record.get("extraction_method") in {"UNSUPPORTED_FORMAT", "UNSUPPORTED_SIZE"}:
                byte_integrity = "NOT_RECHECKED_BY_TEXT_EXTRACTOR"
            else:
                byte_integrity = "NOT_ESTABLISHED"
            origin_status = origin.get("origin_metadata_status", "UNDECLARED")
            if outcome == "REJECT":
                review_status = "REJECTED_BY_OPERATOR_RECORDED_REVIEW"
            elif outcome == "SUPERSEDED":
                review_status = "SUPERSEDED_BY_OPERATOR_RECORDED_REVIEW"
            elif outcome == "REVIEW_REQUIRED":
                review_status = "REVIEW_REQUIRED"
            elif outcome == "ACCEPT_FOR_CONTEXT":
                review_status = "ACCEPTED_FOR_CONTEXT_ONLY"
            elif outcome == "ACCEPT_AS_SUPPORTING_EVIDENCE":
                review_status = "OPERATOR_ACCEPTED_AS_SUPPORTING_EVIDENCE"
            elif outcome == "REVALIDATED":
                review_status = "OPERATOR_REVALIDATED"
            else:
                review_status = "NO_REVIEW_RECEIPT"

            if outcome in {"REJECT", "SUPERSEDED"}:
                admissibility = "NOT_ADMISSIBLE_PENDING_REVIEW"
            elif outcome == "ACCEPT_FOR_CONTEXT":
                admissibility = "CONTEXT_ONLY"
            elif outcome == "ACCEPT_AS_SUPPORTING_EVIDENCE" and authority_basis_present:
                admissibility = "OPERATOR_ACCEPTED_SUPPORTING_EVIDENCE"
            elif outcome == "REVALIDATED":
                admissibility = "REVALIDATED_BUT_SUPPORTING_AUTHORITY_NOT_ESTABLISHED"
            elif outcome == "REVIEW_REQUIRED":
                admissibility = "PENDING_HUMAN_REVIEW"
            else:
                admissibility = "NOT_ESTABLISHED"

            warnings = []
            if origin_status == "UNDECLARED":
                warnings.append("ORIGIN_UNDECLARED")
            if outcome == "NO_REVIEW_RECEIPT":
                warnings.append("NO_HUMAN_REVIEW_RECEIPT")
            if outcome == "ACCEPT_AS_SUPPORTING_EVIDENCE" and not authority_basis_present:
                warnings.append("SUPPORTING_EVIDENCE_AUTHORITY_BASIS_MISSING")
            if byte_integrity != "PASS_AT_ASSESSMENT":
                warnings.append("BYTE_INTEGRITY_NOT_RECHECKED_BY_SUPPORTED_EXTRACTOR")
            sources.append({
                "source_digest": digest, "original_name": row["original_name"],
                "classification": row["classification"], "media_type": row["media_type"],
                "byte_size": row["size_bytes"], "registered_at": row["stored_at"],
                "byte_integrity": byte_integrity,
                "origin_status": origin_status,
                "origin_declaration_count": origin.get("origin_declaration_count", 0),
                "declared_source_families": origin.get("declared_source_families", []),
                "source_identity_authenticated": False,
                "latest_operator_review_outcome": outcome,
                "review_status": review_status,
                "operator_authority_basis_present": authority_basis_present,
                "institutional_admissibility": admissibility,
                "evidence_sufficiency": "NOT_ESTABLISHED",
                "real_world_truth": "NOT_ESTABLISHED",
                "warnings": warnings,
            })

        status_counts: dict[str, int] = {}
        for item in sources:
            status_counts[item["institutional_admissibility"]] = status_counts.get(
                item["institutional_admissibility"], 0) + 1
        report: dict[str, Any] = {
            "engine": "DAR-Z Evidence Authority & Institutional Trust Boundary Intelligence",
            "version": self.VERSION,
            "status": "ASSESSED" if sources else "NO_REGISTERED_EVIDENCE",
            "source_count": len(sources),
            "institutional_admissibility_counts": status_counts,
            "sources": sources,
            "trust_dimensions": {
                "byte_integrity": "Assesses exact registered byte identity when supported extraction rechecks are available.",
                "origin_and_provenance": "Operator declarations are reported as declarations, not authenticated identity.",
                "authority": "An operator-provided authority basis is not independent proof of authority.",
                "human_review": "Lifecycle outcomes are operator-recorded and are not identity-authenticated.",
                "institutional_admissibility": "A descriptive workflow status, not legal or regulatory certification.",
                "evidence_sufficiency": "Not established by this assessment.",
                "truth": "Not established by hashes, declarations, or review labels.",
            },
            "limitations": [
                "Text and JSON byte checks use the existing bounded evidence extractor; unsupported formats are not independently revalidated here.",
                "Source origin, identity, authority, and independence are not authenticated.",
                "Operator review labels and authority bases are not independently verified.",
                "Classification labels are registry metadata, not legal determinations.",
                "No source is declared institutionally admissible or sufficient by this engine.",
                "No dependent records, evidence, policies, charters, or decisions are mutated.",
                "No external network requests or automated knowledge promotions occur.",
            ],
            "mutations": {"evidence": 0, "origins": 0, "reviews": 0, "claims": 0,
                          "knowledge": 0, "charters": 0, "policies": 0, "decisions": 0},
            "execution_authorized": False,
        }
        report["report_digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("GOVERNANCE_EVIDENCE_TRUST_BOUNDARY_ASSESSED", {
            "version": self.VERSION, "source_count": len(sources),
            "institutional_admissibility_counts": status_counts,
            "report_digest": report["report_digest"],
        })
        report["event_hash"] = event["event_hash"]
        return report
