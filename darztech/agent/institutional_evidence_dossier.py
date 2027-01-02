from __future__ import annotations

import hashlib
from typing import Any

from ..store import Registry, canonical
from .decision_assurance import DecisionAssuranceEngine
from .evidence_acceptance_matrix import EvidenceAcceptanceMatrix
from .evidence_impact import EvidenceImpactEngine
from .evidence_trust_boundary import EvidenceTrustBoundaryEngine


class InstitutionalEvidenceDossier:
    """Assemble decision-specific evidence assessments into an auditable dossier."""

    VERSION = "5.0"

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)

    def build(self, question: str, required_topics: list[str], profile_id: str,
              limit: int = 100) -> dict[str, Any]:
        if not isinstance(question, str) or not question.strip() or len(question) > 2000:
            raise ValueError("question must be non-empty and at most 2000 characters")
        if not isinstance(required_topics, list) or len(required_topics) > 20:
            raise ValueError("required_topics must be a list of at most 20 topics")
        if any(not isinstance(x, str) or not x.strip() or len(x) > 200 for x in required_topics):
            raise ValueError("each required topic must be non-empty and at most 200 characters")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        if self.registry.verify().get("overall") != "PASS":
            return {"engine": "DAR-Z Institutional Evidence Dossier & Decision Readiness",
                    "version": self.VERSION, "status": "HOLD",
                    "issues": ["REGISTRY_INTEGRITY_NOT_PASS"], "execution_authorized": False}

        decision = DecisionAssuranceEngine(self.registry).assess(question, required_topics, limit)
        acceptance = EvidenceAcceptanceMatrix(self.registry).assess(profile_id, min(limit, 500))
        trust = EvidenceTrustBoundaryEngine(self.registry).assess(min(limit, 500))
        impact = EvidenceImpactEngine(self.registry).assess(min(limit, 500))
        if any(x.get("status") == "HOLD" for x in (acceptance, trust, impact)):
            return {"engine": "DAR-Z Institutional Evidence Dossier & Decision Readiness",
                    "version": self.VERSION, "status": "HOLD",
                    "component_statuses": {"decision": decision.get("status"),
                        "acceptance": acceptance.get("status"), "trust": trust.get("status"),
                        "impact": impact.get("status")}, "execution_authorized": False}

        source_index = []
        acceptance_by_digest = {x["source_digest"]: x for x in acceptance.get("sources", [])}
        impact_by_digest = {x["source_digest"]: x for x in impact.get("sources", [])}
        for source in trust.get("sources", []):
            digest = source["source_digest"]
            accepted = acceptance_by_digest.get(digest, {})
            dependency = impact_by_digest.get(digest, {})
            source_index.append({
                "source_digest": digest, "original_name": source["original_name"],
                "classification": source["classification"],
                "byte_integrity": source["byte_integrity"],
                "origin_status": source["origin_status"],
                "latest_operator_review_outcome": source["latest_operator_review_outcome"],
                "institutional_admissibility": source["institutional_admissibility"],
                "acceptance_screening": accepted.get("screening_result", "NOT_ASSESSED"),
                "acceptance_gaps": accepted.get("gaps", []),
                "dependency_count": dependency.get("dependency_count", 0),
                "dependency_impact_status": dependency.get("impact_status", "NOT_ASSESSED"),
            })

        topic_gaps = [x["topic"] for x in decision.get("required_topics", []) if x["status"] == "GAP"]
        acceptance_gap_count = sum(len(x.get("acceptance_gaps", [])) for x in source_index)
        issues = list(decision.get("flags", []))
        if topic_gaps and "REQUIRED_EVIDENCE_TOPICS_UNMATCHED" not in issues:
            issues.append("REQUIRED_EVIDENCE_TOPICS_UNMATCHED")
        if not decision.get("relevant_passages") and "NO_RELEVANT_REGISTERED_PASSAGES" not in issues:
            issues.append("NO_RELEVANT_REGISTERED_PASSAGES")
        if acceptance_gap_count:
            issues.append("EVIDENCE_ACCEPTANCE_CRITERIA_GAPS")
        if any(x.get("latest_operator_review_outcome") == "NO_REVIEW_RECEIPT" for x in source_index):
            issues.append("SOURCES_WITHOUT_HUMAN_REVIEW")
        if any(x.get("dependency_impact_status") in {
                "DEPENDENCY_REVIEW_REQUIRED", "DEPENDENCY_REASSESSMENT_RECOMMENDED"}
                and x.get("dependency_count", 0) for x in source_index):
            issues.append("DEPENDENCY_IMPACT_REVIEW_REQUIRED")
        if decision.get("claim_review", {}).get("unreviewed_claim_count", 0):
            if "UNREVIEWED_SOURCE_CLAIMS_PRESENT" not in issues:
                issues.append("UNREVIEWED_SOURCE_CLAIMS_PRESENT")
        if decision.get("claim_review", {}).get("contested_proposition_count", 0):
            if "CONTESTED_SOURCE_PROPOSITIONS_PRESENT" not in issues:
                issues.append("CONTESTED_SOURCE_PROPOSITIONS_PRESENT")

        report: dict[str, Any] = {
            "engine": "DAR-Z Institutional Evidence Dossier & Decision Readiness",
            "version": self.VERSION,
            "status": "EVIDENCE_GAPS" if issues else "READY_FOR_HUMAN_REVIEW",
            "decision_question": question.strip(), "acceptance_profile_id": profile_id,
            "required_topics": decision.get("required_topics", []),
            "source_count": len(source_index),
            "source_digests": sorted(x["source_digest"] for x in source_index),
            "source_index": source_index,
            "relevant_passages": decision.get("relevant_passages", []),
            "claim_review": decision.get("claim_review", {}),
            "provenance": decision.get("provenance", {}),
            "component_assessments": {
                "decision_assurance_digest": decision.get("digest"),
                "acceptance_matrix_digest": acceptance.get("report_digest"),
                "trust_boundary_digest": trust.get("report_digest"),
                "evidence_impact_digest": impact.get("report_digest"),
            },
            "dependency_assessment": {
                "direct_and_explicit_dependency_count": impact.get("direct_and_explicit_dependency_count", 0),
                "impact_status_counts": impact.get("impact_status_counts", {}),
            },
            "issues": issues,
            "human_review_required": True, "human_decision_required": True,
            "institutional_acceptance": "NOT_GRANTED",
            "evidence_sufficiency": "NOT_ESTABLISHED",
            "mutations": {"evidence": 0, "reviews": 0, "claims": 0, "knowledge": 0,
                          "charters": 0, "policies": 0, "decisions": 0},
            "external_network_requests": 0, "execution_authorized": False,
            "limitations": [
                "Keyword topic matches are discovery signals, not proof of semantic coverage.",
                "Source origin and authority declarations are not independently authenticated.",
                "Reviewer identity and independence are not authenticated by this system.",
                "No legal, regulatory, factual, or institutional admissibility conclusion is issued.",
                "READY_FOR_HUMAN_REVIEW is not approval or a finding of evidence sufficiency.",
            ],
        }
        report["dossier_digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("INSTITUTIONAL_EVIDENCE_DOSSIER_BUILT", {
            "version": self.VERSION, "status": report["status"],
            "decision_question_digest": hashlib.sha256(question.strip().encode("utf-8")).hexdigest(),
            "profile_id": profile_id, "source_count": len(source_index),
            "issue_count": len(issues), "dossier_digest": report["dossier_digest"],
        })
        report["event_hash"] = event["event_hash"]
        return report
