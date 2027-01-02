from __future__ import annotations

import hashlib
from typing import Any

from ..store import Registry, canonical
from .evidence_trust_boundary import EvidenceTrustBoundaryEngine


PROFILES: dict[str, dict[str, Any]] = {
    "CONTEXT_RESEARCH": {
        "description": "Low-stakes background and research context; not a basis for institutional action.",
        "allowed_classifications": ["PUBLIC_REFERENCE", "PUBLIC_DEMO", "PRIVATE_LOCAL", "INSTITUTIONAL_RECORD"],
        "require_origin_declaration": False,
        "required_review_outcomes": ["ACCEPT_FOR_CONTEXT", "ACCEPT_AS_SUPPORTING_EVIDENCE"],
        "require_authority_basis": False,
        "require_independent_review": False,
        "human_checks": ["Confirm relevance and scope before relying on the source."],
    },
    "GOVERNANCE_SUPPORT": {
        "description": "Evidence proposed to support governance analysis, charter or policy review.",
        "allowed_classifications": ["INSTITUTIONAL_RECORD", "PUBLIC_REFERENCE"],
        "require_origin_declaration": True,
        "required_review_outcomes": ["ACCEPT_AS_SUPPORTING_EVIDENCE"],
        "require_authority_basis": True,
        "require_independent_review": True,
        "human_checks": [
            "Verify the issuing source and the identity/authority of the issuer outside this system.",
            "Confirm the source is current, complete, applicable, and within its stated scope.",
            "Obtain independent human review and document its basis.",
        ],
    },
    "HIGH_IMPACT_DECISION": {
        "description": "Evidence proposed for a consequential institutional decision; requires independent scrutiny.",
        "allowed_classifications": ["INSTITUTIONAL_RECORD", "PUBLIC_REFERENCE"],
        "require_origin_declaration": True,
        "required_review_outcomes": ["ACCEPT_AS_SUPPORTING_EVIDENCE"],
        "require_authority_basis": True,
        "require_independent_review": True,
        "human_checks": [
            "Authenticate the source and issuer through an authoritative channel.",
            "Verify authority, jurisdiction, effective date, completeness, and applicability.",
            "Assess corroboration, conflicts, dependencies, and contrary evidence.",
            "Obtain independent qualified human review and decision-owner approval.",
            "Document decision-specific sufficiency criteria before relying on the evidence.",
        ],
    },
}


class EvidenceAcceptanceMatrix:
    """Apply explicit use-case criteria without certifying evidence or approving decisions."""

    VERSION = "4.9"

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)

    @staticmethod
    def profiles() -> dict[str, Any]:
        return {
            "version": EvidenceAcceptanceMatrix.VERSION,
            "profiles": {
                name: {**profile, "profile_id": name}
                for name, profile in PROFILES.items()
            },
            "limitations": [
                "Profiles are default assessment standards, not laws or institution-approved policies.",
                "A passing metadata screen is not proof of authenticity, authority, truth, independence, or sufficiency.",
                "Independent review and external authentication require human work outside this engine.",
            ],
        }

    def assess(self, profile_id: str, limit: int = 500) -> dict[str, Any]:
        if not isinstance(profile_id, str) or profile_id not in PROFILES:
            raise ValueError("unknown profile; use evidence-standards list")
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        profile = PROFILES[profile_id]
        trust = EvidenceTrustBoundaryEngine(self.registry).assess(limit)
        if trust.get("status") == "HOLD":
            return {"engine": "DAR-Z Institutional Evidence Standards & Acceptance Matrix",
                    "version": self.VERSION, "status": "HOLD", "profile_id": profile_id,
                    "trust_boundary": trust, "execution_authorized": False}
        assessments = []
        for source in trust["sources"]:
            checks = []
            def check(key: str, passed: bool, detail: str) -> None:
                checks.append({"criterion": key, "status": "MET" if passed else "GAP",
                               "detail": detail})
            classification_ok = source["classification"] in profile["allowed_classifications"]
            check("CLASSIFICATION_PERMITTED", classification_ok,
                  "Registered classification is permitted by this profile." if classification_ok
                  else "Registered classification is not permitted by this profile.")
            byte_ok = source["byte_integrity"] == "PASS_AT_ASSESSMENT"
            check("BYTE_INTEGRITY_RECHECKED", byte_ok,
                  "Supported extractor rechecked registered bytes." if byte_ok
                  else "Byte integrity was not rechecked by the supported extractor.")
            origin_ok = (source["origin_status"] == "DECLARED"
                         or not profile["require_origin_declaration"])
            check("ORIGIN_DECLARED_WHEN_REQUIRED", origin_ok,
                  "Origin declaration requirement met." if origin_ok
                  else "A source-origin declaration is required.")
            review_ok = source["latest_operator_review_outcome"] in profile["required_review_outcomes"]
            check("REQUIRED_OPERATOR_REVIEW", review_ok,
                  "Latest operator review outcome matches profile." if review_ok
                  else "Required operator review outcome is absent or does not match.")
            authority_ok = (source["operator_authority_basis_present"]
                            or not profile["require_authority_basis"])
            check("AUTHORITY_BASIS_DECLARED_WHEN_REQUIRED", authority_ok,
                  "Operator authority basis is present." if authority_ok
                  else "An operator-recorded authority basis is required.")
            independent_required = profile["require_independent_review"]
            # The current platform does not authenticate reviewer identity or independence.
            check("INDEPENDENT_REVIEW", not independent_required,
                  "No independent-review requirement in this profile." if not independent_required
                  else "Independent review is required but cannot be verified by this system.")
            # External authentication and decision-specific sufficiency are always human gaps.
            check("EXTERNAL_SOURCE_AUTHENTICATION", False,
                  "Must be verified through an authoritative channel outside this system.")
            check("DECISION_SPECIFIC_SUFFICIENCY", False,
                  "No decision-specific sufficiency criteria have been supplied or verified.")
            gaps = [item["criterion"] for item in checks if item["status"] == "GAP"]
            assessments.append({
                "source_digest": source["source_digest"],
                "original_name": source["original_name"],
                "classification": source["classification"],
                "profile_id": profile_id,
                "checks": checks,
                "met_criteria_count": sum(x["status"] == "MET" for x in checks),
                "gap_count": len(gaps),
                "gaps": gaps,
                "screening_result": "CRITERIA_GAPS" if gaps else "METADATA_CRITERIA_MET",
                "institutional_acceptance": "NOT_GRANTED",
                "evidence_sufficiency": "NOT_ESTABLISHED",
            })
        report: dict[str, Any] = {
            "engine": "DAR-Z Institutional Evidence Standards & Acceptance Matrix",
            "version": self.VERSION,
            "profile_id": profile_id,
            "profile_description": profile["description"],
            "status": "ASSESSED" if assessments else "NO_REGISTERED_EVIDENCE",
            "source_count": len(assessments),
            "sources": assessments,
            "profile_requirements": profile,
            "human_verification_required": profile["human_checks"],
            "interpretation": "METADATA_CRITERIA_MET means only that listed machine-checkable criteria passed; it is not institutional acceptance.",
            "mutations": {"evidence": 0, "reviews": 0, "claims": 0, "knowledge": 0,
                          "charters": 0, "policies": 0, "decisions": 0},
            "execution_authorized": False,
            "limitations": [
                "No institutional acceptance, legal conclusion, or decision approval is issued.",
                "External source authenticity, issuer identity, authority, truth, and independence remain unverified.",
                "Sufficiency is NOT_ESTABLISHED because no decision-specific criteria are provided.",
                "Assessment does not mutate source or dependent records.",
            ],
        }
        report["report_digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("INSTITUTIONAL_EVIDENCE_ACCEPTANCE_MATRIX_ASSESSED", {
            "version": self.VERSION, "profile_id": profile_id,
            "source_count": len(assessments),
            "gap_source_count": sum(x["gap_count"] > 0 for x in assessments),
            "report_digest": report["report_digest"],
        })
        report["event_hash"] = event["event_hash"]
        return report
