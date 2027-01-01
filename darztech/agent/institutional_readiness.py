from __future__ import annotations

import hashlib
from typing import Any

from ..store import Registry, canonical
from .governance_control import GovernanceControlPlane
from .constitutional_governance import ConstitutionalGovernanceEngine
from .authority_registry import InstitutionalAuthorityRegistry
from .governance_lifecycle import GovernanceLifecycleEngine
from .separation_duties import SeparationOfDutiesEngine
from .constitutional_audit_ledger import ConstitutionalAuditLedger
from .governance_review_intelligence import GovernanceReviewIntelligence


class InstitutionalReadinessEngine:
    """Deterministic cross-subsystem governance readiness screen; never grants authority."""

    VERSION = "3.9"

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)

    def assess(self) -> dict[str, Any]:
        registry = self.registry.verify()
        components: dict[str, dict[str, Any]] = {}
        failures: list[str] = []

        def inspect(name: str, callback) -> dict[str, Any]:
            try:
                value = callback()
                components[name] = value
                return value
            except Exception as exc:
                value = {"status": "HOLD", "issues": ["ASSESSMENT_UNAVAILABLE"],
                         "error_type": type(exc).__name__}
                components[name] = value
                failures.append(name.upper() + "_ASSESSMENT_UNAVAILABLE")
                return value

        governance = inspect("governance", lambda: GovernanceControlPlane(self.registry).verify())
        constitutional_integrity = inspect("constitutional_integrity", lambda: ConstitutionalGovernanceEngine(self.registry).verify())
        constitutional = inspect("constitutional", lambda: ConstitutionalGovernanceEngine(self.registry).assess())
        authority = inspect("authority", lambda: InstitutionalAuthorityRegistry(self.registry).assess())
        lifecycle = inspect("lifecycle", lambda: GovernanceLifecycleEngine(self.registry).assess())
        def conflict_integrity():
            engine = SeparationOfDutiesEngine(self.registry)
            engine._integrity()
            return {"status": "PASS", "declaration_count": len(engine.list_declarations(500)),
                    "independent_verification": False}
        conflicts = inspect("separation_of_duties", conflict_integrity)
        ledger = inspect("audit_ledger", lambda: ConstitutionalAuditLedger(self.registry).assess(record_event=False))
        reviews = inspect("review_intelligence", lambda: GovernanceReviewIntelligence(self.registry).assess())

        with self.registry.connect() as db:
            evidence_count = db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
            policy_count = db.execute("SELECT COUNT(*) FROM governance_policies").fetchone()[0]
            decision_count = db.execute("SELECT COUNT(*) FROM governance_decisions").fetchone()[0]
            charter_count = db.execute("SELECT COUNT(*) FROM constitutional_charters").fetchone()[0]
            authority_count = db.execute("SELECT COUNT(*) FROM authority_records").fetchone()[0]
            conflict_count = db.execute("SELECT COUNT(*) FROM governance_conflicts").fetchone()[0] if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_conflicts'").fetchone() else 0
            amendment_count = db.execute("SELECT COUNT(*) FROM constitutional_amendments").fetchone()[0]
            review_count = db.execute("SELECT COUNT(*) FROM governance_package_reviews").fetchone()[0] if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_package_reviews'").fetchone() else 0
            lifecycle_count = db.execute("SELECT COUNT(*) FROM governance_lifecycle").fetchone()[0] if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_lifecycle'").fetchone() else 0
            trace_count = db.execute("SELECT COUNT(*) FROM events WHERE event_type='GOVERNANCE_DECISION_TRACE_ASSESSED'").fetchone()[0]

        blockers: list[str] = []
        if registry.get("overall") != "PASS": blockers.append("REGISTRY_INTEGRITY_NOT_PASS")
        if governance.get("status") != "PASS": blockers.append("GOVERNANCE_INTEGRITY_NOT_PASS")
        if constitutional_integrity.get("status") != "PASS": blockers.append("CONSTITUTIONAL_INTEGRITY_NOT_PASS")
        if constitutional.get("status") != "PASS":
            blockers.extend(constitutional.get("issues", ["CONSTITUTIONAL_READINESS_NOT_PASS"]))
        if authority.get("status") != "PASS": blockers.append("AUTHORITY_ASSESSMENT_NOT_PASS")
        if lifecycle.get("status") != "PASS": blockers.append("LIFECYCLE_ASSESSMENT_NOT_PASS")
        if conflicts.get("status") != "PASS": blockers.append("SEPARATION_OF_DUTIES_INTEGRITY_NOT_PASS")
        if ledger.get("status") != "PASS": blockers.append("AUDIT_LEDGER_INTEGRITY_NOT_PASS")
        if reviews.get("status") == "HOLD": blockers.append("REVIEW_INTELLIGENCE_HOLD")
        if charter_count == 0: blockers.append("NO_CONSTITUTIONAL_CHARTER_REGISTERED")
        if policy_count == 0: blockers.append("NO_GOVERNANCE_POLICIES_REGISTERED")
        if evidence_count == 0: blockers.append("NO_REGISTERED_EVIDENCE")
        blockers = sorted(set(blockers))
        if registry.get("overall") != "PASS" or any(x.endswith("NOT_PASS") or x.endswith("_HOLD") for x in blockers):
            status = "HOLD"
        elif blockers:
            status = "INCOMPLETE"
        else:
            status = "READY_FOR_HUMAN_REVIEW"

        report = {
            "engine": "DAR-Z Institutional Governance Readiness & Compliance Intelligence",
            "version": self.VERSION,
            "status": status,
            "registry_integrity": registry.get("overall", "UNKNOWN"),
            "inventory": {"registered_evidence": evidence_count, "charter_versions": charter_count,
                "policy_versions": policy_count, "human_decision_receipts": decision_count,
                "authority_records": authority_count, "conflict_declarations": conflict_count,
                "charter_amendment_proposals": amendment_count, "package_review_receipts": review_count,
                "lifecycle_records": lifecycle_count, "decision_trace_assessments": trace_count},
            "component_status": {name: value.get("status", "UNKNOWN") for name, value in components.items()},
            "blockers": blockers,
            "component_assessments": components,
            "readiness_basis": "DETERMINISTIC_REGISTERED_METADATA_AND_INTEGRITY_CHECKS",
            "human_review_required": True,
            "authority_authentication": "NOT_ESTABLISHED",
            "source_truth_established": False,
            "execution_authorized": False,
            "limitations": [
                "This is a governance completeness and integrity screen, not legal or regulatory certification.",
                "Evidence registration and hash integrity do not establish source truth or sufficiency.",
                "Operator-declared reviewer and authority identities are not authenticated.",
                "Absence of recorded conflicts does not prove absence of conflicts.",
                "READY_FOR_HUMAN_REVIEW is not institutional approval and never authorizes execution.",
            ],
        }
        report["report_digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        return report
