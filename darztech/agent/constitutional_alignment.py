from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from ..store import Registry
from .constitutional_governance import ConstitutionalGovernanceEngine


class ConstitutionalAlignmentEngine:
    """Read-only alignment checks across charter, policy, evidence and authority metadata."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)

    def assess(self, charter_id: str | None = None) -> dict[str, Any]:
        constitutional = ConstitutionalGovernanceEngine(self.registry)
        integrity = constitutional.verify()
        if integrity.get("status") != "PASS" or self.registry.verify().get("overall") != "PASS":
            return {"engine": "DAR-Z Constitutional Evidence & Authority Alignment",
                    "version": "3.2", "status": "HOLD", "issues": ["INTEGRITY_NOT_PASS"],
                    "execution_authorized": False}
        charters = constitutional.list_charters()
        if charter_id:
            charters = [c for c in charters if c["charter_id"] == charter_id.strip().upper()]
        if not charters:
            return {"engine": "DAR-Z Constitutional Evidence & Authority Alignment",
                    "version": "3.2", "status": "HOLD",
                    "issues": ["NO_MATCHING_CONSTITUTIONAL_CHARTER"],
                    "execution_authorized": False, "human_review_required": True}
        latest_by_id: dict[str, dict[str, Any]] = {}
        for item in charters:
            if item["charter_id"] not in latest_by_id or item["version"] > latest_by_id[item["charter_id"]]["version"]:
                latest_by_id[item["charter_id"]] = item
        charter = max(latest_by_id.values(), key=lambda x: (x["version"], x["charter_id"]))
        from .governance_control import GovernanceControlPlane
        from .authority_registry import InstitutionalAuthorityRegistry
        from .governance_lifecycle import GovernanceLifecycleEngine
        from .separation_duties import SeparationOfDutiesEngine
        GovernanceControlPlane(self.registry)
        InstitutionalAuthorityRegistry(self.registry)
        GovernanceLifecycleEngine(self.registry)
        SeparationOfDutiesEngine(self.registry)
        with self.registry.connect() as db:
            policies = [dict(r) for r in db.execute(
                "SELECT policy_id, version, category, required_roles_json, required_topics_json, source_digest, status FROM governance_policies").fetchall()]
            evidence = {r["digest"] for r in db.execute("SELECT digest FROM evidence").fetchall()}
            authorities = [dict(r) for r in db.execute("SELECT authority_id, person, role, scope, source_digest, valid_from, expires_at, status FROM authority_records").fetchall()] if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='authority_records'").fetchone() else []
            revoked_ids = {json.loads(r["payload_json"]).get("authority_id") for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='AUTHORITY_REVOKED'").fetchall()}
            lifecycle = [dict(r) for r in db.execute("SELECT record_type, subject_id, action FROM governance_lifecycle").fetchall()] if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_lifecycle'").fetchone() else []
            conflicts = db.execute("SELECT COUNT(*) AS n FROM governance_conflicts").fetchone()["n"] if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='governance_conflicts'").fetchone() else 0
        permitted = {x.casefold() for x in charter["permitted_categories"]}
        required_ids = set(charter["required_policy_ids"])
        policy_ids = {p["policy_id"] for p in policies}
        missing = sorted(required_ids - policy_ids)
        category_violations = [{"policy_id": p["policy_id"], "version": p["version"], "category": p["category"]}
                               for p in policies if p["category"].casefold() not in permitted]
        missing_sources = [p["policy_id"] for p in policies if p["source_digest"] not in evidence]
        policy_states: dict[str, str] = {}
        for item in lifecycle:
            if item["record_type"] == "POLICY":
                policy_states[item["subject_id"]] = item["action"]
        suspended = sorted(subject for subject, action in policy_states.items()
                           if action in {"SUSPEND", "RETIRE"})
        required_roles = sorted({role for p in policies for role in json.loads(p["required_roles_json"])})
        now = datetime.now(timezone.utc).isoformat()
        active_authority_roles = {a["role"].casefold() for a in authorities
                                  if a["source_digest"] in evidence and a["status"] == "ACTIVE"
                                  and a["authority_id"] not in revoked_ids and a["valid_from"] <= now < a["expires_at"]}
        role_gaps = [r for r in required_roles if r.casefold() not in active_authority_roles]
        issues = []
        if missing: issues.append("REQUIRED_POLICY_COVERAGE_GAPS")
        if category_violations: issues.append("POLICY_CATEGORY_OUTSIDE_CHARTER")
        if missing_sources: issues.append("POLICY_SOURCE_EVIDENCE_MISSING")
        if suspended: issues.append("SUSPENDED_POLICIES_PRESENT")
        if role_gaps: issues.append("REQUIRED_AUTHORITY_ROLE_GAPS")
        return {"engine": "DAR-Z Constitutional Evidence & Authority Alignment", "version": "3.2",
                "status": "ALIGNED_FOR_HUMAN_REVIEW" if not issues else "EVIDENCE_GAPS",
                "charter": {"charter_id": charter["charter_id"], "version": charter["version"],
                            "title": charter["title"]},
                "policy_count": len(policies), "required_policy_ids": sorted(required_ids),
                "missing_required_policy_ids": missing, "category_violations": category_violations,
                "policies_with_unregistered_sources": missing_sources, "suspended_policy_ids": suspended,
                "required_roles": required_roles, "roles_without_active_evidence_referenced_authority": role_gaps,
                "authority_record_count": len(authorities), "declared_conflict_count": conflicts,
                "authority_identity_authenticated": False, "conflict_declarations_independently_verified": False,
                "assessment_method": "EXACT_METADATA_AND_STATUS_CHECKS; NO_SEMANTIC_COMPLIANCE_INFERENCE",
                "human_review_required": True, "execution_authorized": False}
