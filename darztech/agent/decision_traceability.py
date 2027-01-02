from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from ..store import Registry, canonical
from .governance_control import GovernanceControlPlane
from .constitutional_governance import ConstitutionalGovernanceEngine
from .authority_registry import InstitutionalAuthorityRegistry
from .separation_duties import SeparationOfDutiesEngine
from .governance_lifecycle import GovernanceLifecycleEngine


class DecisionTraceabilityEngine:
    """Build an auditable provenance trace for one recorded human decision."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        GovernanceControlPlane(registry)
        ConstitutionalGovernanceEngine(registry)
        InstitutionalAuthorityRegistry(registry)
        SeparationOfDutiesEngine(registry)
        GovernanceLifecycleEngine(registry)

    def assess(self, receipt_id: str) -> dict[str, Any]:
        if not isinstance(receipt_id, str) or not receipt_id.strip() or len(receipt_id) > 100:
            raise ValueError("receipt_id is required")
        governance = GovernanceControlPlane(self.registry).verify()
        constitutional = ConstitutionalGovernanceEngine(self.registry).verify()
        authority_engine = InstitutionalAuthorityRegistry(self.registry)
        conflict_engine = SeparationOfDutiesEngine(self.registry)
        lifecycle_engine = GovernanceLifecycleEngine(self.registry)
        authority_engine.list_records(500)
        conflict_engine.list_declarations(500)
        lifecycle_engine.list_records(500)
        if self.registry.verify().get("overall") != "PASS" or governance["status"] != "PASS" or constitutional["status"] != "PASS":
            return {"engine": "DAR-Z Constitutional Decision Traceability", "version": "3.4",
                    "status": "HOLD", "issues": ["INTEGRITY_NOT_PASS"], "execution_authorized": False}
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM governance_decisions WHERE receipt_id=?", (receipt_id.strip(),)).fetchone()
            if row is None:
                raise ValueError("decision receipt not found")
            receipt = dict(row)
            policy_row = db.execute("SELECT * FROM governance_policies WHERE policy_id=? AND version=?",
                                    (receipt["policy_id"], receipt["policy_version"])).fetchone()
            assessment_events = db.execute(
                "SELECT payload_json, event_hash FROM events WHERE event_type='AGENT_DECISION_ASSURANCE_ASSESSED'").fetchall()
            charters = db.execute("SELECT * FROM constitutional_charters ORDER BY version DESC").fetchall()
            evidence = {r["digest"] for r in db.execute("SELECT digest FROM evidence").fetchall()}
            authority_rows = [dict(r) for r in db.execute("SELECT * FROM authority_records").fetchall()]
            revoked = {json.loads(r["payload_json"]).get("authority_id") for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='AUTHORITY_REVOKED'").fetchall()}
            conflict_rows = [dict(r) for r in db.execute("SELECT * FROM governance_conflicts").fetchall()]
            lifecycle_rows = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='GOVERNANCE_LIFECYCLE_RECORDED'").fetchall()]
        if policy_row is None:
            raise RuntimeError("decision policy version is missing")
        policy = dict(policy_row)
        assessment = None
        for event in assessment_events:
            payload = json.loads(event["payload_json"])
            if payload.get("report_digest") == receipt["assessment_digest"]:
                assessment = {"report_digest": receipt["assessment_digest"], "event_hash": event["event_hash"],
                              "status": payload.get("status")}
                break
        if assessment is None:
            raise RuntimeError("decision assessment event is missing")
        charter_matches = []
        for item in charters:
            if item["recorded_at"] > receipt["recorded_at"]:
                continue
            if item["source_digest"] not in evidence:
                continue
            required = json.loads(item["required_policy_ids_json"])
            permitted = json.loads(item["permitted_categories_json"])
            if receipt["policy_id"] in required and policy["category"].casefold() in permitted:
                charter_matches.append(item)
        charter = max(charter_matches, key=lambda x: (x["version"], x["charter_id"])) if charter_matches else None
        decision_time = receipt["recorded_at"]
        matching_authorities = [a for a in authority_rows
            if a["person"].casefold() == receipt["approver"].casefold()
            and a["role"].casefold() == receipt["approver_role"].casefold()
            and a["source_digest"] in evidence and a["authority_id"] not in revoked
            and a["valid_from"] <= decision_time < a["expires_at"] and a["recorded_at"] <= decision_time]
        policy_lifecycle = "ACTIVE"
        for event in lifecycle_rows:
            if event.get("recorded_at", "") > decision_time:
                continue
            if event.get("record_type") == "POLICY":
                try:
                    details = json.loads(event.get("details_json", "{}"))
                except (TypeError, json.JSONDecodeError):
                    details = {}
                if details.get("policy_id") == receipt["policy_id"] and details.get("version") == receipt["policy_version"]:
                    policy_lifecycle = {"SUSPEND": "SUSPENDED", "RETIRE": "RETIRED",
                                        "REACTIVATE": "ACTIVE"}.get(event.get("action"), policy_lifecycle)
        matching_conflicts = [c for c in conflict_rows if c["person"].casefold() == receipt["approver"].casefold()
            and c["status"] == "DECLARED" and c["source_digest"] in evidence
            and c["recorded_at"] <= decision_time
            and c["scope"].casefold() in {"*", "all", receipt["policy_id"].casefold()}]
        dossier_context = {"links": [], "dossiers": [], "human_reviews": [],
                          "integrity": "NOT_AVAILABLE", "execution_authorized": False}
        try:
            from .dossier_review_workspace import DossierReviewWorkspace
            workspace = DossierReviewWorkspace(self.registry)
            workspace_data = workspace.list()
            linked = [x for x in workspace_data.get("decision_links", [])
                      if x.get("decision_receipt_id") == receipt["receipt_id"]]
            linked_ids = {x["dossier_id"] for x in linked}
            dossier_context = {
                "links": linked,
                "dossiers": [x for x in workspace_data.get("dossiers", []) if x.get("dossier_id") in linked_ids],
                "human_reviews": [x for x in workspace_data.get("reviews", []) if x.get("dossier_id") in linked_ids],
                "integrity": workspace_data.get("review_integrity", {}).get("status", "UNKNOWN"),
                "execution_authorized": False}
        except Exception:
            dossier_context["integrity"] = "HOLD"
        issues = []
        if dossier_context["integrity"] == "HOLD": issues.append("DOSSIER_LINKAGE_INTEGRITY_HOLD")
        if charter is None: issues.append("NO_MATCHING_CHARTER_POLICY_LINK")
        if policy["source_digest"] not in evidence: issues.append("POLICY_SOURCE_EVIDENCE_MISSING")
        if policy_lifecycle != "ACTIVE": issues.append("POLICY_NOT_ACTIVE")
        if not matching_authorities: issues.append("APPROVER_AUTHORITY_NOT_LINKED")
        if matching_conflicts: issues.append("DECLARED_APPROVER_CONFLICT_PRESENT")
        if receipt["decision"] != "APPROVE": issues.append("DECISION_NOT_APPROVAL")
        report = {
            "engine": "DAR-Z Constitutional Decision Traceability", "version": "3.4",
            "status": "TRACEABLE_FOR_HUMAN_REVIEW" if not issues else "TRACE_GAPS",
            "receipt": {"receipt_id": receipt["receipt_id"], "decision": receipt["decision"],
                        "approver": receipt["approver"], "approver_role": receipt["approver_role"],
                        "recorded_at": receipt["recorded_at"]},
            "charter": None if charter is None else {"charter_id": charter["charter_id"],
                "version": charter["version"], "source_digest": charter["source_digest"]},
            "policy": {"policy_id": policy["policy_id"], "version": policy["version"],
                "category": policy["category"], "source_digest": policy["source_digest"],
                "lifecycle_state": policy_lifecycle},
            "decision_assurance": assessment,
            "institutional_dossier_context": dossier_context,
            "authority_links": [{"authority_id": a["authority_id"], "source_digest": a["source_digest"],
                "valid_from": a["valid_from"], "expires_at": a["expires_at"]} for a in matching_authorities],
            "conflict_declarations": [{"conflict_id": c["conflict_id"], "source_digest": c["source_digest"],
                "relationship": c["relationship"]} for c in matching_conflicts],
            "evidence_digests": sorted({policy["source_digest"]} |
                ({charter["source_digest"]} if charter else set()) |
                {a["source_digest"] for a in matching_authorities} |
                {c["source_digest"] for c in matching_conflicts}),
            "issues": issues, "authority_identity_authenticated": False,
            "conflict_declarations_independently_verified": False,
            "temporal_basis": "RECORDS_FILTERED_TO_DECISION_TIMESTAMP_WHERE_AVAILABLE",
            "human_review_required": True, "execution_authorized": False
        }
        digest = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("GOVERNANCE_DECISION_TRACE_ASSESSED", {
            "receipt_id": receipt["receipt_id"], "trace_digest": digest,
            "status": report["status"], "issue_count": len(issues),
            "charter_id": charter["charter_id"] if charter else None,
            "charter_version": charter["version"] if charter else None,
            "policy_id": policy["policy_id"], "policy_version": policy["version"],
            "assessment_digest": receipt["assessment_digest"]})
        return report | {"trace_digest": digest, "event_hash": event["event_hash"]}
