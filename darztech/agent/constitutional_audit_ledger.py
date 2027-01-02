from __future__ import annotations

import hashlib
import json
from typing import Any

from ..store import Registry, canonical
from .governance_control import GovernanceControlPlane
from .constitutional_governance import ConstitutionalGovernanceEngine
from .authority_registry import InstitutionalAuthorityRegistry
from .separation_duties import SeparationOfDutiesEngine
from .governance_lifecycle import GovernanceLifecycleEngine


class ConstitutionalAuditLedger:
    """Read-only, metadata-minimized cross-system governance audit ledger."""

    VERSION = "3.4"

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        GovernanceControlPlane(registry)
        ConstitutionalGovernanceEngine(registry)
        InstitutionalAuthorityRegistry(registry)
        SeparationOfDutiesEngine(registry)
        GovernanceLifecycleEngine(registry)

    def assess(self, limit: int = 500, record_event: bool = True) -> dict[str, Any]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be an integer from 1 to 500")
        registry = self.registry.verify()
        governance_engine = GovernanceControlPlane(self.registry)
        constitutional_engine = ConstitutionalGovernanceEngine(self.registry)
        authority_engine = InstitutionalAuthorityRegistry(self.registry)
        conflict_engine = SeparationOfDutiesEngine(self.registry)
        lifecycle_engine = GovernanceLifecycleEngine(self.registry)
        governance = governance_engine.verify()
        constitutional = constitutional_engine.verify()
        issues: list[str] = []
        if registry.get("overall") != "PASS":
            issues.append("REGISTRY_INTEGRITY_NOT_PASS")
        if governance.get("status") != "PASS":
            issues.append("GOVERNANCE_INTEGRITY_NOT_PASS")
        if constitutional.get("status") != "PASS":
            issues.append("CONSTITUTIONAL_INTEGRITY_NOT_PASS")
        try:
            authorities = authority_engine.list_records(limit)
            conflicts = conflict_engine.list_declarations(limit)
            lifecycle = lifecycle_engine.list_records(limit)
        except (RuntimeError, ValueError, json.JSONDecodeError):
            authorities, conflicts, lifecycle = [], [], []
            issues.append("SUBSYSTEM_INTEGRITY_NOT_PASS")
        with self.registry.connect() as db:
            charters = [dict(r) for r in db.execute(
                "SELECT charter_id, version, title, source_digest, authored_by, recorded_at FROM constitutional_charters ORDER BY recorded_at DESC, charter_id, version DESC LIMIT ?", (limit,))]
            amendments = [dict(r) for r in db.execute(
                "SELECT proposal_id, charter_id, base_version, title, source_digest, proposed_by, recorded_at FROM constitutional_amendments ORDER BY recorded_at DESC LIMIT ?", (limit,))]
            reviews = [dict(r) for r in db.execute(
                "SELECT proposal_id, decision, reviewer, resulting_version, recorded_at FROM constitutional_amendment_reviews ORDER BY recorded_at DESC LIMIT ?", (limit,))]
            policies = [dict(r) for r in db.execute(
                "SELECT policy_id, version, category, source_digest, authored_by, status, recorded_at FROM governance_policies ORDER BY recorded_at DESC LIMIT ?", (limit,))]
            decisions = [dict(r) for r in db.execute(
                "SELECT receipt_id, policy_id, policy_version, assessment_digest, decision, approver, approver_role, recorded_at FROM governance_decisions ORDER BY recorded_at DESC LIMIT ?", (limit,))]
            evidence = {r["digest"] for r in db.execute("SELECT digest FROM evidence").fetchall()}
            trace_events = [json.loads(r["payload_json"]) | {"event_hash": r["event_hash"]}
                for r in db.execute("SELECT payload_json, event_hash FROM events WHERE event_type='GOVERNANCE_DECISION_TRACE_ASSESSED' ORDER BY seq DESC LIMIT ?", (limit,))]
            trace_events = [x for x in trace_events if isinstance(x, dict)]
            event_counts = {r["event_type"]: r["n"] for r in db.execute(
                "SELECT event_type, COUNT(*) AS n FROM events WHERE event_type IN "
                "('CONSTITUTIONAL_CHARTER_REGISTERED','CONSTITUTIONAL_AMENDMENT_PROPOSED',"
                "'CONSTITUTIONAL_AMENDMENT_REVIEWED','GOVERNANCE_POLICY_REGISTERED',"
                "'GOVERNANCE_HUMAN_DECISION_RECORDED','AUTHORITY_DECLARED','AUTHORITY_REVOKED',"
                "'GOVERNANCE_CONFLICT_DECLARED','GOVERNANCE_LIFECYCLE_RECORDED',"
                "'GOVERNANCE_DECISION_TRACE_ASSESSED') GROUP BY event_type").fetchall()}
        for label, records in (("charter", charters), ("amendment", amendments),
                               ("amendment_review", reviews), ("policy", policies),
                               ("decision", decisions), ("authority", authorities),
                               ("conflict", conflicts), ("lifecycle", lifecycle)):
            if len(records) >= limit:
                issues.append(label.upper() + "_LEDGER_LIMIT_REACHED")
        for item in charters + amendments + policies:
            if item["source_digest"] not in evidence:
                issues.append("UNREGISTERED_SOURCE_DIGEST:" + str(item.get("source_digest", "")))
        for item in authorities + conflicts + lifecycle:
            if item.get("source_digest") not in evidence:
                issues.append("UNREGISTERED_SOURCE_DIGEST:" + str(item.get("source_digest", "")))
        entries: list[dict[str, Any]] = []
        for kind, records in (("CHARTER", charters), ("AMENDMENT", amendments),
                              ("AMENDMENT_REVIEW", reviews), ("POLICY", policies),
                              ("DECISION", decisions), ("AUTHORITY", authorities),
                              ("CONFLICT_DECLARATION", conflicts), ("LIFECYCLE", lifecycle),
                              ("DECISION_TRACE", trace_events)):
            for record in records:
                entries.append({"record_type": kind, **record})
        entries.sort(key=lambda x: (x.get("recorded_at", ""), x["record_type"],
                                    str(x.get("receipt_id", x.get("proposal_id", x.get("policy_id",
                                    x.get("authority_id", x.get("conflict_id", ""))))))))
        report = {
            "engine": "DAR-Z Constitutional Governance Assurance & Audit Ledger",
            "version": self.VERSION,
            "status": "PASS" if not issues else "HOLD",
            "coverage_status": "UNPOPULATED" if not charters and not policies else ("DECISIONS_UNTRACED" if decisions and any(not any(t.get("receipt_id") == d["receipt_id"] for t in trace_events) for d in decisions) else "RECORDS_PRESENT"),
            "integrity": {"registry": registry.get("overall"),
                          "governance": governance.get("status"),
                          "constitutional": constitutional.get("status")},
            "counts": {"charters": len(charters), "amendment_proposals": len(amendments),
                       "amendment_reviews": len(reviews), "policies": len(policies),
                       "human_decisions": len(decisions), "authority_records": len(authorities),
                       "conflict_declarations": len(conflicts), "lifecycle_records": len(lifecycle),
                       "decision_trace_assessments": len(trace_events)},
            "audit_event_counts": event_counts,
            "unresolved": {"unregistered_source_count": sum(1 for x in issues if x.startswith("UNREGISTERED_SOURCE_DIGEST:")),
                           "integrity_issues": issues,
                           "decision_receipts_without_trace": sorted(
                               d["receipt_id"] for d in decisions
                               if not any(t.get("receipt_id") == d["receipt_id"] for t in trace_events))},
            "entries": entries,
            "evidence_content_exposed": False,
            "authority_identity_authenticated": False,
            "conflict_declarations_independently_verified": False,
            "human_review_required": True,
            "execution_authorized": False
        }
        report["ledger_digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        if record_event:
            self.registry.append_event("GOVERNANCE_AUDIT_LEDGER_ASSESSED", {
                "ledger_digest": report["ledger_digest"], "status": report["status"],
                "entry_count": len(entries), "issue_count": len(issues),
                "counts": report["counts"]})
        return report
