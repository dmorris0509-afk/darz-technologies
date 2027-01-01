from __future__ import annotations

import hashlib
from collections import Counter
from typing import Any

from ..store import Registry, canonical
from .governance_review_workspace import GovernanceReviewWorkspace


class GovernanceReviewIntelligence:
    """Deterministic, read-only analysis of package verification and human review metadata."""

    VERSION = "3.8"

    def __init__(self, registry: Registry):
        self.registry = registry

    def assess(self) -> dict[str, Any]:
        workspace = GovernanceReviewWorkspace(self.registry)
        integrity = workspace.verify_reviews()
        inventory = workspace.list_packages()
        packages = inventory["packages"]
        with self.registry.connect() as db:
            reviews = [dict(row) for row in db.execute(
                "SELECT review_id, package_id, package_digest, decision, reviewer, note, recorded_at "
                "FROM governance_package_reviews ORDER BY recorded_at, review_id").fetchall()]
        issues: list[str] = []
        if integrity["status"] != "PASS":
            issues.append("REVIEW_LEDGER_INTEGRITY_NOT_PASS")
        package_ids = {p["package_id"] for p in packages}
        unknown = sorted({r["package_id"] for r in reviews} - package_ids)
        if unknown:
            issues.append("REVIEWS_REFERENCE_MISSING_PACKAGES")
        decisions = Counter(r["decision"] for r in reviews)
        verification_issues = Counter(
            code for package in packages for code in package.get("issues", [])
        )
        reviewed_ids = {r["package_id"] for r in reviews}
        unreviewed = sorted(package_ids - reviewed_ids)
        reviewed_with_gaps = sum(1 for r in reviews if r["decision"] == "REVIEWED_WITH_GAPS")
        escalated = decisions.get("ESCALATED", 0)
        rejected = decisions.get("REJECTED", 0)
        accepted = decisions.get("ACCEPTED_FOR_REVIEW", 0)
        if issues:
            status = "HOLD"
        elif not packages and not reviews:
            status = "UNPOPULATED"
        elif not reviews:
            status = "INSUFFICIENT_OBSERVATIONS"
        else:
            status = "OBSERVATIONS_AVAILABLE"
        report = {
            "version": self.VERSION,
            "status": status,
            "package_count": len(packages),
            "review_count": len(reviews),
            "review_decision_counts": dict(sorted(decisions.items())),
            "packages_unreviewed": unreviewed,
            "packages_reviewed_with_gaps": reviewed_with_gaps,
            "escalated_reviews": escalated,
            "rejected_reviews": rejected,
            "accepted_for_further_review": accepted,
            "package_verification_status_counts": dict(sorted(Counter(p["verification_status"] for p in packages).items())),
            "verification_issue_code_counts": dict(sorted(verification_issues.items())),
            "review_integrity": integrity["status"],
            "integrity_issues": issues,
            "interpretation_limits": [
                "Counts describe recorded metadata only; review notes are not semantically interpreted.",
                "ACCEPTED_FOR_REVIEW is not final institutional approval.",
                "REJECTED describes the package review outcome, not the underlying institution or proposal.",
                "Repeated issue codes are descriptive recurrence, not causal findings.",
                "Reviewer identity is operator-declared and not authenticated.",
            ],
            "human_review_required": True,
            "execution_authorized": False,
            "source_content_exposed": False,
        }
        report["report_digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        return report
