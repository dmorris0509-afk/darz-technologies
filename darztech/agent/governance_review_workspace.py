from __future__ import annotations

import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Any

from ..store import Registry, canonical, utc_now
from .governance_evidence_verifier import GovernanceEvidencePackageVerifier


class GovernanceReviewWorkspace:
    """Local package inventory and append-only human review receipts."""

    VERSION = "3.7"
    DECISIONS = {"ACCEPTED_FOR_REVIEW", "REJECTED", "ESCALATED", "REVIEWED_WITH_GAPS"}

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with self.registry.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS governance_package_reviews (
                review_id TEXT PRIMARY KEY,
                package_id TEXT NOT NULL,
                package_digest TEXT NOT NULL,
                decision TEXT NOT NULL,
                reviewer TEXT NOT NULL,
                note TEXT NOT NULL,
                recorded_at TEXT NOT NULL
            )""")

    @property
    def package_root(self) -> Path:
        return (self.registry.home / "governance-packages").resolve()

    def list_packages(self) -> dict[str, Any]:
        root = self.package_root
        packages: list[dict[str, Any]] = []
        if root.exists() and root.is_dir() and not root.is_symlink():
            for folder in sorted(root.iterdir(), key=lambda p: p.name):
                if folder.is_symlink() or not folder.is_dir():
                    continue
                result = GovernanceEvidencePackageVerifier().verify(folder)
                packages.append({
                    "package_id": result.get("package_id") or folder.name,
                    "verification_status": result.get("status", "HOLD"),
                    "package_digest": result.get("package_digest"),
                    "ledger_digest": result.get("ledger_digest"),
                    "coverage_status": result.get("coverage_status"),
                    "files_verified": result.get("files_verified", 0),
                    "issues": result.get("issues", []),
                })
        with self.registry.connect() as db:
            rows = db.execute("SELECT review_id, package_id, package_digest, decision, reviewer, note, recorded_at FROM governance_package_reviews ORDER BY recorded_at DESC LIMIT 200").fetchall()
        return {"version": self.VERSION, "packages": packages,
                "reviews": [dict(row) for row in rows],
                "review_decisions": sorted(self.DECISIONS),
                "execution_authorized": False, "source_content_exposed": False}

    def record_review(self, package_id: str, decision: str, reviewer: str, note: str) -> dict[str, Any]:
        if not isinstance(package_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,79}", package_id):
            raise ValueError("invalid package_id")
        if decision not in self.DECISIONS:
            raise ValueError("unsupported review decision")
        if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer.strip()) > 120:
            raise ValueError("reviewer is required and must be at most 120 characters")
        if not isinstance(note, str) or not note.strip() or len(note.strip()) > 2000:
            raise ValueError("review note is required and must be at most 2000 characters")
        root = self.package_root
        candidate = root / package_id
        if candidate.is_symlink() or not candidate.is_dir():
            raise ValueError("package not found in the local governance package workspace")
        folder = candidate.resolve()
        if folder.parent != root:
            raise ValueError("package path escapes the local governance package workspace")
        verification = GovernanceEvidencePackageVerifier().verify(folder)
        if verification["status"] != "PASS" or verification.get("package_id") != package_id:
            raise RuntimeError("package verification and identity must PASS before a human review can be recorded")
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before a review can be recorded")
        review = {
            "review_id": "GPR-" + uuid.uuid4().hex,
            "package_id": package_id,
            "package_digest": verification["package_digest"],
            "decision": decision,
            "reviewer": reviewer.strip(),
            "note": note.strip(),
            "recorded_at": utc_now(),
        }
        review_digest = hashlib.sha256(canonical(review).encode("utf-8")).hexdigest()
        with self.registry.connect() as db:
            db.execute("INSERT INTO governance_package_reviews VALUES (?, ?, ?, ?, ?, ?, ?)",
                (review["review_id"], review["package_id"], review["package_digest"],
                 review["decision"], review["reviewer"], review["note"], review["recorded_at"]))
        event = self.registry.append_event("GOVERNANCE_PACKAGE_HUMAN_REVIEW_RECORDED", {
            "review_id": review["review_id"], "review_digest": review_digest,
            "package_id": package_id, "package_digest": verification["package_digest"],
            "decision": decision, "reviewer": review["reviewer"],
        })
        return {"status": "RECORDED", "review": review, "review_digest": review_digest,
                "event_hash": event["event_hash"], "execution_authorized": False}

    def verify_reviews(self) -> dict[str, Any]:
        registry = self.registry.verify()
        issues: list[str] = []
        if registry.get("overall") != "PASS":
            issues.append("REGISTRY_INTEGRITY_NOT_PASS")
        with self.registry.connect() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM governance_package_reviews ORDER BY recorded_at, review_id")]
            events = [json.loads(r["payload_json"]) for r in db.execute(
                "SELECT payload_json FROM events WHERE event_type='GOVERNANCE_PACKAGE_HUMAN_REVIEW_RECORDED'")]
        if len(rows) != len(events):
            issues.append("REVIEW_EVENT_COUNT_MISMATCH")
        event_by_id = {e.get("review_id"): e for e in events if isinstance(e, dict)}
        if len(event_by_id) != len(events):
            issues.append("DUPLICATE_OR_INVALID_REVIEW_EVENTS")
        for row in rows:
            event = event_by_id.get(row["review_id"])
            if not event:
                issues.append("REVIEW_EVENT_MISSING:" + row["review_id"])
                continue
            review = {k: row[k] for k in ("review_id", "package_id", "package_digest", "decision", "reviewer", "note", "recorded_at")}
            expected = hashlib.sha256(canonical(review).encode("utf-8")).hexdigest()
            if event.get("review_digest") != expected or any(event.get(k) != row[k] for k in ("package_id", "package_digest", "decision", "reviewer")):
                issues.append("REVIEW_EVENT_MISMATCH:" + row["review_id"])
        return {"status": "PASS" if not issues else "HOLD", "review_count": len(rows),
                "event_count": len(events), "issues": issues, "execution_authorized": False}
