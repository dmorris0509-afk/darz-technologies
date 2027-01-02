from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from ..store import Registry, canonical, utc_now
from .constitutional_audit_ledger import ConstitutionalAuditLedger


class GovernanceEvidencePackageGenerator:
    """Create a local, privacy-minimized, integrity-manifested governance package."""

    VERSION = "3.5"
    FILES = ("governance-evidence.json", "README.md", "manifest.json")

    def __init__(self, registry: Registry):
        self.registry = registry

    @staticmethod
    def _digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def generate(self, output_dir: str | Path | None = None,
                 package_id: str | None = None, limit: int = 500) -> dict[str, Any]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 500:
            raise ValueError("limit must be an integer from 1 to 500")
        package_id = package_id or "DARZ-GOV-" + utc_now().replace(":", "").replace("-", "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,79}", package_id):
            raise ValueError("package_id must be 3-80 safe filename characters")
        target = Path(output_dir).expanduser() if output_dir else self.registry.home / "governance-packages"
        target = target.resolve()
        evidence_root = self.registry.evidence_dir.resolve()
        if target == evidence_root or evidence_root in target.parents:
            raise ValueError("output directory cannot be inside the evidence store")
        target.mkdir(parents=True, exist_ok=True)
        package_dir = target / package_id
        package_dir.mkdir(exist_ok=False)

        ledger = ConstitutionalAuditLedger(self.registry).assess(limit=limit, record_event=False)
        created_at = utc_now()
        package = {
            "schema": "darz.constitutional-governance-evidence-package",
            "version": self.VERSION,
            "package_id": package_id,
            "created_at": created_at,
            "ledger": ledger,
            "scope": {
                "evidence_content_included": False,
                "private_source_files_copied": False,
                "included": "Governance and provenance metadata, digests, integrity results, and unresolved gaps.",
                "limitations": [
                    "Authority identity is not cryptographically authenticated.",
                    "Conflict disclosures are operator-declared and not independently verified.",
                    "A source digest establishes byte identity, not source credibility or real-world truth.",
                    "Human review is required; this package does not authorize execution."
                ]
            }
        }
        package_bytes = (json.dumps(package, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        summary = [
            "# DAR-Z Constitutional Governance Evidence Package", "",
            f"- Package: {package_id}", f"- Generated: {created_at}",
            f"- Package generator: v{self.VERSION}", f"- Ledger status: **{ledger['status']}**",
            f"- Coverage: **{ledger['coverage_status']}**", f"- Ledger digest: {ledger['ledger_digest']}",
            "", "## Record counts", ""
        ]
        summary.extend(f"- {key.replace('_', ' ').title()}: {value}" for key, value in ledger["counts"].items())
        summary.extend(["", "## Integrity", "",
            f"- Registry: {ledger['integrity']['registry']}",
            f"- Governance: {ledger['integrity']['governance']}",
            f"- Constitutional: {ledger['integrity']['constitutional']}",
            "", "## Unresolved items", ""])
        summary.extend([f"- {item}" for item in ledger["unresolved"]["integrity_issues"]] or ["- None reported by this assessment."])
        summary.extend([
            f"- Decision receipts without trace: {len(ledger['unresolved']['decision_receipts_without_trace'])}",
            "", "## Scope and limitations", "",
            "- No private source content or source files are included.",
            "- Authority identity is not cryptographically authenticated.",
            "- Conflict declarations are not independently verified.",
            "- Source digests prove byte identity, not truth or credibility.",
            "- Human review remains required. Execution is not authorized.",
            "", "See governance-evidence.json for the complete metadata ledger and manifest.json for file digests."
        ])
        readme_bytes = ("\n".join(summary) + "\n").encode("utf-8")
        files = {"governance-evidence.json": package_bytes, "README.md": readme_bytes}
        file_digests = {name: self._digest(data) for name, data in files.items()}
        manifest_base = {
            "schema": "darz.governance-evidence-package-manifest", "version": self.VERSION,
            "package_id": package_id, "created_at": created_at,
            "files": {name: {"sha256": digest, "size_bytes": len(files[name])}
                      for name, digest in sorted(file_digests.items())},
            "ledger_digest": ledger["ledger_digest"],
            "integrity_status": ledger["status"], "coverage_status": ledger["coverage_status"],
            "source_evidence_digests": sorted({entry["source_digest"] for entry in ledger["entries"]
                if isinstance(entry.get("source_digest"), str)}),
            "evidence_content_included": False, "execution_authorized": False,
        }
        manifest = {**manifest_base, "package_digest": self._digest(canonical(manifest_base).encode("utf-8"))}
        files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        written: list[Path] = []
        try:
            for name in self.FILES:
                path = package_dir / name
                with path.open("xb") as handle:
                    handle.write(files[name])
                written.append(path)
        except Exception:
            for path in written:
                path.unlink(missing_ok=True)
            package_dir.rmdir()
            raise
        event = self.registry.append_event("GOVERNANCE_EVIDENCE_PACKAGE_GENERATED", {
            "package_id": package_id, "package_digest": manifest["package_digest"],
            "ledger_digest": ledger["ledger_digest"], "integrity_status": ledger["status"],
            "coverage_status": ledger["coverage_status"], "file_count": len(files),
        })
        return {
            "status": "CREATED", "package_id": package_id, "package_dir": str(package_dir),
            "files": {name: {"sha256": self._digest(data), "size_bytes": len(data)} for name, data in files.items()},
            "package_digest": manifest["package_digest"], "ledger_status": ledger["status"],
            "coverage_status": ledger["coverage_status"], "evidence_content_included": False,
            "execution_authorized": False, "event_hash": event["event_hash"],
        }
