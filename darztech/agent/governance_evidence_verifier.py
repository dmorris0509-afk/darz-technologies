from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from ..store import canonical


class GovernanceEvidencePackageVerifier:
    """Verify package structure, manifest hashes, and embedded ledger digest."""

    VERSION = "3.6"
    EXPECTED_FILES = {"governance-evidence.json", "README.md", "manifest.json"}
    PACKAGE_SCHEMA = "darz.constitutional-governance-evidence-package"
    MANIFEST_SCHEMA = "darz.governance-evidence-package-manifest"
    MAX_FILE_BYTES = 10 * 1024 * 1024

    @staticmethod
    def _digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def _issue(code: str, detail: str | None = None) -> dict[str, str]:
        result = {"code": code}
        if detail:
            result["detail"] = detail
        return result

    def verify(self, package_dir: str | Path) -> dict[str, Any]:
        root = Path(package_dir).expanduser()
        issues: list[dict[str, str]] = []
        if not root.exists() or not root.is_dir() or root.is_symlink():
            return {"status": "HOLD", "package_dir": str(root),
                    "issues": [self._issue("PACKAGE_DIRECTORY_INVALID")],
                    "files_verified": 0, "execution_authorized": False}
        present = {p.name for p in root.iterdir()}
        if present != self.EXPECTED_FILES:
            missing = sorted(self.EXPECTED_FILES - present)
            extra = sorted(present - self.EXPECTED_FILES)
            if missing:
                issues.append(self._issue("PACKAGE_FILES_MISSING", ",".join(missing)))
            if extra:
                issues.append(self._issue("UNEXPECTED_PACKAGE_FILES", ",".join(extra)))
        raw_files: dict[str, bytes] = {}
        for name in sorted(self.EXPECTED_FILES & present):
            path = root / name
            if path.is_symlink() or not path.is_file():
                issues.append(self._issue("PACKAGE_FILE_INVALID", name))
                continue
            try:
                if path.stat().st_size > self.MAX_FILE_BYTES:
                    issues.append(self._issue("PACKAGE_FILE_TOO_LARGE", name))
                    continue
                raw_files[name] = path.read_bytes()
            except OSError:
                issues.append(self._issue("PACKAGE_FILE_UNREADABLE", name))
        manifest = package = None
        for name in ("manifest.json", "governance-evidence.json"):
            if name not in raw_files:
                continue
            try:
                value = json.loads(raw_files[name].decode("utf-8"))
                if not isinstance(value, dict):
                    raise ValueError("top-level JSON must be an object")
                if name == "manifest.json":
                    manifest = value
                else:
                    package = value
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                issues.append(self._issue("JSON_INVALID", f"{name}: {exc}"))
        verified = 0
        if manifest is not None:
            if manifest.get("schema") != self.MANIFEST_SCHEMA:
                issues.append(self._issue("MANIFEST_SCHEMA_UNSUPPORTED"))
            if manifest.get("version") != "3.5":
                issues.append(self._issue("MANIFEST_VERSION_UNSUPPORTED"))
            listed = manifest.get("files")
            if not isinstance(listed, dict) or set(listed) != {"governance-evidence.json", "README.md"}:
                issues.append(self._issue("MANIFEST_FILE_LIST_INVALID"))
            else:
                for name, metadata in listed.items():
                    if name not in raw_files:
                        issues.append(self._issue("MANIFEST_REFERENCED_FILE_MISSING", name))
                        continue
                    if not isinstance(metadata, dict):
                        issues.append(self._issue("MANIFEST_FILE_METADATA_INVALID", name))
                        continue
                    actual = self._digest(raw_files[name])
                    if metadata.get("sha256") != actual:
                        issues.append(self._issue("FILE_DIGEST_MISMATCH", name))
                    elif metadata.get("size_bytes") != len(raw_files[name]):
                        issues.append(self._issue("FILE_SIZE_MISMATCH", name))
                    else:
                        verified += 1
            base = {k: v for k, v in manifest.items() if k != "package_digest"}
            expected_package_digest = self._digest(canonical(base).encode("utf-8"))
            if manifest.get("package_digest") != expected_package_digest:
                issues.append(self._issue("PACKAGE_DIGEST_MISMATCH"))
            if manifest.get("evidence_content_included") is not False:
                issues.append(self._issue("EVIDENCE_CONTENT_SCOPE_INVALID"))
            if manifest.get("execution_authorized") is not False:
                issues.append(self._issue("EXECUTION_AUTHORIZATION_FLAG_INVALID"))
        if package is not None:
            if package.get("schema") != self.PACKAGE_SCHEMA or package.get("version") != "3.5":
                issues.append(self._issue("PACKAGE_SCHEMA_UNSUPPORTED"))
            if manifest is not None and package.get("package_id") != manifest.get("package_id"):
                issues.append(self._issue("PACKAGE_ID_MISMATCH"))
            if package.get("scope", {}).get("evidence_content_included") is not False:
                issues.append(self._issue("PACKAGE_PRIVACY_SCOPE_INVALID"))
            ledger = package.get("ledger")
            if not isinstance(ledger, dict):
                issues.append(self._issue("LEDGER_MISSING"))
            else:
                ledger_base = {k: v for k, v in ledger.items() if k != "ledger_digest"}
                ledger_digest = self._digest(canonical(ledger_base).encode("utf-8"))
                if ledger.get("ledger_digest") != ledger_digest:
                    issues.append(self._issue("LEDGER_DIGEST_MISMATCH"))
                if manifest is not None and manifest.get("ledger_digest") != ledger.get("ledger_digest"):
                    issues.append(self._issue("MANIFEST_LEDGER_DIGEST_MISMATCH"))
                if ledger.get("execution_authorized") is not False or ledger.get("evidence_content_exposed") is not False:
                    issues.append(self._issue("LEDGER_SCOPE_INVALID"))
                if manifest is not None:
                    expected_sources = sorted({x.get("source_digest") for x in ledger.get("entries", [])
                        if isinstance(x, dict) and isinstance(x.get("source_digest"), str)})
                    if manifest.get("source_evidence_digests") != expected_sources:
                        issues.append(self._issue("SOURCE_DIGEST_INDEX_MISMATCH"))
                    if manifest.get("integrity_status") != ledger.get("status"):
                        issues.append(self._issue("INTEGRITY_STATUS_MISMATCH"))
                    if manifest.get("coverage_status") != ledger.get("coverage_status"):
                        issues.append(self._issue("COVERAGE_STATUS_MISMATCH"))
        status = "PASS" if not issues and verified == 2 else "HOLD"
        return {
            "verifier_version": self.VERSION,
            "status": status,
            "package_dir": str(root.resolve()),
            "package_id": manifest.get("package_id") if manifest else None,
            "files_verified": verified,
            "files_expected": 2,
            "package_digest": manifest.get("package_digest") if manifest else None,
            "ledger_digest": package.get("ledger", {}).get("ledger_digest") if package else None,
            "integrity_status": manifest.get("integrity_status") if manifest else None,
            "coverage_status": manifest.get("coverage_status") if manifest else None,
            "issues": issues,
            "execution_authorized": False,
        }
