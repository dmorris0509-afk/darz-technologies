from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from ..store import Registry
from .source_origin import SourceOriginEngine

MAX_INTAKE_BYTES = 1_000_000
_ALLOWED_CLASSIFICATIONS = {"PRIVATE_LOCAL", "PUBLIC_REFERENCE", "PUBLIC_DEMO", "INSTITUTIONAL_RECORD", "RESTRICTED"}


class EvidenceIntakeEngine:
    """Explicit local-file intake with operator-declared provenance; no source validation."""

    VERSION = "4.3"

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        SourceOriginEngine(registry)

    def register_file(self, path: str, classification: str, origin_type: str,
                      origin_label: str, source_family: str, declared_by: str,
                      media_type: str = "application/octet-stream") -> dict[str, Any]:
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before evidence intake")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("a local file path is required")
        source = Path(path).expanduser()
        if source.is_symlink():
            raise ValueError("symbolic links are not accepted for evidence intake")
        resolved = source.resolve(strict=True)
        if not resolved.is_file():
            raise ValueError("evidence intake path must be a regular file")
        size = resolved.stat().st_size
        if size < 1 or size > MAX_INTAKE_BYTES:
            raise ValueError("evidence file must be between 1 byte and 1 MB")
        if classification not in _ALLOWED_CLASSIFICATIONS:
            raise ValueError("unsupported evidence classification")
        if not isinstance(media_type, str) or not media_type.strip() or len(media_type) > 120:
            raise ValueError("media type is required and must be at most 120 characters")
        raw = resolved.read_bytes()
        if len(raw) != size:
            raise RuntimeError("evidence file changed during intake")
        digest = hashlib.sha256(raw).hexdigest()
        evidence = self.registry.register_evidence(raw, resolved.name, media_type.strip(), classification)
        origin = SourceOriginEngine(self.registry).record(
            digest, origin_type, origin_label, source_family, declared_by)
        return {
            "version": self.VERSION,
            "status": "REGISTERED_FOR_REVIEW",
            "evidence": {"digest": evidence["digest"], "original_name": evidence["original_name"],
                "media_type": evidence["media_type"], "size_bytes": evidence["size_bytes"],
                "classification": evidence["classification"]},
            "operator_declared_origin": {"origin_record_id": origin["origin_record_id"],
                "origin_type": origin["origin_type"], "origin_label": origin["origin_label"],
                "source_family": origin["source_family"], "declared_by": origin["declared_by"]},
            "source_authenticity_verified": False,
            "source_authority_verified": False,
            "source_truth_verified": False,
            "execution_authorized": False,
            "limitations": ["Registration proves only the bytes received and their SHA-256 digest.",
                "Origin fields are operator declarations, not independently authenticated facts.",
                "Classification does not certify public availability, institutional authority, or legal sufficiency.",
                "No external network requests or automatic knowledge promotion occur."]
        }
