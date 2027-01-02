from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from ..store import Registry, canonical

MAX_EVIDENCE_BYTES = 1_000_000
MAX_EVIDENCE_FILES = 500
MAX_LINES = 2000
_CLAIM = re.compile(r"^\s*CLAIM\s*\[(SUPPORTS|REFUTES)\]\s*:\s*(.+?)\s*$", re.I)


def _normal(value: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", value.casefold()))


class EvidenceIntelligenceEngine:
    """Inspect bounded local evidence and retain exact source provenance."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)

    def inspect(self, digest: str | None = None, limit: int = 100) -> dict[str, Any]:
        if not 1 <= limit <= MAX_EVIDENCE_FILES:
            raise ValueError("limit must be between 1 and 500")
        integrity = self.registry.verify()
        if integrity.get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before evidence inspection")
        with self.registry.connect() as db:
            if digest is not None:
                rows = db.execute("SELECT * FROM evidence WHERE digest=?", (digest,)).fetchall()
            else:
                rows = db.execute("SELECT * FROM evidence ORDER BY stored_at DESC LIMIT ?", (limit,)).fetchall()
        sources, passages, claims = [], [], []
        for row in rows:
            item = dict(row)
            path = (self.registry.evidence_dir / item["relative_path"]).resolve()
            if self.registry.evidence_dir.resolve() not in path.parents:
                raise RuntimeError("evidence path escapes registry evidence directory")
            if not path.is_file() or path.stat().st_size != item["size_bytes"]:
                raise RuntimeError("evidence file missing or size mismatch")
            if item["size_bytes"] > MAX_EVIDENCE_BYTES:
                sources.append(self._metadata(item, "UNSUPPORTED_SIZE", 0))
                continue
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != item["digest"]:
                raise RuntimeError("evidence digest mismatch")
            media = item["media_type"].split(";", 1)[0].strip().lower()
            if media not in {"text/plain", "application/json"}:
                sources.append(self._metadata(item, "UNSUPPORTED_FORMAT", 0))
                continue
            try:
                text = raw.decode("utf-8")
                if media == "application/json":
                    parsed = json.loads(text)
                    text = json.dumps(parsed, ensure_ascii=False, indent=2, sort_keys=True)
            except (UnicodeDecodeError, json.JSONDecodeError):
                sources.append(self._metadata(item, "EXTRACTION_FAILED", 0))
                continue
            lines = text.splitlines()[:MAX_LINES]
            source = self._metadata(item, "EXTRACTED_UTF8_TEXT" if media == "text/plain" else "PARSED_JSON_UTF8", len(lines))
            sources.append(source)
            for number, line in enumerate(lines, 1):
                if not line.strip():
                    continue
                start = sum(len(x) + 1 for x in lines[:number - 1])
                end = start + len(line)
                passage = {"source_digest": item["digest"], "line_start": number,
                           "line_end": number, "char_start": start, "char_end": end,
                           "offset_basis": "NORMALIZED_EXTRACTED_TEXT", "text": line[:1000],
                           "passage_digest": hashlib.sha256(line.encode("utf-8")).hexdigest()}
                passages.append(passage)
                match = _CLAIM.match(line)
                if match:
                    claims.append({"source_digest": item["digest"], "line": number,
                                   "stance": match.group(1).upper(),
                                   "proposition": match.group(2).strip()})
        grouped: dict[str, dict[str, list[dict[str, Any]]]] = {}
        for claim in claims:
            grouped.setdefault(_normal(claim["proposition"]), {"SUPPORTS": [], "REFUTES": []})[claim["stance"]].append(claim)
        contradictions = []
        for proposition, stances in grouped.items():
            if stances["SUPPORTS"] and stances["REFUTES"]:
                contradictions.append({"normalized_proposition": proposition,
                                       "supporting_refs": [{"source_digest": x["source_digest"], "line": x["line"]} for x in stances["SUPPORTS"]],
                                       "refuting_refs": [{"source_digest": x["source_digest"], "line": x["line"]} for x in stances["REFUTES"]],
                                       "method": "EXPLICIT_STRUCTURED_STANCE_ONLY"})
        report = {"engine": "DAR-Z Evidence Intelligence & Source Verification Engine",
                  "version": "1.9", "status": "INSPECTED" if sources else "NO_REGISTERED_EVIDENCE",
                  "sources": sources, "passages": passages, "structured_claims": claims,
                  "contradictions": contradictions,
                  "source_quality_fields": ["registered_media_type", "classification", "byte_size",
                                            "extraction_method", "content_digest"],
                  "limitations": ["Only UTF-8 plain text and JSON are extracted; other formats are reported unsupported.",
                                  "Contradictions are flagged only when sources explicitly encode CLAIM [SUPPORTS] or CLAIM [REFUTES] with the same normalized proposition.",
                                  "No semantic contradiction, truth, authority, or source credibility is inferred.",
                                  "PRIVATE_LOCAL content is returned only by this local CLI inspection; dashboard API exposes metadata only.",
                                  "No knowledge is automatically promoted."],
                  "safety": {"external_network_requests": 0, "automatic_knowledge_promotions": 0,
                             "automatic_memory_writes": 0}}
        report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("AGENT_EVIDENCE_INSPECTION", {
            "version": "1.9", "status": report["status"], "source_count": len(sources),
            "passage_count": len(passages), "structured_claim_count": len(claims),
            "contradiction_count": len(contradictions), "report_digest": report["digest"]})
        report["event_hash"] = event["event_hash"]
        return report

    @staticmethod
    def _metadata(item: dict[str, Any], extraction: str, line_count: int) -> dict[str, Any]:
        return {"digest": item["digest"], "original_name": item["original_name"],
                "media_type": item["media_type"], "byte_size": item["size_bytes"],
                "classification": item["classification"], "extraction_method": extraction,
                "line_count": line_count}
