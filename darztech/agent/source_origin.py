from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from ..store import Registry, canonical, utc_now


class SourceOriginEngine:
    """Record operator-declared source provenance without inferring independence."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with self.registry.connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS evidence_origins (
                    origin_record_id TEXT PRIMARY KEY,
                    evidence_digest TEXT NOT NULL,
                    origin_type TEXT NOT NULL,
                    origin_label TEXT NOT NULL,
                    source_family TEXT NOT NULL,
                    declared_by TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS idx_evidence_origins_digest ON evidence_origins(evidence_digest)")

    def record(self, digest: str, origin_type: str, origin_label: str,
               source_family: str, declared_by: str) -> dict[str, Any]:
        values = (digest, origin_type, origin_label, source_family, declared_by)
        if not all(isinstance(x, str) and x.strip() for x in values):
            raise ValueError("digest, origin type, origin label, source family, and declarant are required")
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("digest must be a lowercase SHA-256 hex string")
        bounds = ((origin_type, 80), (origin_label, 200), (source_family, 160), (declared_by, 120))
        if any(len(value.strip()) > maximum for value, maximum in bounds):
            raise ValueError("source-origin metadata exceeds a field length bound")
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before source-origin registration")
        with self.registry.connect() as db:
            if db.execute("SELECT 1 FROM evidence WHERE digest=?", (digest,)).fetchone() is None:
                raise ValueError("evidence digest is not registered")
            record = {
                "origin_record_id": str(uuid.uuid4()),
                "evidence_digest": digest,
                "origin_type": origin_type.strip().upper(),
                "origin_label": origin_label.strip(),
                "source_family": source_family.strip(),
                "declared_by": declared_by.strip(),
                "recorded_at": utc_now()
            }
            db.execute("INSERT INTO evidence_origins VALUES (?, ?, ?, ?, ?, ?, ?)",
                       tuple(record.values()))
        event = self.registry.append_event("EVIDENCE_ORIGIN_DECLARED", {
            "version": "2.2", **record
        })
        record["event_hash"] = event["event_hash"]
        return record

    def assess(self) -> dict[str, Any]:
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before source-origin assessment")
        with self.registry.connect() as db:
            evidence = db.execute("SELECT digest, original_name FROM evidence ORDER BY digest").fetchall()
            origins = db.execute(
                "SELECT origin_record_id, evidence_digest, origin_type, origin_label, source_family, declared_by, recorded_at "
                "FROM evidence_origins ORDER BY recorded_at, origin_record_id").fetchall()
            registration_events = db.execute("SELECT payload_json FROM events WHERE event_type='EVIDENCE_REGISTERED'").fetchall()
            origin_events = db.execute("SELECT payload_json FROM events WHERE event_type='EVIDENCE_ORIGIN_DECLARED'").fetchall()
        event_origins = {}
        for event_row in origin_events:
            payload = json.loads(event_row["payload_json"])
            event_origins[payload["origin_record_id"]] = payload
        by_digest: dict[str, list[dict[str, Any]]] = {}
        for row in origins:
            item = dict(row)
            event = event_origins.get(item["origin_record_id"])
            fields = ("origin_record_id", "evidence_digest", "origin_type", "origin_label",
                      "source_family", "declared_by", "recorded_at")
            if event is None or any(event.get(key) != item.get(key) for key in fields):
                raise RuntimeError("source-origin metadata does not match its hash-linked declaration event")
            by_digest.setdefault(item["evidence_digest"], []).append(item)
        if len(event_origins) != len(origins):
            raise RuntimeError("source-origin event and metadata record counts do not match")

        duplicate_groups: dict[str, list[str]] = {}
        for event_row in registration_events:
            payload = json.loads(event_row["payload_json"])
            duplicate_groups.setdefault(payload["digest"], []).append(payload.get("original_name", "unknown"))
        source_records = []
        for row in evidence:
            declarations = by_digest.get(row["digest"], [])
            families = sorted({x["source_family"].casefold() for x in declarations})
            source_records.append({
                "evidence_digest": row["digest"],
                "origin_declaration_count": len(declarations),
                "declared_source_families": families,
                "origin_metadata_status": "DECLARED" if declarations else "UNDECLARED",
                "independence_assessment": "NOT_ESTABLISHED",
                "origin_refs": [{"origin_record_id": x["origin_record_id"],
                                 "origin_type": x["origin_type"], "origin_label": x["origin_label"],
                                 "source_family": x["source_family"], "declared_by": x["declared_by"],
                                 "recorded_at": x["recorded_at"]} for x in declarations]
            })
        report: dict[str, Any] = {
            "engine": "DAR-Z Source Origin & Independence Intelligence",
            "version": "2.2", "status": "ASSESSED",
            "registered_evidence_count": len(evidence),
            "origin_declaration_count": len(origins),
            "declared_source_family_count": len({x["source_family"].casefold() for x in origins}),
            "undeclared_evidence_count": sum(1 for x in source_records if x["origin_metadata_status"] == "UNDECLARED"),
            "duplicate_content_groups": [{"content_digest": digest, "registered_names": names,
                                          "duplicate_type": "EXACT_CONTENT_IDENTITY"}
                                         for digest, names in sorted(duplicate_groups.items()) if len(names) > 1],
            "sources": source_records,
            "limitations": [
                "SHA-256 equality identifies exact byte-for-byte duplicate content; near-duplicate detection is not performed.",
                "Source family and origin labels are operator declarations, not independently authenticated facts.",
                "Different declared source families do not prove source independence.",
                "No origin is inferred from filenames, URLs, content, or model judgment.",
                "No external network requests or automatic knowledge promotions occur."
            ],
            "safety": {"external_network_requests": 0, "automatic_promotions": 0, "automatic_memory_writes": 0}
        }
        report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("AGENT_SOURCE_ORIGIN_ASSESSED", {
            "version": "2.2", "registered_evidence_count": len(evidence),
            "origin_declaration_count": len(origins),
            "undeclared_evidence_count": report["undeclared_evidence_count"],
            "report_digest": report["digest"]
        })
        report["event_hash"] = event["event_hash"]
        return report
