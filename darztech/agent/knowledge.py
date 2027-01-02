from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from ..store import Registry, canonical, utc_now
from .memory import MemoryStore


class KnowledgeEngine:
    """Evidence-gated local knowledge proposals; promotion requires independent completed runs."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with self.registry.connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS agent_knowledge (
                    knowledge_id TEXT PRIMARY KEY,
                    content TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    source_refs_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    reviewed_at TEXT,
                    review_note TEXT
                )
            """)

    def propose(self, content: str, source_refs: list[str],
                tags: list[str] | None = None) -> dict[str, Any]:
        if not isinstance(content, str) or not content.strip() or len(content) > 20000:
            raise ValueError("knowledge content must be non-empty and at most 20000 characters")
        if not isinstance(source_refs, list) or not 1 <= len(source_refs) <= 20:
            raise ValueError("provide between 1 and 20 source event hashes")
        refs = sorted(set(source_refs))
        if len(refs) != len(source_refs) or any(
                not isinstance(ref, str) or len(ref) != 64 or
                any(ch not in "0123456789abcdef" for ch in ref) for ref in refs):
            raise ValueError("source references must be unique SHA-256 event hashes")
        integrity = self.registry.verify()
        if integrity.get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before knowledge proposal")
        events = {item.get("event_hash"): item for item in self.registry.supervisor_events(limit=5000)}
        if any(ref not in events for ref in refs):
            raise ValueError("all source references must exist in the local event registry")
        normalized = content.strip()
        tags_clean = sorted({x.strip().lower() for x in (tags or []) if isinstance(x, str) and x.strip()})
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        record = {"knowledge_id": str(uuid.uuid4()), "content": normalized,
                  "tags": tags_clean, "source_refs": refs, "status": "PROPOSED",
                  "content_hash": digest, "created_at": utc_now()}
        with self.registry.connect() as db:
            db.execute("INSERT INTO agent_knowledge VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
                       (record["knowledge_id"], normalized, canonical(tags_clean),
                        canonical(refs), "PROPOSED", digest, record["created_at"]))
        event = self.registry.append_event("AGENT_KNOWLEDGE_PROPOSED", {
            "knowledge_id": record["knowledge_id"], "content_hash": digest,
            "source_refs": refs, "status": "PROPOSED"})
        record["event_hash"] = event["event_hash"]
        return record

    def review(self, knowledge_id: str, decision: str, reviewer: str,
               note: str) -> dict[str, Any]:
        if decision not in {"PROMOTE", "REJECT"}:
            raise ValueError("decision must be PROMOTE or REJECT")
        if not all(isinstance(x, str) and x.strip() for x in (knowledge_id, reviewer, note)):
            raise ValueError("knowledge_id, reviewer, and review note are required")
        integrity = self.registry.verify()
        if integrity.get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before knowledge review")
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM agent_knowledge WHERE knowledge_id=?",
                             (knowledge_id,)).fetchone()
        if row is None:
            raise ValueError("unknown knowledge proposal")
        if row["status"] != "PROPOSED":
            raise ValueError("only PROPOSED knowledge can be reviewed")
        refs = json.loads(row["source_refs_json"])
        events = {item.get("event_hash"): item for item in self.registry.supervisor_events(limit=5000)}
        if any(ref not in events for ref in refs):
            raise RuntimeError("knowledge source provenance is no longer verifiable")
        run_ids = set()
        for ref in refs:
            event = events[ref]
            if event.get("event_type") == "AGENT_RUN_RECEIPT":
                payload = event.get("payload", {})
                if payload.get("status") == "COMPLETED" and payload.get("run_id"):
                    run_ids.add(payload["run_id"])
        if decision == "PROMOTE" and len(run_ids) < 2:
            raise ValueError("promotion requires at least two distinct completed agent runs as provenance")
        status = "PROMOTED" if decision == "PROMOTE" else "REJECTED"
        reviewed_at = utc_now()
        with self.registry.connect() as db:
            db.execute("UPDATE agent_knowledge SET status=?, reviewed_at=?, review_note=? WHERE knowledge_id=?",
                       (status, reviewed_at, note.strip()[:2000], knowledge_id))
        memory = None
        if status == "PROMOTED":
            memory = MemoryStore(self.registry).remember(
                row["content"], json.loads(row["tags_json"]), "PRIVATE_LOCAL")
        event = self.registry.append_event("AGENT_KNOWLEDGE_REVIEWED", {
            "knowledge_id": knowledge_id, "status": status, "reviewer": reviewer.strip()[:120],
            "source_refs": refs, "independent_completed_run_count": len(run_ids),
            "memory_id": memory["memory_id"] if memory else None,
            "content_hash": row["content_hash"]})
        return {"knowledge_id": knowledge_id, "status": status,
                "independent_completed_run_count": len(run_ids),
                "memory_id": memory["memory_id"] if memory else None,
                "event_hash": event["event_hash"]}

    def list(self, limit: int = 50) -> list[dict[str, Any]]:
        if not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        with self.registry.connect() as db:
            rows = db.execute("SELECT knowledge_id, tags_json, source_refs_json, status, content_hash, created_at, reviewed_at, review_note FROM agent_knowledge ORDER BY created_at DESC LIMIT ?",
                              (limit,)).fetchall()
        return [{**dict(row), "tags": json.loads(row["tags_json"]),
                 "source_refs": json.loads(row["source_refs_json"])}
                for row in rows]
