from __future__ import annotations

import hashlib
import json
import re
import uuid
from typing import Any

from ..store import Registry, canonical, utc_now


_WORDS = re.compile(r"[a-z0-9][a-z0-9_-]{1,}", re.IGNORECASE)
_STOP = {"about", "after", "again", "also", "because", "been", "before", "being",
         "between", "could", "from", "have", "into", "just", "more", "most",
         "other", "should", "some", "such", "than", "that", "their", "there",
         "these", "they", "this", "those", "through", "under", "very", "what",
         "when", "where", "which", "while", "with", "would", "your"}


def _tokens(value: str) -> set[str]:
    return {word.lower() for word in _WORDS.findall(value) if word.lower() not in _STOP}


class MemoryStore:
    """Local SQLite memory with transparent lexical retrieval; not an evidence store."""
    def __init__(self, registry: Registry) -> None:
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with self.registry.connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS agent_memories (
                    memory_id TEXT PRIMARY KEY,
                    content TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)

    def remember(self, content: str, tags: list[str] | None = None,
                 classification: str = "PRIVATE_LOCAL") -> dict[str, Any]:
        if not isinstance(content, str) or not content.strip():
            raise ValueError("memory content must be non-empty text")
        if len(content) > 20000:
            raise ValueError("memory content exceeds 20000 characters")
        if classification not in {"PRIVATE_LOCAL", "PUBLIC_DEMO"}:
            raise ValueError("unsupported memory classification")
        clean_tags = sorted({tag.strip().lower() for tag in (tags or [])
                             if isinstance(tag, str) and tag.strip()})
        if len(clean_tags) > 30 or any(len(tag) > 80 for tag in clean_tags):
            raise ValueError("memory tags exceed supported limits")
        normalized = content.strip()
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        record = {"memory_id": str(uuid.uuid4()), "content": normalized,
                  "tags": clean_tags, "classification": classification,
                  "content_hash": digest, "created_at": utc_now()}
        with self.registry.connect() as db:
            db.execute("INSERT INTO agent_memories VALUES (?, ?, ?, ?, ?, ?)",
                       (record["memory_id"], record["content"], canonical(clean_tags),
                        classification, digest, record["created_at"]))
        self.registry.append_event("AGENT_MEMORY_STORED", {
            "memory_id": record["memory_id"], "content_hash": digest,
            "classification": classification, "tags": clean_tags})
        return record

    def retrieve(self, query: str, limit: int = 5,
                 classifications: set[str] | None = None) -> list[dict[str, Any]]:
        if not isinstance(query, str) or not query.strip():
            raise ValueError("retrieval query must be non-empty text")
        if not 1 <= limit <= 20:
            raise ValueError("limit must be between 1 and 20")
        allowed = classifications or {"PRIVATE_LOCAL", "PUBLIC_DEMO"}
        if not allowed.issubset({"PRIVATE_LOCAL", "PUBLIC_DEMO"}):
            raise ValueError("unsupported memory classification filter")
        query_terms = _tokens(query)
        if not query_terms:
            return []
        with self.registry.connect() as db:
            rows = db.execute(
                "SELECT memory_id, content, tags_json, classification, content_hash, created_at "
                "FROM agent_memories ORDER BY created_at DESC"
            ).fetchall()
        ranked = []
        for row in rows:
            if row["classification"] not in allowed:
                continue
            tags = json.loads(row["tags_json"])
            terms = _tokens(row["content"] + " " + " ".join(tags))
            overlap = query_terms & terms
            if not overlap:
                continue
            score = len(overlap) / (len(query_terms) ** 0.5 * max(1, len(terms)) ** 0.5)
            ranked.append({"memory_id": row["memory_id"], "content": row["content"],
                           "tags": tags, "classification": row["classification"],
                           "content_hash": row["content_hash"], "created_at": row["created_at"],
                           "score": round(score, 6)})
        ranked.sort(key=lambda item: (item["score"], item["created_at"]), reverse=True)
        return ranked[:limit]
