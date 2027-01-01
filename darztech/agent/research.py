from __future__ import annotations

import hashlib
import re
from typing import Any

from ..store import Registry, canonical
from .knowledge import KnowledgeEngine
from .memory import MemoryStore

_TOKEN = re.compile(r"[a-z0-9][a-z0-9_-]{1,}", re.I)
_STOP = {"about", "after", "again", "also", "been", "before", "being", "could",
         "from", "have", "into", "just", "more", "most", "other", "should",
         "some", "such", "than", "that", "their", "there", "these", "they",
         "this", "those", "through", "under", "very", "what", "when", "where",
         "which", "while", "with", "would", "your"}


def _terms(value: str) -> set[str]:
    return {x.lower() for x in _TOKEN.findall(value) if x.lower() not in _STOP}


class ResearchDiscoveryEngine:
    """Search only local records and report evidence gaps without inventing answers."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        self.memory = MemoryStore(registry)
        self.knowledge = KnowledgeEngine(registry)

    def discover(self, question: str, limit: int = 10) -> dict[str, Any]:
        if not isinstance(question, str) or not question.strip() or len(question) > 2000:
            raise ValueError("research question must be non-empty and at most 2000 characters")
        if not 1 <= limit <= 25:
            raise ValueError("limit must be between 1 and 25")
        integrity = self.registry.verify()
        if integrity.get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before local discovery")
        query_terms = _terms(question)
        if not query_terms:
            raise ValueError("research question must contain searchable terms")
        matches = []
        events = self.registry.supervisor_events(limit=5000)
        for event in events:
            searchable = event.get("event_type", "") + " " + canonical(event.get("payload", {}))
            overlap = query_terms & _terms(searchable)
            if overlap:
                matches.append({"source_type": "REGISTRY_EVENT",
                                "event_type": event.get("event_type"),
                                "event_hash": event.get("event_hash"),
                                "sequence": event.get("seq"),
                                "matched_terms": sorted(overlap),
                                "match_ratio": round(len(overlap) / len(query_terms), 4)})
        for item in self.memory.retrieve(question, limit=limit):
            matches.append({"source_type": "LOCAL_MEMORY",
                            "memory_id": item["memory_id"],
                            "content_hash": item["content_hash"],
                            "classification": item["classification"],
                            "matched_terms": sorted(query_terms & _terms(item["content"] + " " + " ".join(item["tags"]))),
                            "match_ratio": item["score"]})
        for item in self.knowledge.list(limit=200):
            if item["status"] != "PROMOTED":
                continue
            with self.registry.connect() as db:
                row = db.execute("SELECT content FROM agent_knowledge WHERE knowledge_id=?",
                                 (item["knowledge_id"],)).fetchone()
            if row:
                overlap = query_terms & _terms(row["content"] + " " + " ".join(item["tags"]))
                if overlap:
                    matches.append({"source_type": "PROMOTED_KNOWLEDGE",
                                    "knowledge_id": item["knowledge_id"],
                                    "content_hash": item["content_hash"],
                                    "source_refs": item["source_refs"],
                                    "matched_terms": sorted(overlap),
                                    "match_ratio": round(len(overlap) / len(query_terms), 4)})
        matches.sort(key=lambda x: (x["match_ratio"], x.get("sequence", 0)), reverse=True)
        matches = matches[:limit]
        if matches:
            status = "LOCAL_RECORDS_FOUND"
            gap = "Local records contain keyword matches, but their content must be inspected before answering the question."
            followup = "Inspect the referenced source records and assess whether they directly answer the question."
        else:
            status = "NO_LOCAL_EVIDENCE_FOUND"
            gap = "No matching local registry, memory, or promoted-knowledge records were found."
            followup = "Acquire relevant primary-source evidence before making a factual conclusion."
        report = {"engine": "DAR-Z Autonomous Research & Discovery Intelligence",
                  "version": "1.8", "question": question.strip(), "status": status,
                  "local_records_examined": len(events),
                  "matches_returned": len(matches), "matches": matches,
                  "evidence_gap": gap,
                  "next_research_question": followup,
                  "limitations": [
                      "Search is local-only and lexical; it does not browse the internet.",
                      "A keyword match is not proof that a record answers the question.",
                      "No factual conclusion is generated from metadata-only event matches.",
                      "No knowledge is automatically promoted or written to memory."
                  ],
                  "safety": {"external_network_requests": 0,
                             "automatic_memory_writes": 0,
                             "automatic_knowledge_promotions": 0}}
        report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("AGENT_RESEARCH_DISCOVERY", {
            "version": report["version"], "status": status,
            "question_digest": hashlib.sha256(question.strip().encode("utf-8")).hexdigest(),
            "local_records_examined": report["local_records_examined"],
            "matches_returned": report["matches_returned"],
            "match_refs": [x.get("event_hash") for x in matches if x.get("event_hash")],
            "digest": report["digest"], "safety": report["safety"]})
        report["event_hash"] = event["event_hash"]
        return report
