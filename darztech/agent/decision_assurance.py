from __future__ import annotations

import hashlib
import re
from typing import Any

from ..store import Registry, canonical
from .evidence_intelligence import EvidenceIntelligenceEngine

_TOKEN = re.compile(r"[a-z0-9][a-z0-9_-]{1,}", re.I)
_STOP = {"about", "after", "again", "also", "and", "are", "been", "before", "being",
         "but", "can", "could", "did", "does", "for", "from", "has", "have", "how",
         "into", "its", "may", "might", "not", "our", "should", "that", "the",
         "their", "there", "these", "this", "those", "was", "were", "what", "when",
         "where", "which", "who", "will", "with", "would", "you", "your"}


def _terms(value: str) -> set[str]:
    return {x.lower() for x in _TOKEN.findall(value) if x.lower() not in _STOP}


class DecisionAssuranceEngine:
    """Assess evidence readiness for a human decision; never decide or execute."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        from .claim_intelligence import ClaimIntelligenceEngine
        from .knowledge import KnowledgeEngine
        from .source_origin import SourceOriginEngine
        ClaimIntelligenceEngine(registry)
        KnowledgeEngine(registry)
        SourceOriginEngine(registry)

    def assess(self, decision_question: str, required_topics: list[str] | None = None,
               limit: int = 100) -> dict[str, Any]:
        if not isinstance(decision_question, str) or not decision_question.strip() or len(decision_question) > 2000:
            raise ValueError("decision question must be non-empty and at most 2000 characters")
        if required_topics is None:
            required_topics = []
        if not isinstance(required_topics, list) or len(required_topics) > 20:
            raise ValueError("required_topics must be a list of at most 20 topics")
        if any(not isinstance(x, str) or not x.strip() or len(x) > 200 for x in required_topics):
            raise ValueError("each required topic must be non-empty and at most 200 characters")
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before decision assurance")
        evidence_report = EvidenceIntelligenceEngine(self.registry).inspect(limit=limit)
        if evidence_report.get("status") == "HOLD":
            raise RuntimeError("evidence inspection did not pass")
        query_terms = _terms(decision_question)
        topics = [{"topic": x.strip(), "terms": sorted(_terms(x))} for x in required_topics]
        if any(not x["terms"] for x in topics):
            raise ValueError("required topics must contain searchable terms")
        with self.registry.connect() as db:
            evidence = db.execute("SELECT digest, original_name, classification FROM evidence").fetchall()
            claims = db.execute(
                "SELECT claim_id, proposition, stance, source_digest, source_line, status FROM agent_claims"
            ).fetchall()
            origins = db.execute("SELECT evidence_digest, source_family FROM evidence_origins").fetchall()
        origin_digests = {x["evidence_digest"] for x in origins}
        evidence_by_digest = {x["digest"]: dict(x) for x in evidence}
        passages = evidence_report.get("passages", [])
        relevant_passages = []
        for passage in passages:
            source = evidence_by_digest.get(passage["source_digest"])
            if source is None:
                continue
            body = passage.get("text", "")
            overlap = query_terms & _terms(body)
            if overlap:
                relevant_passages.append({
                    "source_digest": passage["source_digest"],
                    "source_name": source["original_name"],
                    "classification": source["classification"],
                    "line_start": passage.get("line_start"),
                    "line_end": passage.get("line_end"),
                    "passage_digest": passage.get("passage_digest"),
                    "matched_terms": sorted(overlap),
                    "match_ratio": round(len(overlap) / max(1, len(query_terms)), 4)
                })
        relevant_passages.sort(key=lambda x: (x["match_ratio"], x["source_digest"]), reverse=True)
        topic_results = []
        for topic in topics:
            terms = set(topic["terms"])
            matches = []
            for passage in passages:
                overlap = terms & _terms(passage.get("text", ""))
                if overlap:
                    matches.append({
                        "source_digest": passage["source_digest"],
                        "line_start": passage.get("line_start"),
                        "passage_digest": passage.get("passage_digest"),
                        "matched_terms": sorted(overlap)
                    })
            topic_results.append({"topic": topic["topic"], "status": "MATCH_FOUND" if matches else "GAP",
                                  "matches": matches[:20]})
        claims_by_prop: dict[str, set[str]] = {}
        unresolved = []
        for row in claims:
            key = " ".join(row["proposition"].casefold().split())
            claims_by_prop.setdefault(key, set()).add(row["stance"])
            if row["status"] == "PROPOSED":
                unresolved.append({"claim_id": row["claim_id"], "proposition": row["proposition"],
                                   "stance": row["stance"], "source_digest": row["source_digest"]})
        contested = sorted(key for key, stances in claims_by_prop.items()
                           if "SUPPORTS" in stances and "REFUTES" in stances)
        gaps = [x["topic"] for x in topic_results if x["status"] == "GAP"]
        flags = []
        if not relevant_passages:
            flags.append("NO_RELEVANT_REGISTERED_PASSAGES")
        if gaps:
            flags.append("REQUIRED_EVIDENCE_TOPICS_UNMATCHED")
        if unresolved:
            flags.append("UNREVIEWED_SOURCE_CLAIMS_PRESENT")
        if contested:
            flags.append("CONTESTED_SOURCE_PROPOSITIONS_PRESENT")
        if any(x["source_digest"] not in origin_digests for x in relevant_passages):
            flags.append("RELEVANT_SOURCE_ORIGIN_UNDECLARED")
        if not flags:
            status = "READY_FOR_HUMAN_REVIEW"
        elif "NO_RELEVANT_REGISTERED_PASSAGES" in flags or gaps:
            status = "EVIDENCE_GAPS"
        else:
            status = "HOLD"
        report: dict[str, Any] = {
            "engine": "DAR-Z Institutional Intelligence & Decision Assurance",
            "version": "2.4",
            "status": status,
            "decision_question": decision_question.strip(),
            "required_topics": topic_results,
            "relevant_passages": relevant_passages[:50],
            "claim_review": {
                "recorded_claim_count": len(claims),
                "unreviewed_claim_count": len(unresolved),
                "unreviewed_claims": unresolved[:50],
                "contested_proposition_count": len(contested),
                "contested_propositions": contested[:50]
            },
            "provenance": {
                "relevant_source_count": len({x["source_digest"] for x in relevant_passages}),
                "relevant_sources_with_origin_declaration": len({x["source_digest"] for x in relevant_passages
                                                                  if x["source_digest"] in origin_digests}),
                "source_independence": "NOT_ESTABLISHED"
            },
            "flags": flags,
            "decision_authority": "HUMAN_ONLY",
            "limitations": [
                "Keyword overlap is a discovery signal, not semantic relevance or evidence sufficiency.",
                "Topic matches do not establish that a topic is adequately addressed.",
                "Origin declarations are operator-provided and not independently authenticated.",
                "Claim stances and source-text verification do not establish real-world truth.",
                "No source independence, legal compliance, policy correctness, or decision outcome is inferred.",
                "This assessment does not approve, reject, or execute the decision."
            ],
            "safety": {"automatic_decisions": 0, "external_network_requests": 0,
                       "automatic_knowledge_promotions": 0, "automatic_memory_writes": 0}
        }
        report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("AGENT_DECISION_ASSURANCE_ASSESSED", {
            "version": "2.4", "status": status,
            "decision_question_digest": hashlib.sha256(decision_question.strip().encode("utf-8")).hexdigest(),
            "required_topic_count": len(topics),
            "relevant_passage_count": len(relevant_passages),
            "flag_count": len(flags), "flags": flags, "report_digest": report["digest"]
        })
        report["event_hash"] = event["event_hash"]
        return report
