from __future__ import annotations

import hashlib
from typing import Any

from ..store import Registry, canonical
from .evidence_intelligence import _normal


class ClaimGraphEngine:
    """Build a deterministic proposition-to-source graph from recorded claims."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)

    def assess(self, limit: int = 500) -> dict[str, Any]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before claim graph assessment")
        with self.registry.connect() as db:
            rows = db.execute(
                "SELECT claim_id, proposition, stance, source_digest, source_line, passage_digest, status, reviewed_at, reviewer "
                "FROM agent_claims ORDER BY created_at, claim_id LIMIT ?", (limit,)
            ).fetchall()
        groups: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            item = dict(row)
            key = _normal(item["proposition"])
            if not key:
                continue
            groups.setdefault(key, []).append(item)

        nodes = []
        for key, items in sorted(groups.items()):
            supports = [x for x in items if x["stance"] == "SUPPORTS"]
            refutes = [x for x in items if x["stance"] == "REFUTES"]
            support_sources = sorted({x["source_digest"] for x in supports})
            refute_sources = sorted({x["source_digest"] for x in refutes})
            all_sources = sorted({x["source_digest"] for x in items})
            if supports and refutes:
                status = "CONTESTED"
            elif len(support_sources) > 1:
                status = "MULTI_FILE_SUPPORT"
            elif len(refute_sources) > 1:
                status = "MULTI_FILE_REFUTATION"
            elif supports:
                status = "SINGLE_FILE_SUPPORT"
            elif refutes:
                status = "SINGLE_FILE_REFUTATION"
            else:
                status = "NO_EVIDENCE"
            nodes.append({
                "normalized_proposition": key,
                "proposition": items[0]["proposition"],
                "assessment": status,
                "source_file_count": len(all_sources),
                "supporting_file_count": len(support_sources),
                "refuting_file_count": len(refute_sources),
                "source_refs": [{
                    "claim_id": x["claim_id"], "stance": x["stance"],
                    "source_digest": x["source_digest"], "source_line": x["source_line"],
                    "passage_digest": x["passage_digest"], "review_status": x["status"],
                    "reviewed_at": x["reviewed_at"], "reviewer": x["reviewer"]
                } for x in items]
            })
        counts: dict[str, int] = {}
        for node in nodes:
            counts[node["assessment"]] = counts.get(node["assessment"], 0) + 1
        report: dict[str, Any] = {
            "engine": "DAR-Z Evidence-Corroborated Knowledge Graph",
            "version": "2.1",
            "status": "ASSESSED",
            "proposition_count": len(nodes),
            "claim_count": len(rows),
            "assessment_counts": counts,
            "nodes": nodes,
            "source_independence": "NOT_ESTABLISHED",
            "limitations": [
                "Distinct content digests identify distinct registered files, not independent origins or independent evidence.",
                "Matching propositions use deterministic lexical normalization; semantic equivalence is not inferred.",
                "Source stances are statements in sources, not proof of real-world truth.",
                "SOURCE_STATEMENT_VERIFIED records human confirmation of source-text fidelity only.",
                "This graph does not automatically promote claims to knowledge or memory."
            ],
            "safety": {"external_network_requests": 0, "automatic_promotions": 0, "automatic_memory_writes": 0}
        }
        report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        event = self.registry.append_event("AGENT_CLAIM_GRAPH_ASSESSED", {
            "version": "2.1", "status": report["status"],
            "proposition_count": len(nodes), "claim_count": len(rows),
            "assessment_counts": counts, "source_independence": "NOT_ESTABLISHED",
            "report_digest": report["digest"]
        })
        report["event_hash"] = event["event_hash"]
        return report
