from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Any

from ..store import canonical

_HASH = re.compile(r"^[0-9a-f]{64}$")


def assess_consensus(registry: Any, findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Assess explicitly structured claims against independently recorded run evidence."""
    if not isinstance(findings, list) or not 1 <= len(findings) <= 100:
        raise ValueError("provide between 1 and 100 structured findings")
    events = registry.supervisor_events(limit=5000)
    event_by_hash = {item.get("event_hash"): item for item in events if item.get("event_hash")}
    normalized = []
    seen_pairs: set[tuple[str, str]] = set()
    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("each finding must be an object")
        agent_id, run_id = item.get("agent_id"), item.get("run_id")
        role, status = item.get("role"), item.get("status")
        proposition, stance = item.get("proposition"), item.get("stance")
        refs = item.get("evidence_refs")
        if not all(isinstance(v, str) and v.strip() for v in
                   (agent_id, run_id, role, proposition)):
            raise ValueError("agent_id, run_id, role, and proposition are required")
        if status != "COMPLETED" or role not in {"researcher", "analyst", "verifier", "synthesizer"}:
            raise ValueError("finding must come from a completed allow-listed agent role")
        if stance not in {"SUPPORTS", "REFUTES"}:
            raise ValueError("stance must be SUPPORTS or REFUTES")
        if not isinstance(refs, list) or not refs or any(
                not isinstance(ref, str) or not _HASH.fullmatch(ref) for ref in refs):
            raise ValueError("each finding requires one or more SHA-256 evidence event hashes")
        pair = (agent_id, proposition.strip().casefold())
        if pair in seen_pairs:
            raise ValueError("an agent may submit only one stance per proposition")
        seen_pairs.add(pair)
        run_events = [event_by_hash.get(item.get("run_event_hash"))]
        run_event = run_events[0]
        if not run_event or run_event.get("event_type") != "AGENT_RUN_RECEIPT":
            raise ValueError("run_event_hash must identify a recorded agent run receipt")
        payload = run_event.get("payload", {})
        if payload.get("run_id") != run_id or payload.get("status") != "COMPLETED":
            raise ValueError("run receipt does not match completed finding")
        if any(ref not in event_by_hash for ref in refs):
            raise ValueError("one or more evidence references are absent from the verified registry")
        normalized.append({"agent_id": agent_id, "run_id": run_id, "role": role,
                           "run_event_hash": item["run_event_hash"],
                           "proposition": proposition.strip(), "stance": stance,
                           "evidence_refs": sorted(set(refs))})
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    labels: dict[str, str] = {}
    for item in normalized:
        key = " ".join(item["proposition"].casefold().split())
        groups[key].append(item)
        labels.setdefault(key, item["proposition"])
    claims = []
    for key, group in groups.items():
        supporters = sorted({x["agent_id"] for x in group if x["stance"] == "SUPPORTS"})
        refuters = sorted({x["agent_id"] for x in group if x["stance"] == "REFUTES"})
        refs = sorted({ref for x in group for ref in x["evidence_refs"]})
        if supporters and refuters:
            outcome, confidence = "CONTESTED", "DISAGREEMENT_DETECTED"
        elif len(supporters) >= 2:
            outcome, confidence = "CORROBORATED", "MULTI_AGENT_CORROBORATION"
        elif len(refuters) >= 2:
            outcome, confidence = "REFUTED_BY_MULTIPLE_AGENTS", "MULTI_AGENT_CORROBORATION"
        else:
            outcome, confidence = "INSUFFICIENT_INDEPENDENT_SUPPORT", "SINGLE_AGENT_OR_INSUFFICIENT"
        claims.append({"proposition": labels[key], "outcome": outcome,
                       "confidence_label": confidence,
                       "supporting_agents": supporters, "refuting_agents": refuters,
                       "independent_agent_count": len(set(supporters) | set(refuters)),
                       "evidence_reference_count": len(refs),
                       "evidence_refs": refs})
    integrity = registry.verify()
    if integrity.get("overall") != "PASS":
        raise RuntimeError("registry integrity must PASS before consensus assessment")
    report = {"engine": "DAR-Z Multi-Agent Evidence & Consensus Intelligence",
              "version": "1.6", "status": "REVIEW_REQUIRED" if any(
                  x["outcome"] in {"CONTESTED", "INSUFFICIENT_INDEPENDENT_SUPPORT"}
                  for x in claims) else "CORROBORATION_RECORDED",
              "method": "EXACT_PROPOSITION_AND_EXPLICIT_STANCE_AGGREGATION",
              "findings_received": len(normalized), "claims_assessed": claims,
              "limitations": [
                  "Agent agreement is corroboration, not proof.",
                  "Proposition matching is exact after case and whitespace normalization; semantic equivalence is not inferred.",
                  "Evidence event hashes establish registry references, not source truth or evidentiary quality.",
                  "Confidence labels are categorical and are not probabilities."
              ],
              "safety": {"external_sources_accessed": 0, "automatic_claim_changes": 0,
                         "unsupported_claims_promoted": 0}}
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    event = registry.append_event("AGENT_CONSENSUS_ASSESSMENT", {
        "version": report["version"], "status": report["status"],
        "findings_received": report["findings_received"],
        "claims_assessed": claims, "digest": report["digest"],
        "method": report["method"], "safety": report["safety"]})
    report["event_hash"] = event["event_hash"]
    return report
