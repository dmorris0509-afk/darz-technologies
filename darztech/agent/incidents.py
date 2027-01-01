from __future__ import annotations

import hashlib
from collections import Counter
from typing import Any

from ..store import canonical


_RELEVANT = {
    "AGENT_FAILURE", "AGENT_SUPERVISOR_REPORT",
    "AGENT_RECOVERY_PLAN", "AGENT_ASSURANCE_CYCLE",
}


def build_incident_report(events: list[dict[str, Any]],
                          registry_integrity: dict[str, Any]) -> dict[str, Any]:
    """Correlate recorded assurance signals without inferring causality or changing state."""
    ordered = sorted(events, key=lambda item: int(item.get("seq", 0)))
    if registry_integrity.get("overall") != "PASS":
        report = {
            "engine": "DAR-Z Autonomous Evidence & Incident Intelligence",
            "version": "0.7", "status": "HOLD", "mode": "OBSERVATION_ONLY",
            "events_inspected": len(ordered), "incidents": [],
            "safety": {"mutations_performed": 0, "repairs_performed": 0,
                       "protected_actions_replayed": 0},
            "limitations": ["Registry integrity did not pass; event evidence is not trusted."],
        }
        report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        return report

    relevant = [event for event in ordered if event.get("event_type") in _RELEVANT]
    failures: dict[str, list[dict[str, Any]]] = {}
    signals: dict[str, list[dict[str, Any]]] = {}

    def add(bucket: dict[str, list[dict[str, Any]]], key: str, event: dict[str, Any],
            signal: str) -> None:
        bucket.setdefault(key, []).append({
            "seq": event.get("seq"), "event_hash": event.get("event_hash"),
            "occurred_at": event.get("occurred_at"), "signal": signal,
        })

    for event in relevant:
        kind, payload = event.get("event_type"), event.get("payload") or {}
        if kind == "AGENT_FAILURE":
            category = payload.get("category")
            key = str(category) if category else "MISSING_CATEGORY"
            add(failures, key, event, "RECORDED_FAILURE")
            add(signals, key, event, "FAILURE")
        elif kind == "AGENT_SUPERVISOR_REPORT":
            # Historical supervisor payloads store counts and alert totals, not alert details.
            metrics = payload.get("metrics") or {}
            if int(metrics.get("failed_evaluations", 0) or 0):
                add(signals, "FAILED_EVALUATIONS", event, "SUPERVISOR_WARNING")
            if int(metrics.get("non_completed_runs", 0) or 0):
                add(signals, "NON_COMPLETED_RUNS", event, "SUPERVISOR_WARNING")
            if int(payload.get("hold_alerts", 0) or 0):
                add(signals, "SUPERVISOR_HOLD_ALERTS", event, "SUPERVISOR_HOLD")
            if int(payload.get("warning_alerts", 0) or 0):
                add(signals, "SUPERVISOR_WARNINGS", event, "SUPERVISOR_WARNING")
        elif kind == "AGENT_RECOVERY_PLAN":
            for action in payload.get("actions", []) or []:
                category = str(action.get("category") or "MISSING_CATEGORY")
                if category not in {"NO_RECORDED_FAILURES"}:
                    add(signals, category, event, "RECOVERY_PLAN_SIGNAL")
        elif kind == "AGENT_ASSURANCE_CYCLE":
            if payload.get("status") in {"WARN", "HOLD", "FAIL"}:
                add(signals, "ASSURANCE_" + str(payload.get("status")), event,
                    "ASSURANCE_CYCLE_" + str(payload.get("status")))

    incidents = []
    keys = sorted(set(failures) | set(signals))
    for key in keys:
        evidence_by_seq = {}
        for item in failures.get(key, []) + signals.get(key, []):
            evidence_by_seq.setdefault(item.get("seq"), item)
        evidence = sorted(evidence_by_seq.values(),
                          key=lambda item: int(item.get("seq") or 0))
        failure_count = len(failures.get(key, []))
        signal_count = len(signals.get(key, []))
        incidents.append({
            "category": key,
            "severity": "WARN" if failure_count >= 2 or signal_count >= 2 else "INFO",
            "recorded_failure_count": failure_count,
            "correlated_signal_count": signal_count,
            "first_observed_at": evidence[0].get("occurred_at"),
            "last_observed_at": evidence[-1].get("occurred_at"),
            "source_event_sequences": [item.get("seq") for item in evidence],
            "source_event_hashes": [item.get("event_hash") for item in evidence
                                    if item.get("event_hash")],
            "evidence": evidence,
            "interpretation": "Temporal/category correlation only; this does not establish causation.",
        })

    report = {
        "engine": "DAR-Z Autonomous Evidence & Incident Intelligence",
        "version": "0.7",
        "status": "WARN" if any(item["severity"] == "WARN" for item in incidents) else "PASS",
        "mode": "OBSERVATION_ONLY",
        "events_inspected": len(ordered),
        "relevant_events_inspected": len(relevant),
        "incident_count": len(incidents),
        "incidents": incidents,
        "safety": {"mutations_performed": 0, "repairs_performed": 0,
                   "protected_actions_replayed": 0},
        "limitations": [
            "Correlation does not establish causation.",
            "Only persisted event metadata is analyzed; missing evidence is not inferred.",
            "This report does not measure semantic quality, factuality, or broad intelligence.",
        ],
    }
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    return report


def incidents_and_record(registry: Any, limit: int = 5000) -> dict[str, Any]:
    if not 1 <= int(limit) <= 5000:
        raise ValueError("limit must be between 1 and 5000")
    integrity = registry.verify()
    report = build_incident_report(registry.supervisor_events(limit=limit), integrity)
    if integrity.get("overall") == "PASS":
        event = registry.append_event("AGENT_INCIDENT_REPORT", {
            "version": report["version"], "status": report["status"],
            "mode": report["mode"], "digest": report["digest"],
            "incident_count": report["incident_count"],
            "events_inspected": report["events_inspected"],
            "safety": report["safety"],
        })
        report["event_hash"] = event["event_hash"]
    return report
