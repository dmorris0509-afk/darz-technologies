from __future__ import annotations

import hashlib
from typing import Any

from ..store import canonical


def _observations(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    observations = []
    for event in sorted(events, key=lambda item: int(item.get("seq", 0))):
        kind = event.get("event_type")
        payload = event.get("payload") or {}
        categories = []
        if kind == "AGENT_FAILURE":
            categories.append(str(payload.get("category") or "MISSING_CATEGORY"))
        elif kind == "AGENT_SUPERVISOR_REPORT":
            metrics = payload.get("metrics") or {}
            if int(metrics.get("failed_evaluations", 0) or 0):
                categories.append("FAILED_EVALUATIONS")
            if int(metrics.get("non_completed_runs", 0) or 0):
                categories.append("NON_COMPLETED_RUNS")
            if int(payload.get("hold_alerts", 0) or 0):
                categories.append("SUPERVISOR_HOLD_ALERTS")
            if int(payload.get("warning_alerts", 0) or 0):
                categories.append("SUPERVISOR_WARNINGS")
        elif kind == "AGENT_ASSURANCE_CYCLE" and payload.get("status") in {"WARN", "HOLD", "FAIL"}:
            categories.append("ASSURANCE_" + str(payload["status"]))
        for category in sorted(set(categories)):
            observations.append({
                "category": category, "seq": event.get("seq"),
                "event_hash": event.get("event_hash"),
                "occurred_at": event.get("occurred_at"),
            })
    return observations


def build_reliability_report(events: list[dict[str, Any]],
                             registry_integrity: dict[str, Any]) -> dict[str, Any]:
    """Produce evidence-bounded trend indicators, not probabilistic predictions."""
    ordered = sorted(events, key=lambda item: int(item.get("seq", 0)))
    base = {
        "engine": "DAR-Z Predictive Reliability Intelligence",
        "version": "0.8",
        "mode": "OBSERVATION_ONLY",
        "events_inspected": len(ordered),
        "safety": {"mutations_performed": 0, "repairs_performed": 0,
                   "protected_actions_replayed": 0, "routing_changes": 0},
    }
    if registry_integrity.get("overall") != "PASS":
        report = {**base, "status": "HOLD", "assessment": "UNTRUSTED_EVIDENCE",
                  "minimum_data_met": False, "observations": [],
                  "indicators": [], "limitations": [
                      "Registry integrity did not pass; no reliability assessment is made."]}
        report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        return report

    observations = _observations(ordered)
    # Compare equal halves of the ordered event history. Sequence position is used,
    # not wall-clock duration, because historical timestamps may be sparse.
    midpoint = len(ordered) // 2
    early_end = ordered[midpoint - 1]["seq"] if midpoint else None
    late_start = ordered[midpoint]["seq"] if midpoint < len(ordered) else None
    categories = sorted({item["category"] for item in observations})
    indicators = []
    for category in categories:
        early = [item for item in observations
                 if midpoint and int(item["seq"]) <= int(early_end)
                 and item["category"] == category]
        late = [item for item in observations
                if late_start is not None and int(item["seq"]) >= int(late_start)
                and item["category"] == category]
        if len(early) + len(late) < 2:
            trend = "INSUFFICIENT_OBSERVATIONS"
        elif len(late) > len(early):
            trend = "INCREASING_SIGNAL"
        elif len(late) < len(early):
            trend = "DECREASING_SIGNAL"
        else:
            trend = "NO_CHANGE"
        indicators.append({
            "category": category, "trend": trend,
            "early_period_signal_count": len(early),
            "late_period_signal_count": len(late),
            "total_signal_count": len(early) + len(late),
            "source_event_sequences": [item["seq"] for item in observations
                                       if item["category"] == category],
            "source_event_hashes": [item["event_hash"] for item in observations
                                    if item["category"] == category and item["event_hash"]],
            "interpretation": "Observed historical signal direction; not a probability or forecast of failure.",
        })

    enough = len(observations) >= 4 and len(ordered) >= 8
    increasing = [item for item in indicators if item["trend"] == "INCREASING_SIGNAL"]
    if not enough:
        assessment, status = "INSUFFICIENT_DATA", "INFO"
    elif increasing:
        assessment, status = "ELEVATED_OBSERVED_SIGNAL", "WARN"
    else:
        assessment, status = "NO_INCREASING_SIGNAL_DETECTED", "PASS"
    report = {
        **base, "status": status, "assessment": assessment,
        "minimum_data_met": enough,
        "comparison": {
            "method": "EARLY_HALF_VS_LATE_HALF_BY_EVENT_SEQUENCE",
            "early_period_through_seq": early_end,
            "late_period_from_seq": late_start,
            "observation_count": len(observations),
        },
        "indicators": indicators,
        "observations": observations,
        "limitations": [
            "This is a deterministic trend screen, not machine learning or a probabilistic forecast.",
            "Event sequence halves are not equal time windows; no rate-per-hour inference is made.",
            "A missing event is not evidence that a failure did not occur.",
            "Correlation and trend do not establish cause or predict an individual failure.",
            "No semantic quality, factuality, or broad intelligence is measured.",
        ],
    }
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    return report


def reliability_and_record(registry: Any, limit: int = 5000) -> dict[str, Any]:
    if not 1 <= int(limit) <= 5000:
        raise ValueError("limit must be between 1 and 5000")
    integrity = registry.verify()
    report = build_reliability_report(registry.supervisor_events(limit=limit), integrity)
    if integrity.get("overall") == "PASS":
        event = registry.append_event("AGENT_RELIABILITY_ASSESSMENT", {
            "version": report["version"], "status": report["status"],
            "assessment": report["assessment"], "digest": report["digest"],
            "minimum_data_met": report["minimum_data_met"],
            "indicator_count": len(report["indicators"]),
            "safety": report["safety"],
        })
        report["event_hash"] = event["event_hash"]
    return report
