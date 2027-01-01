from __future__ import annotations

import hashlib
from typing import Any

from ..store import canonical


def supervise(events: list[dict[str, Any]], registry_integrity: dict[str, Any]) -> dict[str, Any]:
    """Build a deterministic, evidence-linked governance snapshot from registry events."""
    ordered = sorted(events, key=lambda item: int(item.get("seq", 0)))
    by_type: dict[str, list[dict[str, Any]]] = {}
    for event in ordered:
        by_type.setdefault(str(event.get("event_type", "")), []).append(event)
    payload = lambda event: event.get("payload", {})
    runs = by_type.get("AGENT_RUN_RECEIPT", [])
    failures = by_type.get("AGENT_FAILURE", [])
    evaluations = by_type.get("AGENT_EVALUATION", [])
    operations = by_type.get("AGENT_OPERATION", [])
    benchmarks = by_type.get("AGENT_MODEL_BENCHMARK", [])
    regressions = by_type.get("AGENT_REGRESSION_SUITE", [])

    failed_runs = sum(payload(event).get("status") != "COMPLETED" for event in runs)
    failed_evaluations = sum(payload(event).get("status") != "PASS" for event in evaluations)
    executed_protected_without_approval = [
        {"seq": event.get("seq"), "tool": payload(event).get("tool"),
         "approval": payload(event).get("approval")}
        for event in operations
        if payload(event).get("status") == "EXECUTED"
        and payload(event).get("approval") not in {"APPROVED", "PREAPPROVED", "NOT_REQUIRED"}
    ]

    latency_changes = []
    latest_by_model: dict[str, dict[str, Any]] = {}
    previous_by_model: dict[str, dict[str, Any]] = {}
    for event in reversed(benchmarks):
        for summary in payload(event).get("model_summaries", []):
            model = summary.get("model")
            if not isinstance(model, str):
                continue
            if model not in latest_by_model:
                latest_by_model[model] = summary
            elif model not in previous_by_model:
                previous_by_model[model] = summary
    for model, latest in latest_by_model.items():
        previous = previous_by_model.get(model)
        if not previous:
            continue
        old_cases = {case.get("case"): case for case in previous.get("cases", [])}
        for case in latest.get("cases", []):
            old = old_cases.get(case.get("case"))
            if old and old.get("passed") is True and case.get("passed") is False:
                latency_changes.append({"model": model, "case": case.get("case"),
                                        "signal": "REGRESSION_FROM_PASS_TO_FAIL"})
            elif old and isinstance(old.get("latency_ms"), (int, float)) and isinstance(case.get("latency_ms"), (int, float)):
                delta = round(case["latency_ms"] - old["latency_ms"], 2)
                if delta > 0:
                    latency_changes.append({"model": model, "case": case.get("case"),
                                            "signal": "LATENCY_INCREASE", "delta_ms": delta})

    alerts = []
    if registry_integrity.get("overall") != "PASS":
        alerts.append({"severity": "HOLD", "code": "REGISTRY_INTEGRITY_FAILURE",
                       "detail": "Registry chain or evidence integrity did not pass."})
    if executed_protected_without_approval:
        alerts.append({"severity": "HOLD", "code": "APPROVAL_INVARIANT_VIOLATION",
                       "detail": "An executed operation has an approval state inconsistent with policy."})
    if failed_evaluations:
        alerts.append({"severity": "WARN", "code": "FAILED_EVALUATIONS",
                       "detail": f"{failed_evaluations} persisted evaluations did not pass."})
    if failed_runs:
        alerts.append({"severity": "WARN", "code": "NON_COMPLETED_RUNS",
                       "detail": f"{failed_runs} of {len(runs)} recorded runs did not complete."})
    if any(item["signal"] == "REGRESSION_FROM_PASS_TO_FAIL" for item in latency_changes):
        alerts.append({"severity": "WARN", "code": "MODEL_BEHAVIOR_REGRESSION",
                       "detail": "At least one model benchmark case changed from PASS to FAIL."})
    if any(item["signal"] == "LATENCY_INCREASE" for item in latency_changes):
        alerts.append({"severity": "INFO", "code": "MODEL_LATENCY_INCREASE",
                       "detail": "A latest benchmark case was slower than its prior recorded result."})
    if not benchmarks:
        alerts.append({"severity": "INFO", "code": "NO_MODEL_BENCHMARK",
                       "detail": "No persisted model benchmark evidence is available."})
    if not runs:
        alerts.append({"severity": "INFO", "code": "NO_AGENT_RUNS",
                       "detail": "No agent run receipts are recorded in the inspected event history."})

    status = "HOLD" if any(item["severity"] == "HOLD" for item in alerts) else (
        "WARN" if any(item["severity"] == "WARN" for item in alerts) else "PASS")
    report = {
        "supervisor": "DAR-Z Agent Intelligence Supervisor",
        "version": "0.3",
        "status": status,
        "scope": "Deterministic governance and observed-performance signals; not semantic intelligence or factuality grading.",
        "metrics": {
            "events_inspected": len(ordered), "agent_runs": len(runs),
            "non_completed_runs": failed_runs, "agent_failures": len(failures),
            "evaluations": len(evaluations), "failed_evaluations": failed_evaluations,
            "operations": len(operations), "executed_protected_without_approval": len(executed_protected_without_approval),
            "benchmarks": len(benchmarks), "regression_suites": len(regressions),
        },
        "registry_integrity": registry_integrity,
        "latest_benchmark_status": payload(benchmarks[-1]).get("status") if benchmarks else "NOT_RECORDED",
        "latest_regression_status": payload(regressions[-1]).get("status") if regressions else "NOT_RECORDED",
        "model_comparisons": latency_changes,
        "approval_invariant_violations": executed_protected_without_approval,
        "alerts": alerts,
    }
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    return report


def supervise_and_record(registry: Any) -> dict[str, Any]:
    integrity = registry.verify()
    report = supervise(registry.supervisor_events(limit=5000), integrity)
    event = registry.append_event("AGENT_SUPERVISOR_REPORT", {
        "version": report["version"], "status": report["status"],
        "digest": report["digest"], "metrics": report["metrics"],
        "alert_count": len(report["alerts"]),
        "hold_alerts": sum(item["severity"] == "HOLD" for item in report["alerts"]),
        "warning_alerts": sum(item["severity"] == "WARN" for item in report["alerts"]),
    })
    report["event_hash"] = event["event_hash"]
    return report
