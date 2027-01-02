from __future__ import annotations

import hashlib
from typing import Any, Callable

from ..store import canonical
from .preflight import runtime_preflight


def orchestrate_tasks(registry: Any, tasks: list[str],
                      runner: Callable[[str], dict[str, Any]],
                      preflight: Callable[[], dict[str, Any]] | None = None) -> dict[str, Any]:
    """Run a bounded sequence serially, checking resource readiness before every task."""
    if not isinstance(tasks, list) or not 1 <= len(tasks) <= 10:
        raise ValueError("provide between 1 and 10 tasks")
    if any(not isinstance(task, str) or not task.strip() for task in tasks):
        raise ValueError("every task must be a non-empty string")
    check = preflight or (lambda: runtime_preflight(registry))
    receipts: list[dict[str, Any]] = []
    status = "COMPLETED"
    stop_reason = None
    for index, task in enumerate(tasks, 1):
        gate = check()
        if not gate.get("allowed", False):
            status = "HOLD"
            stop_reason = "resource preflight blocked the next task"
            receipts.append({"sequence": index, "task_digest": hashlib.sha256(
                task.encode("utf-8")).hexdigest(), "status": "NOT_STARTED",
                "preflight_status": gate.get("status"),
                "preflight_assessment": gate.get("assessment")})
            break
        result = runner(task)
        if not isinstance(result, dict):
            raise TypeError("task runner must return an object")
        task_status = result.get("status", "UNKNOWN")
        receipts.append({
            "sequence": index,
            "task_digest": hashlib.sha256(task.encode("utf-8")).hexdigest(),
            "status": task_status,
            "run_id": result.get("run_id"),
            "run_event_hash": result.get("event_hash"),
            "trace_digest": result.get("trace_digest"),
            "preflight_status": gate.get("status"),
            "preflight_assessment": gate.get("assessment")
        })
        if task_status != "COMPLETED":
            status = "HOLD"
            stop_reason = "task did not complete; remaining tasks were not started"
            break
    report = {
        "engine": "DAR-Z Runtime Orchestration Intelligence",
        "version": "1.4",
        "mode": "SEQUENTIAL_BOUNDED",
        "status": status,
        "tasks_requested": len(tasks),
        "tasks_started": sum(1 for item in receipts if item["status"] != "NOT_STARTED"),
        "tasks_completed": sum(1 for item in receipts if item["status"] == "COMPLETED"),
        "tasks_remaining": len(tasks) - sum(1 for item in receipts if item["status"] != "NOT_STARTED"),
        "stop_reason": stop_reason,
        "receipts": receipts,
        "safety": {"parallel_tasks": 0, "automatic_retries": 0,
                   "processes_terminated": 0, "models_unloaded": 0,
                   "model_changes": 0, "routing_changes": 0}
    }
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    integrity = registry.verify()
    if integrity.get("overall") != "PASS":
        report["status"] = "HOLD"
        report["stop_reason"] = "registry integrity failed before orchestration receipt"
        report["event_hash"] = None
        return report
    event = registry.append_event("AGENT_ORCHESTRATION_RECEIPT", {
        "version": report["version"], "mode": report["mode"],
        "status": report["status"], "tasks_requested": report["tasks_requested"],
        "tasks_started": report["tasks_started"], "tasks_completed": report["tasks_completed"],
        "tasks_remaining": report["tasks_remaining"], "stop_reason": report["stop_reason"],
        "receipts": receipts, "digest": report["digest"], "safety": report["safety"]})
    report["event_hash"] = event["event_hash"]
    return report
