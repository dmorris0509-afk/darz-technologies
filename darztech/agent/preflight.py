from __future__ import annotations

import hashlib
from typing import Any, Callable

from ..store import canonical
from .capacity import collect_host_snapshot
from .resource_guard import build_resource_guard_report


def runtime_preflight(registry: Any,
                      collector: Callable[[], dict[str, Any]] = collect_host_snapshot) -> dict[str, Any]:
    """Evaluate host resource readiness before an agent run; never intervenes."""
    integrity = registry.verify()
    if integrity.get("overall") != "PASS":
        report = {"engine": "DAR-Z Runtime Preflight", "version": "1.3",
                  "status": "HOLD", "allowed": False,
                  "assessment": "UNTRUSTED_EVIDENCE",
                  "reason": "Registry integrity did not pass; runtime start is blocked.",
                  "safety": {"mutations_performed": 0, "processes_terminated": 0,
                             "models_unloaded": 0, "model_changes": 0, "routing_changes": 0}}
    else:
        snapshot = collector()
        events = registry.supervisor_events(limit=5000)
        guard = build_resource_guard_report(snapshot, integrity, history_events=events)
        allowed = guard["status"] != "HOLD"
        report = {
            "engine": "DAR-Z Runtime Preflight", "version": "1.3",
            "status": guard["status"], "allowed": allowed,
            "assessment": guard["assessment"],
            "reason": ("Resource preflight passed; agent execution may proceed."
                       if allowed else "Resource preflight returned HOLD; agent execution is blocked."),
            "memory": guard.get("memory"), "history": guard.get("history"),
            "signals": guard.get("signals", []),
            "recommendations": guard.get("recommendations", []),
            "safety": {"mutations_performed": 0, "processes_terminated": 0,
                       "models_unloaded": 0, "model_changes": 0, "routing_changes": 0}
        }
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    if integrity.get("overall") == "PASS":
        event = registry.append_event("AGENT_RESOURCE_PREFLIGHT", {
            "version": report["version"], "status": report["status"],
            "allowed": report["allowed"], "assessment": report["assessment"],
            "digest": report["digest"], "memory": report.get("memory"),
            "history": report.get("history"), "safety": report["safety"]})
        report["event_hash"] = event["event_hash"]
    return report
