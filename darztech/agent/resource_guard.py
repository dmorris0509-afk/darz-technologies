from __future__ import annotations

import hashlib
from typing import Any, Callable

from ..store import canonical
from .capacity import collect_host_snapshot

MIB = 1024 * 1024
WARN_AVAILABLE_RATIO = 0.12
HOLD_AVAILABLE_RATIO = 0.05
WARN_AVAILABLE_BYTES = 1536 * MIB
HOLD_AVAILABLE_BYTES = 512 * MIB


def _latest_workload(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    matches = [item for item in events if item.get("event_type") == "AGENT_WORKLOAD_PERFORMANCE"]
    return matches[-1] if matches else None


def build_resource_guard_report(snapshot: dict[str, Any], registry_integrity: dict[str, Any],
                                workload_event: dict[str, Any] | None = None) -> dict[str, Any]:
    base = {
        "engine": "DAR-Z Runtime Resource Guard",
        "version": "1.1",
        "mode": "OBSERVATION_ONLY",
        "policy": {
            "warn_available_ratio_at_or_below": WARN_AVAILABLE_RATIO,
            "hold_available_ratio_at_or_below": HOLD_AVAILABLE_RATIO,
            "warn_available_bytes_at_or_below": WARN_AVAILABLE_BYTES,
            "hold_available_bytes_at_or_below": HOLD_AVAILABLE_BYTES,
            "threshold_semantics": "WARN/HOLD are conservative advisory thresholds, not OS pressure states."
        },
        "safety": {"mutations_performed": 0, "processes_terminated": 0,
                   "models_unloaded": 0, "model_changes": 0, "routing_changes": 0}
    }
    if registry_integrity.get("overall") != "PASS":
        report = {**base, "status": "HOLD", "assessment": "UNTRUSTED_EVIDENCE",
                  "signals": [], "recommendations": ["Stop resource-sensitive workloads until registry integrity is restored."]}
    else:
        memory = snapshot.get("memory") or {}
        total = memory.get("total_bytes")
        available = memory.get("available_bytes")
        signals: list[dict[str, Any]] = []
        status = "PASS"
        assessment = "RESOURCE_GUARD_CLEAR"
        recommendations: list[str] = []
        if not isinstance(total, int) or total <= 0 or not isinstance(available, int):
            status, assessment = "WARN", "MEMORY_TELEMETRY_UNAVAILABLE"
            signals.append({"code": "MEMORY_TELEMETRY_UNAVAILABLE", "severity": "WARN"})
            recommendations.append("Capture a fresh host capacity snapshot; memory thresholds cannot be assessed.")
        else:
            ratio = max(0, available) / total
            hold = available <= HOLD_AVAILABLE_BYTES or ratio <= HOLD_AVAILABLE_RATIO
            warn = available <= WARN_AVAILABLE_BYTES or ratio <= WARN_AVAILABLE_RATIO
            if hold:
                status, assessment = "HOLD", "CRITICAL_LOW_AVAILABLE_MEMORY"
                signals.append({"code": "LOW_AVAILABLE_MEMORY", "severity": "HOLD",
                                "available_bytes": available, "available_ratio": round(ratio, 4)})
                recommendations.append("Do not start another memory-intensive model workload; allow the host to recover and re-sample.")
            elif warn:
                status, assessment = "WARN", "ELEVATED_MEMORY_PRESSURE_INDICATOR"
                signals.append({"code": "LOW_AVAILABLE_MEMORY", "severity": "WARN",
                                "available_bytes": available, "available_ratio": round(ratio, 4)})
                recommendations.append("Avoid concurrent large-model workloads and capture another snapshot before starting one.")
            else:
                signals.append({"code": "AVAILABLE_MEMORY_WITHIN_ADVISORY_BOUNDS", "severity": "INFO",
                                "available_bytes": available, "available_ratio": round(ratio, 4)})

        ollama = snapshot.get("ollama") or {}
        running = ollama.get("running_models")
        if isinstance(running, list):
            signals.append({"code": "OLLAMA_RESIDENCY_OBSERVED", "severity": "INFO",
                            "running_model_count": len(running),
                            "running_models": [{"name": item.get("name"), "size_bytes": item.get("size_bytes"),
                                                "size_vram_bytes": item.get("size_vram_bytes")}
                                               for item in running if isinstance(item, dict)]})
        else:
            signals.append({"code": "OLLAMA_RESIDENCY_UNAVAILABLE", "severity": "INFO"})
        if workload_event:
            payload = workload_event.get("payload") or {}
            signals.append({"code": "LATEST_WORKLOAD_EVIDENCE", "severity": "INFO",
                            "event_hash": workload_event.get("event_hash"),
                            "status": payload.get("status"),
                            "models_tested": payload.get("models_tested"),
                            "runs_per_model": payload.get("runs_per_model")})
        report = {**base, "status": status, "assessment": assessment, "signals": signals,
                  "memory": {"total_bytes": total, "available_bytes": available,
                             "available_ratio": round(available / total, 4)
                             if isinstance(total, int) and total > 0 and isinstance(available, int) else None,
                             "measurement_method": memory.get("method")},
                  "recommendations": recommendations,
                  "limitations": [
                      "This is a point-in-time host memory estimate, not a macOS memory-pressure or swap-pressure measurement.",
                      "Ollama running-model metadata indicates residency but does not attribute total host memory use to a model.",
                      "Installed model names are not evidence that a model is currently resident.",
                      "Workload evidence is historical context, not a prediction or causal attribution.",
                      "Thresholds are conservative advisory policy values and require validation against repeated observations.",
                      "No GPU/VRAM pressure, thermal state, or per-process memory attribution is measured."
                  ]}
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    return report


def resource_guard_and_record(registry: Any,
                              collector: Callable[[], dict[str, Any]] = collect_host_snapshot) -> dict[str, Any]:
    integrity = registry.verify()
    if integrity.get("overall") != "PASS":
        report = build_resource_guard_report({}, integrity)
    else:
        snapshot = collector()
        events = registry.supervisor_events(limit=5000)
        workload = _latest_workload(events)
        report = build_resource_guard_report(snapshot, integrity, workload)
        event = registry.append_event("AGENT_RESOURCE_GUARD", {
            "version": report["version"], "status": report["status"],
            "assessment": report["assessment"], "digest": report["digest"],
            "signals": report.get("signals", []), "policy": report["policy"],
            "safety": report["safety"]})
        report["event_hash"] = event["event_hash"]
    return report
