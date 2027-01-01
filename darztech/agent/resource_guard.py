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
HISTORY_WINDOW = 5
MIN_HISTORY_SAMPLES = 3


def _latest_workload(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    matches = [item for item in events if item.get("event_type") == "AGENT_WORKLOAD_PERFORMANCE"]
    return matches[-1] if matches else None


def _memory_level(total: Any, available: Any) -> str:
    if not isinstance(total, int) or isinstance(total, bool) or total <= 0:
        return "UNKNOWN"
    if not isinstance(available, int) or isinstance(available, bool):
        return "UNKNOWN"
    ratio = max(0, available) / total
    if available <= HOLD_AVAILABLE_BYTES or ratio <= HOLD_AVAILABLE_RATIO:
        return "HOLD"
    if available <= WARN_AVAILABLE_BYTES or ratio <= WARN_AVAILABLE_RATIO:
        return "WARN"
    return "PASS"


def _event_memory(event: dict[str, Any]) -> dict[str, Any] | None:
    payload = event.get("payload") or {}
    memory = payload.get("memory")
    if isinstance(memory, dict):
        return memory
    # Backward-compatible extraction from v1.1 signal receipts.
    for signal in payload.get("signals", []):
        if signal.get("code") == "LOW_AVAILABLE_MEMORY":
            return {"available_bytes": signal.get("available_bytes"),
                    "available_ratio": signal.get("available_ratio"),
                    "total_bytes": None, "measurement_method": "LEGACY_SIGNAL"}
        if signal.get("code") == "AVAILABLE_MEMORY_WITHIN_ADVISORY_BOUNDS":
            return {"available_bytes": signal.get("available_bytes"),
                    "available_ratio": signal.get("available_ratio"),
                    "total_bytes": None, "measurement_method": "LEGACY_SIGNAL"}
    return None


def assess_resource_history(events: list[dict[str, Any]], current_memory: dict[str, Any],
                            window: int = HISTORY_WINDOW) -> dict[str, Any]:
    prior = [item for item in events if item.get("event_type") == "AGENT_RESOURCE_GUARD"][-max(1, min(int(window), 20)):]
    samples = []
    for event in prior:
        memory = _event_memory(event)
        if memory is None:
            continue
        total, available = memory.get("total_bytes"), memory.get("available_bytes")
        if total is None and isinstance(memory.get("available_ratio"), (int, float)):
            level = "HOLD" if memory["available_ratio"] <= HOLD_AVAILABLE_RATIO else "WARN" if memory["available_ratio"] <= WARN_AVAILABLE_RATIO else "PASS"
        else:
            level = _memory_level(total, available)
        samples.append({"event_hash": event.get("event_hash"), "occurred_at": event.get("occurred_at"),
                        "level": level, "available_bytes": available,
                        "available_ratio": memory.get("available_ratio")})
    total, available = current_memory.get("total_bytes"), current_memory.get("available_bytes")
    current_level = _memory_level(total, available)
    samples.append({"event_hash": None, "occurred_at": "CURRENT_SAMPLE", "level": current_level,
                    "available_bytes": available,
                    "available_ratio": round(available / total, 4)
                    if isinstance(total, int) and total > 0 and isinstance(available, int) else None})
    tail = samples[-max(1, min(int(window), 20)):]
    observed = [item for item in tail if item["level"] != "UNKNOWN"]
    low = [item for item in observed if item["level"] in {"WARN", "HOLD"}]
    consecutive = 0
    for item in reversed(observed):
        if item["level"] in {"WARN", "HOLD"}:
            consecutive += 1
        else:
            break
    if len(observed) < MIN_HISTORY_SAMPLES:
        classification = "INSUFFICIENT_OBSERVATIONS"
        explanation = f"Need at least {MIN_HISTORY_SAMPLES} usable samples; have {len(observed)}."
    elif consecutive >= MIN_HISTORY_SAMPLES:
        classification = "PERSISTENT_LOW_MEMORY_SIGNAL"
        explanation = f"{consecutive} consecutive samples are at or below the advisory warning threshold."
    elif current_level == "PASS" and low:
        classification = "RECOVERED_AFTER_LOW_MEMORY_SIGNAL"
        explanation = "The current sample is within advisory bounds after one or more recent low-memory samples."
    elif low:
        classification = "INTERMITTENT_LOW_MEMORY_SIGNAL"
        explanation = "Recent samples include low-memory readings, but the minimum consecutive count for persistence is not met."
    else:
        classification = "NO_REPEATED_LOW_MEMORY_SIGNAL"
        explanation = "The usable samples in this window are within advisory bounds."
    return {"classification": classification, "sample_count": len(observed),
            "window_size": len(tail), "low_sample_count": len(low),
            "consecutive_low_samples": consecutive,
            "minimum_samples_required": MIN_HISTORY_SAMPLES,
            "samples": tail, "explanation": explanation}


def build_resource_guard_report(snapshot: dict[str, Any], registry_integrity: dict[str, Any],
                                workload_event: dict[str, Any] | None = None,
                                history_events: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    base = {
        "engine": "DAR-Z Runtime Resource Recovery Intelligence",
        "version": "1.2",
        "mode": "OBSERVATION_ONLY",
        "policy": {
            "warn_available_ratio_at_or_below": WARN_AVAILABLE_RATIO,
            "hold_available_ratio_at_or_below": HOLD_AVAILABLE_RATIO,
            "warn_available_bytes_at_or_below": WARN_AVAILABLE_BYTES,
            "hold_available_bytes_at_or_below": HOLD_AVAILABLE_BYTES,
            "history_window": HISTORY_WINDOW,
            "minimum_history_samples": MIN_HISTORY_SAMPLES,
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
        if _memory_level(total, available) == "UNKNOWN":
            status, assessment = "WARN", "MEMORY_TELEMETRY_UNAVAILABLE"
            signals.append({"code": "MEMORY_TELEMETRY_UNAVAILABLE", "severity": "WARN"})
            recommendations.append("Capture a fresh host capacity snapshot; memory thresholds cannot be assessed.")
        else:
            ratio = max(0, available) / total
            level = _memory_level(total, available)
            if level == "HOLD":
                status, assessment = "HOLD", "CRITICAL_LOW_AVAILABLE_MEMORY"
                signals.append({"code": "LOW_AVAILABLE_MEMORY", "severity": "HOLD",
                                "available_bytes": available, "available_ratio": round(ratio, 4)})
                recommendations.append("Do not start another memory-intensive model workload; allow the host to recover and re-sample.")
            elif level == "WARN":
                status, assessment = "WARN", "ELEVATED_MEMORY_PRESSURE_INDICATOR"
                signals.append({"code": "LOW_AVAILABLE_MEMORY", "severity": "WARN",
                                "available_bytes": available, "available_ratio": round(ratio, 4)})
                recommendations.append("Avoid concurrent large-model workloads and capture another snapshot before starting one.")
            else:
                signals.append({"code": "AVAILABLE_MEMORY_WITHIN_ADVISORY_BOUNDS", "severity": "INFO",
                                "available_bytes": available, "available_ratio": round(ratio, 4)})

        history = assess_resource_history(history_events or [], memory)
        if history["classification"] == "PERSISTENT_LOW_MEMORY_SIGNAL":
            status, assessment = "HOLD", "PERSISTENT_LOW_MEMORY_SIGNAL"
            recommendations.append("Repeated low-memory readings indicate persistent pressure; postpone memory-intensive workloads and re-sample after host recovery.")
        elif history["classification"] == "RECOVERED_AFTER_LOW_MEMORY_SIGNAL":
            if status == "PASS":
                assessment = "RECOVERED_AFTER_LOW_MEMORY_SIGNAL"
            recommendations.append("Memory is currently within advisory bounds; continue monitoring before resuming heavy workloads.")
        elif history["classification"] == "INTERMITTENT_LOW_MEMORY_SIGNAL":
            if status == "PASS":
                status, assessment = "WARN", "INTERMITTENT_LOW_MEMORY_SIGNAL"
            recommendations.append("Low-memory readings are intermittent; take another sample before treating the host as recovered.")
        ollama = snapshot.get("ollama") or {}
        running = ollama.get("running_models")
        if isinstance(running, list):
            signals.append({"code": "OLLAMA_RESIDENCY_OBSERVED", "severity": "INFO",
                            "running_model_count": len(running),
                            "running_models": [{"name": item.get("name"), "size_bytes": item.get("size"),
                                                "size_vram_bytes": item.get("size_vram")}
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
                  "history": history, "recommendations": recommendations,
                  "limitations": [
                      "This is a point-in-time host memory estimate, not a macOS memory-pressure or swap-pressure measurement.",
                      "Ollama running-model metadata indicates residency but does not attribute total host memory use to a model.",
                      "Historical samples are operator-triggered observations, not evenly spaced continuous monitoring.",
                      "Legacy v1.1 receipts may lack complete memory totals; their ratios are used only as bounded historical signals.",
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
        report = build_resource_guard_report(snapshot, integrity, workload, events)
        event = registry.append_event("AGENT_RESOURCE_GUARD", {
            "version": report["version"], "status": report["status"],
            "assessment": report["assessment"], "digest": report["digest"],
            "signals": report.get("signals", []), "policy": report["policy"],
            "memory": report.get("memory", {}), "history": report.get("history", {}),
            "safety": report["safety"]})
        report["event_hash"] = event["event_hash"]
    return report
