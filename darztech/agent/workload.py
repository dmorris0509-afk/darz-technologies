from __future__ import annotations

import hashlib
import statistics
import time
from typing import Any, Callable

from ..store import canonical
from .capacity import collect_host_snapshot
from .ollama import OllamaModel


def _memory_snapshot(collector: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        memory = collector().get("memory") or {}
        return {key: memory.get(key) for key in ("total_bytes", "available_bytes", "used_bytes", "method")}
    except Exception:
        return {"total_bytes": None, "available_bytes": None, "used_bytes": None,
                "method": "UNAVAILABLE"}


def run_workload(model_names: list[str], runs_per_model: int = 3, timeout: float = 120.0,
                 collector: Callable[[], dict[str, Any]] = collect_host_snapshot,
                 complete_factory: Callable[[str, float], Any] | None = None) -> dict[str, Any]:
    if not model_names or len(model_names) > 6 or len(set(model_names)) != len(model_names):
        raise ValueError("provide 1 to 6 unique model names")
    if not isinstance(runs_per_model, int) or isinstance(runs_per_model, bool) or not 1 <= runs_per_model <= 5:
        raise ValueError("runs_per_model must be between 1 and 5")
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 1 <= timeout <= 300:
        raise ValueError("timeout must be between 1 and 300 seconds")
    factory = complete_factory or (lambda name, limit: OllamaModel(model=name, timeout=limit))
    results = []
    for name in model_names:
        model = factory(name, float(timeout))
        before = _memory_snapshot(collector)
        latencies, failures = [], []
        for index in range(runs_per_model):
            started = time.perf_counter()
            try:
                response = model.complete([
                    {"role": "system", "content": "Reply with exactly READY."},
                    {"role": "user", "content": "Confirm the local workload test is ready."}
                ], [])
                elapsed = round((time.perf_counter() - started) * 1000, 2)
                if not isinstance(response, dict) or not isinstance(response.get("content"), str) or not response["content"].strip():
                    failures.append({"run": index + 1, "failure": "EMPTY_OR_INVALID_RESPONSE", "latency_ms": elapsed})
                else:
                    latencies.append(elapsed)
            except Exception as exc:
                elapsed = round((time.perf_counter() - started) * 1000, 2)
                failures.append({"run": index + 1, "failure": type(exc).__name__, "latency_ms": elapsed})
        after = _memory_snapshot(collector)
        sorted_latencies = sorted(latencies)
        p95_index = max(0, int(0.95 * len(sorted_latencies) + 0.9999) - 1) if sorted_latencies else 0
        results.append({
            "model": name, "runs_requested": runs_per_model,
            "runs_succeeded": len(latencies), "runs_failed": len(failures),
            "status": "PASS" if len(latencies) == runs_per_model else "PARTIAL_OR_FAIL",
            "latency_ms": {
                "min": min(latencies) if latencies else None,
                "median": round(statistics.median(latencies), 2) if latencies else None,
                "p95": sorted_latencies[p95_index] if sorted_latencies else None,
                "max": max(latencies) if latencies else None,
                "mean": round(statistics.mean(latencies), 2) if latencies else None
            },
            "failures": failures, "memory_before": before, "memory_after": after,
            "memory_delta_used_bytes": (after["used_bytes"] - before["used_bytes"]
                                        if isinstance(after.get("used_bytes"), int)
                                        and isinstance(before.get("used_bytes"), int) else None)
        })
    report = {
        "engine": "DAR-Z Workload Performance Intelligence",
        "version": "1.0", "mode": "OBSERVATION_ONLY",
        "status": "PASS" if all(item["status"] == "PASS" for item in results) else "PARTIAL_OR_FAIL",
        "models_tested": len(results), "runs_per_model": runs_per_model,
        "results": results,
        "safety": {"mutations_performed": 0, "processes_terminated": 0,
                   "model_changes": 0, "routing_changes": 0},
        "limitations": [
            "Small repeated synthetic inference workload; not a sustained production load test.",
            "Latency includes local request and response overhead and may include model load time.",
            "Memory values are OS snapshots before and after each model batch, not per-process attribution.",
            "Memory delta is observational and cannot establish which process caused the change.",
            "No GPU or VRAM utilization is measured; no prompts or model outputs are persisted.",
            "Models are tested sequentially; thermal and background workload effects are not controlled."
        ]
    }
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    return report


def workload_and_record(registry: Any, model_names: list[str], runs_per_model: int = 3,
                        timeout: float = 120.0,
                        collector: Callable[[], dict[str, Any]] = collect_host_snapshot,
                        complete_factory: Callable[[str, float], Any] | None = None) -> dict[str, Any]:
    integrity = registry.verify()
    if integrity.get("overall") != "PASS":
        return {"engine": "DAR-Z Workload Performance Intelligence", "version": "1.0",
                "mode": "OBSERVATION_ONLY", "status": "HOLD",
                "assessment": "UNTRUSTED_EVIDENCE", "results": [],
                "safety": {"mutations_performed": 0, "processes_terminated": 0,
                           "model_changes": 0, "routing_changes": 0}}
    report = run_workload(model_names, runs_per_model, timeout, collector, complete_factory)
    event = registry.append_event("AGENT_WORKLOAD_PERFORMANCE", {
        "version": report["version"], "status": report["status"],
        "models_tested": report["models_tested"], "runs_per_model": report["runs_per_model"],
        "digest": report["digest"],
        "model_summaries": [{"model": item["model"], "status": item["status"],
                             "runs_succeeded": item["runs_succeeded"],
                             "runs_failed": item["runs_failed"],
                             "latency_ms": item["latency_ms"],
                             "memory_delta_used_bytes": item["memory_delta_used_bytes"]}
                            for item in report["results"]],
        "safety": report["safety"]})
    report["event_hash"] = event["event_hash"]
    return report
