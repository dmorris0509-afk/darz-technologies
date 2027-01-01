from __future__ import annotations

from typing import Any

TASK_CASE = {
    "fast_response": "final_response",
    "tool_call": "tool_call_shape",
    "structured_json": "structured_json",
}
ALLOWED_MODELS = {"qwen3:8b", "llama3.2:3b", "gemma3:12b", "llama3:latest",
                  "deepseek-r1:8b", "codellama:7b"}


def choose_model(task_type: str, benchmark_events: list[dict[str, Any]]) -> dict[str, Any]:
    """Choose only from recent persisted, case-level PASS evidence."""
    if task_type not in TASK_CASE:
        raise ValueError(f"unsupported task type: {task_type}")
    case_name = TASK_CASE[task_type]
    candidates: dict[str, dict[str, Any]] = {}
    seen_models: set[str] = set()
    # Events are expected newest first. First valid evidence per model wins.
    for event in benchmark_events:
        payload = event.get("payload", {})
        for summary in payload.get("model_summaries", []):
            model = summary.get("model")
            if model in seen_models or model not in ALLOWED_MODELS:
                continue
            seen_models.add(model)
            cases = summary.get("cases", [])
            match = next((case for case in cases if case.get("case") == case_name), None)
            if match and match.get("passed") is True and isinstance(match.get("latency_ms"), (int, float)):
                candidates[model] = {"model": model, "latency_ms": float(match["latency_ms"]),
                                     "event_hash": event.get("event_hash"), "event_seq": event.get("seq")}
    if not candidates:
        return {"status": "UNVERIFIED", "task_type": task_type, "model": None,
                "reason": f"No persisted PASS evidence for {case_name}; run a fresh benchmark."}
    selected = min(candidates.values(), key=lambda item: (item["latency_ms"], item["model"]))
    return {"status": "ROUTED", "task_type": task_type, **selected,
            "evidence_case": case_name, "candidate_count": len(candidates),
            "reason": "Lowest measured latency among models with persisted PASS evidence."}


def route_and_record(registry: Any, task_type: str) -> dict[str, Any]:
    """Resolve a route and persist its evidence-linked decision."""
    decision = choose_model(task_type, registry.agent_model_benchmarks())
    if decision["status"] == "ROUTED":
        event = registry.append_event("AGENT_MODEL_ROUTE", {
            "task_type": decision["task_type"], "model": decision["model"],
            "latency_ms": decision["latency_ms"], "evidence_case": decision["evidence_case"],
            "evidence_event_hash": decision["event_hash"],
            "candidate_count": decision["candidate_count"], "status": decision["status"]})
        decision["route_event_hash"] = event["event_hash"]
    return decision
