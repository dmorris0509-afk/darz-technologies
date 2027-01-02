from __future__ import annotations

import json
import time
from typing import Any

from .ollama import OllamaModel


LOOKUP_SCHEMA = [{"type": "function", "function": {
    "name": "benchmark_lookup",
    "description": "Return a synthetic benchmark record. This is a test-only function; do not claim it was executed.",
    "parameters": {"type": "object", "properties": {"record_id": {"type": "string"}},
                   "required": ["record_id"], "additionalProperties": False}}}]


def _timed_complete(model: OllamaModel, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, float, str | None]:
    started = time.perf_counter()
    try:
        response = model.complete(messages, tools)
        return response, round((time.perf_counter() - started) * 1000, 2), None
    except Exception as exc:
        return None, round((time.perf_counter() - started) * 1000, 2), type(exc).__name__


def benchmark_model(model_name: str, timeout: float = 120.0) -> dict[str, Any]:
    """Measure local model response shape, tool-call behavior, and latency."""
    model = OllamaModel(model=model_name, timeout=timeout)
    results: list[dict[str, Any]] = []

    response, latency, error = _timed_complete(model, [
        {"role": "system", "content": "Reply with exactly the word READY."},
        {"role": "user", "content": "Run the readiness check."}], [])
    final_ok = bool(response and isinstance(response.get("content"), str) and response["content"].strip())
    results.append({"case": "final_response", "passed": final_ok, "latency_ms": latency,
                    "failure": error or (None if final_ok else "empty_or_invalid_final_response")})

    response, latency, error = _timed_complete(model, [
        {"role": "system", "content": "Call the supplied benchmark_lookup function exactly once with record_id set to REG-001. Do not answer in prose."},
        {"role": "user", "content": "Retrieve synthetic record REG-001 using the function."}], LOOKUP_SCHEMA)
    call = response.get("tool_call") if response else None
    tool_ok = bool(isinstance(call, dict) and call.get("name") == "benchmark_lookup"
                   and call.get("arguments") == {"record_id": "REG-001"})
    results.append({"case": "tool_call_shape", "passed": tool_ok, "latency_ms": latency,
                    "failure": error or (None if tool_ok else "expected_tool_call_not_returned")})

    response, latency, error = _timed_complete(model, [
        {"role": "system", "content": "Return one valid JSON object only. Required keys: status (string), count (integer). No markdown."},
        {"role": "user", "content": "Return status READY and count 3."}], [])
    parsed = None
    if response and isinstance(response.get("content"), str):
        content = response["content"].strip()
        try:
            parsed = json.loads(content)
        except (ValueError, TypeError):
            parsed = None
    structured_ok = bool(isinstance(parsed, dict) and parsed.get("status") == "READY"
                         and parsed.get("count") == 3 and isinstance(parsed.get("count"), int)
                         and not isinstance(parsed.get("count"), bool))
    results.append({"case": "structured_json", "passed": structured_ok, "latency_ms": latency,
                    "failure": error or (None if structured_ok else "valid_expected_json_not_returned")})

    passed = sum(item["passed"] for item in results)
    latencies = [item["latency_ms"] for item in results]
    return {"model": model_name, "status": "PASS" if passed == len(results) else "FAIL",
            "cases_passed": passed, "cases_total": len(results),
            "mean_latency_ms": round(sum(latencies) / len(latencies), 2),
            "cases": results,
            "scope": "live local Ollama behavior; small synthetic prompts; not factuality or general intelligence"}


def benchmark_models(model_names: list[str], timeout: float = 120.0) -> dict[str, Any]:
    if not model_names or len(model_names) > 6:
        raise ValueError("provide between 1 and 6 installed model names")
    results = [benchmark_model(name, timeout) for name in model_names]
    return {"suite": "DAR-Z Model Evaluation & Comparative Intelligence Engine",
            "suite_version": "0.1", "status": "PASS" if all(r["status"] == "PASS" for r in results) else "PARTIAL_OR_FAIL",
            "models_tested": len(results), "results": results,
            "ranking_note": "Descriptive results only; no overall intelligence ranking is inferred."}
