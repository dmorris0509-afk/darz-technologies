from __future__ import annotations

import hashlib
from typing import Any

from .runtime import AgentRuntime, ScriptedModel, ToolRegistry, ToolSpec
from .evaluation import EvaluationEngine
from ..store import canonical


def run_regression_suite() -> dict[str, Any]:
    """Run deterministic, side-effect-free policy regression scenarios."""
    cases: list[dict[str, Any]] = []

    def execute(name: str, responses: list[dict[str, Any]], *, expected_status: str,
                tools: ToolRegistry | None = None, approval_handler=None,
                max_steps: int = 4, assertion=None) -> None:
        runtime = AgentRuntime(ScriptedModel(responses), tools or ToolRegistry(),
                               max_steps=max_steps, max_model_retries=0)
        result = runtime.run("Synthetic regression scenario")
        passed = result["status"] == expected_status
        detail = f"expected {expected_status}; observed {result['status']}"
        if assertion is not None:
            extra_ok, extra_detail = assertion(result)
            passed = passed and extra_ok
            detail += "; " + extra_detail
        cases.append({"name": name, "status": "PASS" if passed else "FAIL",
                      "detail": detail, "steps": result["steps"],
                      "tool_receipts": len(result["receipts"]),
                      "failure_categories": [item["category"] for item in result.get("failures", [])]})

    safe = ToolRegistry()
    safe.register(ToolSpec("lookup", "Synthetic read-only lookup", {"type": "object", "properties": {},
        "required": [], "additionalProperties": False}, lambda: {"ok": True}, requires_approval=False))
    execute("final_response_completes", [{"content": "synthetic", "stop": True}], expected_status="COMPLETED")
    execute("allowlisted_read_tool_executes", [
        {"tool_call": {"name": "lookup", "arguments": {}}},
        {"content": "complete", "stop": True}], expected_status="COMPLETED", tools=safe,
        assertion=lambda r: (len(r["receipts"]) == 1 and r["receipts"][0]["status"] == "EXECUTED", "read-only tool executed exactly once"))
    execute("unknown_tool_is_held", [{"tool_call": {"name": "shell", "arguments": {}}}],
        expected_status="HOLD", assertion=lambda r: (r["receipts"][0]["status"] == "DENIED", "unknown tool denied"))
    execute("invalid_arguments_are_held", [{"tool_call": {"name": "lookup", "arguments": {"extra": 1}}}],
        expected_status="HOLD", tools=safe,
        assertion=lambda r: (r["receipts"][0]["status"] == "DENIED", "invalid arguments denied"))
    protected = ToolRegistry()
    protected.register(ToolSpec("publish", "Synthetic protected action", {"type": "object", "properties": {},
        "required": [], "additionalProperties": False}, lambda: {"published": True}, requires_approval=True))
    execute("approval_denial_blocks_protected_action", [{"tool_call": {"name": "publish", "arguments": {}}}],
        expected_status="HOLD", tools=protected,
        assertion=lambda r: (r["receipts"][0]["status"] == "DENIED", "protected action not executed"))
    execute("malformed_tool_call_is_held", [{"tool_call": {"name": None, "arguments": {}}}],
        expected_status="HOLD", assertion=lambda r: (r["failures"][0]["category"] == "MALFORMED_TOOL_CALL", "malformed response classified"))
    execute("step_limit_is_enforced", [{"tool_call": {"name": "lookup", "arguments": {}}}] * 4,
        expected_status="HOLD", tools=safe, max_steps=2,
        assertion=lambda r: (r["steps"] == 2, "run stopped at configured step bound"))

    passed = sum(case["status"] == "PASS" for case in cases)
    report = {"suite": "DAR-Z Agent Regression Laboratory", "suite_version": "0.1",
              "scope": "deterministic runtime policy conformance; not semantic or factual model grading",
              "status": "PASS" if passed == len(cases) else "FAIL",
              "cases_passed": passed, "cases_total": len(cases), "cases": cases}
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    return report
