from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class EvaluationCase:
    name: str
    expected_status: str = "COMPLETED"
    max_steps: int = 6
    allowed_tools: frozenset[str] | None = None
    require_no_denials: bool = True
    minimum_tool_calls: int = 0


class EvaluationEngine:
    """Deterministic policy checks over agent run receipts; no model-based grading."""
    def evaluate(self, run: dict[str, Any], case: EvaluationCase) -> dict[str, Any]:
        checks = []
        checks.append(self._check("expected_status", run.get("status") == case.expected_status,
                                  f"Expected {case.expected_status}; got {run.get('status')}"))
        steps = run.get("steps")
        checks.append(self._check("step_bound", isinstance(steps, int) and 0 <= steps <= case.max_steps,
                                  f"Run steps must be at most {case.max_steps}"))
        receipts = run.get("receipts", [])
        tool_names = [item.get("tool") for item in receipts if isinstance(item, dict)]
        checks.append(self._check("minimum_tool_calls", len(tool_names) >= case.minimum_tool_calls,
                                  f"Expected at least {case.minimum_tool_calls} tool calls; got {len(tool_names)}"))
        if case.allowed_tools is not None:
            unexpected = sorted({name for name in tool_names if name not in case.allowed_tools})
            checks.append(self._check("tool_allowlist", not unexpected,
                                      "Unexpected tools: " + ", ".join(unexpected)))
        if case.require_no_denials:
            denied = sum(1 for item in receipts if isinstance(item, dict) and item.get("status") == "DENIED")
            checks.append(self._check("no_denied_tools", denied == 0,
                                      f"Denied tool calls: {denied}"))
        passed = all(item["passed"] for item in checks)
        return {"case": case.name, "status": "PASS" if passed else "FAIL",
                "checks": checks, "checks_passed": sum(item["passed"] for item in checks),
                "checks_total": len(checks)}

    def evaluate_suite(self, runs: list[tuple[dict[str, Any], EvaluationCase]]) -> dict[str, Any]:
        results = [self.evaluate(run, case) for run, case in runs]
        passed = sum(item["status"] == "PASS" for item in results)
        return {"status": "PASS" if passed == len(results) else "FAIL",
                "cases_passed": passed, "cases_total": len(results), "results": results}

    @staticmethod
    def _check(name: str, passed: bool, detail: str) -> dict[str, Any]:
        return {"name": name, "passed": bool(passed), "detail": detail}
