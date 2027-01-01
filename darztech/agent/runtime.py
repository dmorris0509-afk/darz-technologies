from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Protocol

from ..store import Registry


class Model(Protocol):
    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]: ...


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[..., Any]
    requires_approval: bool = True

    def public_schema(self) -> dict[str, Any]:
        return {"type": "function", "function": {"name": self.name,
                "description": self.description, "parameters": self.parameters}}


class ToolRegistry:
    """Explicit allow-list of callable tools; never discovers tools dynamically."""
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if not spec.name or spec.name in self._tools:
            raise ValueError("tool name must be non-empty and unique")
        if spec.parameters.get("type") != "object":
            raise ValueError("tool parameters must use an object schema")
        self._tools[spec.name] = spec

    def schemas(self) -> list[dict[str, Any]]:
        return [self._tools[name].public_schema() for name in sorted(self._tools)]

    def invoke(self, name: str, arguments: dict[str, Any], approved: set[str]) -> Any:
        spec = self._tools.get(name)
        if spec is None:
            raise PermissionError(f"tool is not registered: {name}")
        if spec.requires_approval and name not in approved:
            raise PermissionError(f"explicit approval required for tool: {name}")
        self._validate_arguments(spec.parameters, arguments)
        return spec.handler(**arguments)

    @staticmethod
    def _validate_arguments(schema: dict[str, Any], arguments: dict[str, Any]) -> None:
        if not isinstance(arguments, dict):
            raise ValueError("tool arguments must be an object")
        required = schema.get("required", [])
        properties = schema.get("properties", {})
        if any(key not in arguments for key in required):
            raise ValueError("missing required tool argument")
        if schema.get("additionalProperties", False) is False and any(key not in properties for key in arguments):
            raise ValueError("unknown tool argument")
        type_map = {"string": str, "integer": int, "number": (int, float),
                    "boolean": bool, "object": dict, "array": list}
        for key, value in arguments.items():
            expected = type_map.get(properties.get(key, {}).get("type"))
            if expected and (not isinstance(value, expected) or (expected is int and isinstance(value, bool))):
                raise ValueError(f"invalid type for tool argument: {key}")


class ScriptedModel:
    """Deterministic model stub for tests and offline demonstrations; no API key."""
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)

    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        if not self._responses:
            return {"content": "Scripted model has no further response.", "stop": True}
        return self._responses.pop(0)


class AgentRuntime:
    """A bounded tool loop with explicit allow-list, approvals, and durable receipts."""
    def __init__(self, model: Model, tools: ToolRegistry, registry: Registry | None = None,
                 max_steps: int = 6) -> None:
        if not 1 <= max_steps <= 25:
            raise ValueError("max_steps must be between 1 and 25")
        self.model, self.tools, self.registry, self.max_steps = model, tools, registry, max_steps

    def run(self, task: str, approved_tools: set[str] | None = None) -> dict[str, Any]:
        if not isinstance(task, str) or not task.strip():
            raise ValueError("task must be a non-empty string")
        approved = set(approved_tools or ())
        messages: list[dict[str, Any]] = [{"role": "user", "content": task}]
        receipts: list[dict[str, Any]] = []
        for step in range(1, self.max_steps + 1):
            response = self.model.complete(messages, self.tools.schemas())
            if not isinstance(response, dict):
                return self._finish("HOLD", "model response was not an object", step, receipts)
            call = response.get("tool_call")
            if call is None:
                outcome = "COMPLETED" if response.get("stop", True) else "HOLD"
                return self._finish(outcome, str(response.get("content", "")), step, receipts)
            if not isinstance(call, dict) or not isinstance(call.get("name"), str):
                return self._finish("HOLD", "malformed tool call", step, receipts)
            name, arguments = call["name"], call.get("arguments", {})
            try:
                result = self.tools.invoke(name, arguments, approved)
                receipt = {"step": step, "tool": name, "status": "EXECUTED", "result": result}
            except (PermissionError, ValueError, TypeError) as exc:
                receipt = {"step": step, "tool": name, "status": "DENIED", "reason": str(exc)}
                receipts.append(receipt)
                return self._finish("HOLD", str(exc), step, receipts)
            receipts.append(receipt)
            messages.append({"role": "assistant", "tool_call": call})
            messages.append({"role": "tool", "name": name, "content": result})
        return self._finish("HOLD", "maximum agent steps reached", self.max_steps, receipts)

    def _finish(self, status: str, reason: str, steps: int,
                receipts: list[dict[str, Any]]) -> dict[str, Any]:
        result = {"status": status, "reason": reason, "steps": steps, "receipts": receipts}
        if self.registry is not None:
            event = self.registry.append_event("AGENT_RUN_RECEIPT", {
                "status": status, "reason": reason, "steps": steps,
                "tool_receipts": receipts, "execution_permitted": status == "COMPLETED"})
            result["event_hash"] = event["event_hash"]
        return result
