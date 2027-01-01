from __future__ import annotations

import hashlib
from typing import Any

from ..store import canonical


_CLASSIFICATIONS = {
    "MODEL_TRANSPORT_ERROR": ("LOCAL_MODEL_CONNECTIVITY", "SAFE_DIAGNOSTIC",
                              "Check whether the local Ollama service is reachable; do not install or restart it."),
    "INVALID_MODEL_RESPONSE": ("MODEL_ADAPTER_CONFORMANCE", "SAFE_DIAGNOSTIC",
                               "Run the deterministic adapter and response-shape checks."),
    "MALFORMED_TOOL_CALL": ("MODEL_TOOL_CALL_CONFORMANCE", "SAFE_DIAGNOSTIC",
                            "Run the tool-call regression case; do not execute the requested tool."),
    "TOOL_POLICY_OR_ARGUMENT_DENIAL": ("TOOL_POLICY_REVIEW", "HUMAN_REVIEW",
                                       "Review the tool allow-list, schema, and approval record manually."),
    "STEP_LIMIT_EXCEEDED": ("RUN_BOUND_REVIEW", "HUMAN_REVIEW",
                            "Review task decomposition and configured step bound; do not raise the bound automatically."),
}


def build_recovery_plan(events: list[dict[str, Any]],
                        registry_integrity: dict[str, Any]) -> dict[str, Any]:
    """Create a deterministic, non-executing recovery plan from recorded evidence."""
    ordered = sorted(events, key=lambda item: int(item.get("seq", 0)))
    failures = [item for item in ordered if item.get("event_type") == "AGENT_FAILURE"]
    integrity_ok = registry_integrity.get("overall") == "PASS"
    actions = []
    if not integrity_ok:
        actions.append({
            "failure_seq": None, "category": "REGISTRY_INTEGRITY_FAILURE",
            "classification": "INTEGRITY_UNTRUSTED", "action_type": "HOLD",
            "recommendation": "Stop recovery. Preserve the registry and investigate integrity using a trusted backup.",
        })
    else:
        for event in failures:
            payload = event.get("payload", {})
            category = payload.get("category")
            mapped = _CLASSIFICATIONS.get(category)
            if mapped is None:
                actions.append({
                    "failure_seq": event.get("seq"), "category": category or "MISSING_CATEGORY",
                    "classification": "UNKNOWN_FAILURE", "action_type": "HOLD",
                    "recommendation": "No deterministic recovery mapping exists. Human investigation required.",
                })
                continue
            classification, action_type, recommendation = mapped
            actions.append({
                "failure_seq": event.get("seq"), "category": category,
                "classification": classification, "action_type": action_type,
                "recommendation": recommendation,
            })
    if not failures and integrity_ok:
        actions.append({
            "failure_seq": None, "category": "NO_RECORDED_FAILURES",
            "classification": "NO_ACTION_REQUIRED", "action_type": "NO_OP",
            "recommendation": "No recorded agent failures require recovery planning.",
        })
    status = "HOLD" if not integrity_ok or any(a["action_type"] == "HOLD" for a in actions) else "PLAN_READY"
    report = {
        "engine": "DAR-Z Autonomous Assurance & Recovery Engine",
        "version": "0.4",
        "status": status,
        "mode": "PLAN_ONLY",
        "events_inspected": len(ordered),
        "failure_records": len(failures),
        "registry_integrity": registry_integrity,
        "actions": actions,
        "safety": {
            "mutations_performed": 0,
            "protected_actions_replayed": 0,
            "automatic_repairs": 0,
            "human_approval_required_for_repairs": True,
        },
    }
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    return report


def recover_and_record(registry: Any) -> dict[str, Any]:
    integrity = registry.verify()
    plan = build_recovery_plan(registry.supervisor_events(limit=5000), integrity)
    event = registry.append_event("AGENT_RECOVERY_PLAN", {
        "version": plan["version"], "status": plan["status"],
        "mode": plan["mode"], "digest": plan["digest"],
        "failure_records": plan["failure_records"],
        "action_count": len(plan["actions"]),
        "hold_actions": sum(a["action_type"] == "HOLD" for a in plan["actions"]),
        "actions": plan["actions"],
        "safety": plan["safety"],
    })
    plan["event_hash"] = event["event_hash"]
    return plan
