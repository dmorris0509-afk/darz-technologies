from __future__ import annotations

import hashlib
import time
from typing import Any, Callable

from ..store import canonical


def run_assurance_cycle(registry: Any) -> dict[str, Any]:
    """Run one bounded local assurance cycle; never performs repairs or protected actions."""
    integrity = registry.verify()
    if integrity.get("overall") != "PASS":
        report = {
            "scheduler": "DAR-Z Continuous Assurance Scheduler",
            "version": "0.6",
            "status": "HOLD",
            "checks": {"registry_integrity": integrity, "regression": "NOT_RUN",
                       "supervisor": "NOT_RUN", "recovery": "NOT_RUN"},
            "safety": {"protected_actions_executed": 0, "repairs_performed": 0},
        }
        report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
        # Do not append to an untrusted event chain.
        return report

    from .regression import run_regression_suite
    from .supervisor import supervise_and_record
    from .recovery import recover_and_record

    regression = run_regression_suite()
    regression_event = registry.append_event("AGENT_REGRESSION_SUITE", {
        "suite": regression["suite"], "suite_version": regression["suite_version"],
        "status": regression["status"], "cases_passed": regression["cases_passed"],
        "cases_total": regression["cases_total"], "digest": regression["digest"],
    })
    regression["event_hash"] = regression_event["event_hash"]
    supervisor = supervise_and_record(registry)
    recovery = recover_and_record(registry)

    statuses = [regression["status"], supervisor["status"], recovery["status"]]
    status = "HOLD" if "HOLD" in statuses else "WARN" if "FAIL" in statuses or "WARN" in statuses else "PASS"
    report = {
        "scheduler": "DAR-Z Continuous Assurance Scheduler",
        "version": "0.6",
        "status": status,
        "checks": {
            "registry_integrity": integrity,
            "regression": {"status": regression["status"],
                           "cases_passed": regression["cases_passed"],
                           "cases_total": regression["cases_total"],
                           "event_hash": regression_event["event_hash"]},
            "supervisor": {"status": supervisor["status"], "digest": supervisor["digest"],
                           "event_hash": supervisor["event_hash"]},
            "recovery": {"status": recovery["status"], "digest": recovery["digest"],
                         "event_hash": recovery["event_hash"]},
        },
        "safety": {"protected_actions_executed": 0, "repairs_performed": 0},
    }
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    event = registry.append_event("AGENT_ASSURANCE_CYCLE", {
        "version": report["version"], "status": report["status"],
        "digest": report["digest"], "checks": report["checks"], "safety": report["safety"],
    })
    report["event_hash"] = event["event_hash"]
    return report


def run_scheduler(registry: Any, *, interval_seconds: int = 3600,
                  cycles: int | None = None,
                  sleep_fn: Callable[[float], None] = time.sleep) -> list[dict[str, Any]]:
    """Run bounded assurance cycles in the foreground until interrupted or cycle count reached."""
    if not 60 <= int(interval_seconds) <= 86400:
        raise ValueError("interval_seconds must be between 60 and 86400")
    if cycles is not None and int(cycles) < 1:
        raise ValueError("cycles must be at least 1")
    reports = []
    while cycles is None or len(reports) < int(cycles):
        report = run_assurance_cycle(registry)
        reports.append(report)
        if report["status"] == "HOLD" or (cycles is not None and len(reports) >= int(cycles)):
            break
        sleep_fn(interval_seconds)
    return reports
