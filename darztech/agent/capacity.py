from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import urllib.request
from typing import Any, Callable

from ..store import canonical


def _command(args: list[str], timeout: float = 3.0) -> str | None:
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=True)
        return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def collect_host_snapshot(ollama_timeout: float = 2.0) -> dict[str, Any]:
    if not 0.2 <= float(ollama_timeout) <= 10:
        raise ValueError("ollama_timeout must be between 0.2 and 10 seconds")
    total_memory = None
    if platform.system() == "Darwin":
        raw = _command(["sysctl", "-n", "hw.memsize"])
        if raw and raw.isdigit():
            total_memory = int(raw)
    elif platform.system() == "Linux":
        try:
            for line in open("/proc/meminfo", encoding="ascii"):
                if line.startswith("MemTotal:"):
                    total_memory = int(line.split()[1]) * 1024
                    break
        except OSError:
            pass

    memory = {"total_bytes": total_memory, "available_bytes": None,
              "used_bytes": None, "method": "TOTAL_ONLY" if total_memory else "UNAVAILABLE"}
    if platform.system() == "Darwin":
        raw = _command(["vm_stat"])
        if raw:
            page_size = 4096
            for line in raw.splitlines():
                if "page size of" in line:
                    try:
                        page_size = int(line.split("page size of", 1)[1].split("bytes", 1)[0].strip())
                    except ValueError:
                        pass
            pages = {}
            for line in raw.splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    digits = "".join(ch for ch in value if ch.isdigit())
                    if digits:
                        pages[key.strip()] = int(digits)
            available_pages = sum(pages.get(k, 0) for k in
                                  ("Pages free", "Pages inactive", "Pages speculative", "Pages purgeable"))
            if total_memory is not None and available_pages:
                available = min(total_memory, available_pages * page_size)
                memory.update(available_bytes=available, used_bytes=max(0, total_memory - available),
                              method="VM_STAT_FREE_INACTIVE_SPECULATIVE_PURGEABLE_ESTIMATE")
    elif platform.system() == "Linux":
        try:
            values = {}
            for line in open("/proc/meminfo", encoding="ascii"):
                key, _, rest = line.partition(":")
                if key in {"MemAvailable", "MemTotal"}:
                    values[key] = int(rest.split()[0]) * 1024
            if "MemTotal" in values and "MemAvailable" in values:
                memory.update(total_bytes=values["MemTotal"], available_bytes=values["MemAvailable"],
                              used_bytes=max(0, values["MemTotal"] - values["MemAvailable"]),
                              method="PROC_MEMINFO_MEMAVAILABLE")
        except (OSError, ValueError, IndexError):
            pass

    disk = shutil.disk_usage(os.path.abspath(os.sep))
    ollama = {"available": False, "models": [], "running_models": None, "endpoint": "http://127.0.0.1:11434/api/tags"}
    try:
        request = urllib.request.Request(ollama["endpoint"], headers={"Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=float(ollama_timeout)) as response:
            payload = json.loads(response.read(1_000_000).decode("utf-8"))
        if isinstance(payload, dict) and isinstance(payload.get("models"), list):
            names = sorted({item.get("name") for item in payload["models"]
                            if isinstance(item, dict) and isinstance(item.get("name"), str)})
            ollama.update(available=True, models=names)
            try:
                ps_request = urllib.request.Request("http://127.0.0.1:11434/api/ps", headers={"Accept": "application/json"})
                with urllib.request.urlopen(ps_request, timeout=float(ollama_timeout)) as ps_response:
                    ps_payload = json.loads(ps_response.read(1_000_000).decode("utf-8"))
                if isinstance(ps_payload, dict) and isinstance(ps_payload.get("models"), list):
                    ollama["running_models"] = [
                        {key: item.get(key) for key in ("name", "size", "size_vram", "expires_at", "context_length")}
                        for item in ps_payload["models"] if isinstance(item, dict)
                    ]
            except Exception:
                ollama["running_models"] = None
    except Exception:
        pass

    return {
        "platform": platform.system(), "architecture": platform.machine(),
        "cpu_logical_count": os.cpu_count(), "load_average_1m_5m_15m": list(os.getloadavg()) if hasattr(os, "getloadavg") else None,
        "memory": memory,
        "disk_root": {"total_bytes": disk.total, "used_bytes": disk.used, "free_bytes": disk.free},
        "ollama": ollama,
        "limitations": [
            "Point-in-time host snapshot; not a sustained workload or capacity test.",
            "CPU load averages are not CPU utilization percentages.",
            "Memory availability is an OS estimate; macOS vm_stat estimate includes free, inactive, speculative, and purgeable pages.",
            "GPU and VRAM utilization are not measured.",
            "Only local Ollama model names, running-model metadata, and endpoint availability are collected; no prompts or model outputs are accessed."
        ]
    }


def build_capacity_report(snapshot: dict[str, Any], registry_integrity: dict[str, Any]) -> dict[str, Any]:
    base = {"engine": "DAR-Z Autonomous Capacity & Resource Intelligence",
            "version": "0.9", "mode": "OBSERVATION_ONLY",
            "safety": {"mutations_performed": 0, "processes_terminated": 0,
                       "model_changes": 0, "routing_changes": 0}}
    if registry_integrity.get("overall") != "PASS":
        report = {**base, "status": "HOLD", "assessment": "UNTRUSTED_EVIDENCE",
                  "snapshot": {}, "limitations": ["Registry integrity did not pass; no capacity snapshot was recorded."]}
    else:
        memory = snapshot.get("memory") or {}
        disk = snapshot.get("disk_root") or {}
        complete = all(isinstance(memory.get(k), int) for k in ("total_bytes", "available_bytes", "used_bytes"))
        disk_ok = all(isinstance(disk.get(k), int) for k in ("total_bytes", "free_bytes", "used_bytes"))
        report = {**base, "status": "PASS" if complete and disk_ok else "INFO",
                  "assessment": "RESOURCE_SNAPSHOT_CAPTURED" if complete and disk_ok else "PARTIAL_RESOURCE_TELEMETRY",
                  "snapshot": snapshot,
                  "telemetry_completeness": {"memory_estimate_available": complete, "disk_available": disk_ok,
                                             "ollama_available": bool((snapshot.get("ollama") or {}).get("available"))},
                  "limitations": snapshot.get("limitations", [])}
    report["digest"] = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
    return report


def capacity_and_record(registry: Any, collector: Callable[[], dict[str, Any]] = collect_host_snapshot) -> dict[str, Any]:
    integrity = registry.verify()
    if integrity.get("overall") != "PASS":
        report = build_capacity_report({}, integrity)
    else:
        report = build_capacity_report(collector(), integrity)
        event = registry.append_event("AGENT_CAPACITY_SNAPSHOT", {
            "version": report["version"], "status": report["status"],
            "assessment": report["assessment"], "digest": report["digest"],
            "telemetry_completeness": report.get("telemetry_completeness", {}),
            "safety": report["safety"]})
        report["event_hash"] = event["event_hash"]
    return report
