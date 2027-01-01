import unittest
from tempfile import TemporaryDirectory

from darztech.agent.resource_guard import build_resource_guard_report, resource_guard_and_record
from darztech.store import Registry


def snapshot(available=8 * 1024 * 1024 * 1024, total=16 * 1024 * 1024 * 1024):
    return {
        "memory": {"total_bytes": total, "available_bytes": available,
                   "used_bytes": total - available, "method": "TEST"},
        "ollama": {"available": True, "models": ["qwen3:8b"],
                   "running_models": [{"name": "qwen3:8b", "size": 5_000_000_000,
                                       "size_vram": 0, "context_length": 8192}]}
    }


class ResourceGuardTests(unittest.TestCase):
    def test_healthy_memory_passes_and_reports_residency(self):
        report = build_resource_guard_report(snapshot(), {"overall": "PASS"})
        self.assertEqual(report["status"], "PASS")
        self.assertIn("OLLAMA_RESIDENCY_OBSERVED", [x["code"] for x in report["signals"]])
        self.assertEqual(report["safety"]["models_unloaded"], 0)

    def test_low_memory_warns(self):
        report = build_resource_guard_report(snapshot(available=1024 * 1024 * 1024),
                                             {"overall": "PASS"})
        self.assertEqual(report["status"], "WARN")
        self.assertEqual(report["assessment"], "ELEVATED_MEMORY_PRESSURE_INDICATOR")

    def test_critical_memory_holds(self):
        report = build_resource_guard_report(snapshot(available=400 * 1024 * 1024),
                                             {"overall": "PASS"})
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["assessment"], "CRITICAL_LOW_AVAILABLE_MEMORY")

    def test_missing_memory_telemetry_warns(self):
        report = build_resource_guard_report({"memory": {}, "ollama": {}}, {"overall": "PASS"})
        self.assertEqual(report["status"], "WARN")
        self.assertEqual(report["assessment"], "MEMORY_TELEMETRY_UNAVAILABLE")

    def test_integrity_failure_holds_without_snapshot(self):
        report = build_resource_guard_report(snapshot(), {"overall": "FAIL"})
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["signals"], [])

    def test_recording_is_hash_linked_and_observational(self):
        with TemporaryDirectory() as tmp:
            registry = Registry(tmp)
            registry.initialize(seed_demo=False)
            report = resource_guard_and_record(registry, lambda: snapshot())
            event = registry.supervisor_events()[-1]
            self.assertEqual(event["event_type"], "AGENT_RESOURCE_GUARD")
            self.assertEqual(event["payload"]["digest"], report["digest"])
            self.assertEqual(registry.verify()["overall"], "PASS")
            self.assertEqual(report["safety"]["processes_terminated"], 0)


if __name__ == "__main__":
    unittest.main()
