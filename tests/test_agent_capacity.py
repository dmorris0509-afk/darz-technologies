import unittest
from tempfile import TemporaryDirectory

from darztech.agent.capacity import build_capacity_report, capacity_and_record


class CapacityIntelligenceTests(unittest.TestCase):
    def snapshot(self):
        return {"platform": "Darwin", "architecture": "arm64", "cpu_logical_count": 10,
                "load_average_1m_5m_15m": [1.0, 0.8, 0.7],
                "memory": {"total_bytes": 1000, "available_bytes": 400, "used_bytes": 600,
                           "method": "TEST"},
                "disk_root": {"total_bytes": 2000, "used_bytes": 500, "free_bytes": 1500},
                "ollama": {"available": True, "models": ["qwen3:8b"]},
                "limitations": ["synthetic test snapshot"]}

    def test_complete_snapshot_passes_and_digest_is_deterministic(self):
        integrity = {"overall": "PASS"}
        a = build_capacity_report(self.snapshot(), integrity)
        b = build_capacity_report(self.snapshot(), integrity)
        self.assertEqual(a["status"], "PASS")
        self.assertEqual(a["digest"], b["digest"])
        self.assertEqual(a["safety"]["mutations_performed"], 0)

    def test_partial_telemetry_is_labeled_info(self):
        report = build_capacity_report({"memory": {}, "disk_root": {}}, {"overall": "PASS"})
        self.assertEqual(report["status"], "INFO")
        self.assertEqual(report["assessment"], "PARTIAL_RESOURCE_TELEMETRY")

    def test_integrity_failure_holds(self):
        report = build_capacity_report(self.snapshot(), {"overall": "FAIL"})
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["snapshot"], {})

    def test_recording_appends_only_snapshot_receipt(self):
        from darztech.store import Registry
        with TemporaryDirectory() as tmp:
            registry = Registry(tmp)
            registry.initialize(seed_demo=False)
            report = capacity_and_record(registry, self.snapshot)
            events = registry.supervisor_events()
            self.assertEqual(events[-1]["event_type"], "AGENT_CAPACITY_SNAPSHOT")
            self.assertEqual(events[-1]["payload"]["digest"], report["digest"])
            self.assertEqual(registry.verify()["overall"], "PASS")


if __name__ == "__main__":
    unittest.main()
