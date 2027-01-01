import unittest
from tempfile import TemporaryDirectory

from darztech.agent.preflight import runtime_preflight
from darztech.store import Registry


def host(available):
    return {
        "memory": {"total_bytes": 16 * 1024**3, "available_bytes": available,
                   "used_bytes": 16 * 1024**3 - available, "method": "TEST"},
        "ollama": {"available": True, "models": [], "running_models": []}
    }


class RuntimePreflightTests(unittest.TestCase):
    def test_healthy_host_allows_agent_execution_and_records_receipt(self):
        with TemporaryDirectory() as tmp:
            registry = Registry(tmp)
            registry.initialize(seed_demo=False)
            report = runtime_preflight(registry, lambda: host(8 * 1024**3))
            self.assertTrue(report["allowed"])
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(registry.supervisor_events()[-1]["event_type"], "AGENT_RESOURCE_PREFLIGHT")
            self.assertEqual(registry.verify()["overall"], "PASS")

    def test_critical_memory_blocks_agent_execution(self):
        with TemporaryDirectory() as tmp:
            registry = Registry(tmp)
            registry.initialize(seed_demo=False)
            report = runtime_preflight(registry, lambda: host(400 * 1024**2))
            self.assertFalse(report["allowed"])
            self.assertEqual(report["status"], "HOLD")
            self.assertEqual(report["assessment"], "CRITICAL_LOW_AVAILABLE_MEMORY")
            self.assertEqual(report["safety"]["processes_terminated"], 0)
            self.assertEqual(report["safety"]["models_unloaded"], 0)

    def test_warning_level_allows_with_advisory(self):
        with TemporaryDirectory() as tmp:
            registry = Registry(tmp)
            registry.initialize(seed_demo=False)
            report = runtime_preflight(registry, lambda: host(1024**3))
            self.assertTrue(report["allowed"])
            self.assertEqual(report["status"], "WARN")
            self.assertTrue(report["recommendations"])

    def test_integrity_failure_blocks_without_sampling_or_appending(self):
        class BrokenRegistry:
            def verify(self):
                return {"overall": "FAIL"}
            def supervisor_events(self, limit=5000):
                raise AssertionError("untrusted history must not be read")
            def append_event(self, *args, **kwargs):
                raise AssertionError("must not append to untrusted chain")
        report = runtime_preflight(BrokenRegistry(), lambda: (_ for _ in ()).throw(
            AssertionError("must not sample untrusted host state")))
        self.assertFalse(report["allowed"])
        self.assertEqual(report["assessment"], "UNTRUSTED_EVIDENCE")


if __name__ == "__main__":
    unittest.main()
