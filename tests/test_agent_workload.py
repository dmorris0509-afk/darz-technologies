import unittest
from tempfile import TemporaryDirectory

from darztech.agent.workload import run_workload, workload_and_record
from darztech.store import Registry


class FakeModel:
    def __init__(self, fail=False):
        self.fail = fail
    def complete(self, messages, tools):
        if self.fail:
            raise TimeoutError("synthetic timeout")
        return {"content": "READY"}


def telemetry():
    return {"memory": {"total_bytes": 1000, "available_bytes": 400,
                       "used_bytes": 600, "method": "TEST"}}


class WorkloadPerformanceTests(unittest.TestCase):
    def test_repeated_workload_reports_latency_and_memory_delta(self):
        count = {"value": 0}
        def sample():
            count["value"] += 1
            return {"memory": {"total_bytes": 1000, "available_bytes": 400-count["value"],
                               "used_bytes": 600+count["value"], "method": "TEST"}}
        report = run_workload(["local-test"], 3, collector=sample,
                              complete_factory=lambda name, timeout: FakeModel())
        item = report["results"][0]
        self.assertEqual(item["runs_succeeded"], 3)
        self.assertEqual(item["status"], "PASS")
        self.assertIsNotNone(item["latency_ms"]["median"])
        self.assertEqual(item["memory_delta_used_bytes"], 1)
        self.assertEqual(report["safety"]["routing_changes"], 0)

    def test_failed_runs_are_reported_without_retry(self):
        report = run_workload(["local-test"], 2, collector=telemetry,
                              complete_factory=lambda name, timeout: FakeModel(True))
        self.assertEqual(report["status"], "PARTIAL_OR_FAIL")
        self.assertEqual(report["results"][0]["runs_failed"], 2)

    def test_input_bounds(self):
        for models, runs, timeout in [([], 1, 10), (["a"]*7, 1, 10),
                                      (["a", "a"], 1, 10), (["a"], 0, 10),
                                      (["a"], 6, 10), (["a"], 1, 0.5)]:
            with self.subTest(models=models, runs=runs), self.assertRaises(ValueError):
                run_workload(models, runs, timeout, collector=telemetry,
                             complete_factory=lambda name, limit: FakeModel())

    def test_receipt_persists_compact_metadata_only(self):
        with TemporaryDirectory() as tmp:
            registry = Registry(tmp)
            registry.initialize(seed_demo=False)
            report = workload_and_record(registry, ["local-test"], 1, collector=telemetry,
                                          complete_factory=lambda name, timeout: FakeModel())
            event = registry.supervisor_events()[-1]
            self.assertEqual(event["event_type"], "AGENT_WORKLOAD_PERFORMANCE")
            self.assertEqual(event["payload"]["digest"], report["digest"])
            self.assertNotIn("prompt", str(event["payload"]).lower())
            self.assertEqual(registry.verify()["overall"], "PASS")


if __name__ == "__main__":
    unittest.main()
