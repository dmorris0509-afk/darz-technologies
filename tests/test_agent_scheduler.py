import unittest
from tempfile import TemporaryDirectory

from darztech.agent.scheduler import run_assurance_cycle, run_scheduler
from darztech.store import Registry


class AssuranceSchedulerTests(unittest.TestCase):
    def make_registry(self, tmp):
        registry = Registry(tmp)
        registry.initialize(seed_demo=False)
        return registry

    def test_cycle_runs_bounded_checks_and_records_receipt(self):
        with TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            report = run_assurance_cycle(registry)
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["checks"]["regression"]["cases_passed"], 7)
            self.assertEqual(report["safety"]["protected_actions_executed"], 0)
            self.assertEqual(report["safety"]["repairs_performed"], 0)
            events = registry.supervisor_events()
            self.assertIn("AGENT_ASSURANCE_CYCLE", [item["event_type"] for item in events])

    def test_integrity_failure_holds_without_appending(self):
        with TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            registry.append_event("TEST_EVENT", {"ok": True})
            with registry.connect() as db:
                db.execute("UPDATE events SET payload_json = ? WHERE seq = 1", ('{"tampered":true}',))
            before = len(registry.supervisor_events())
            report = run_assurance_cycle(registry)
            self.assertEqual(report["status"], "HOLD")
            self.assertEqual(report["checks"]["regression"], "NOT_RUN")
            self.assertEqual(len(registry.supervisor_events()), before)

    def test_scheduler_respects_cycle_limit(self):
        with TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            sleeps = []
            reports = run_scheduler(registry, interval_seconds=60, cycles=2,
                                    sleep_fn=lambda seconds: sleeps.append(seconds))
            self.assertEqual(len(reports), 2)
            self.assertEqual(sleeps, [60])

    def test_scheduler_rejects_unsafe_interval(self):
        with TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            with self.assertRaises(ValueError):
                run_scheduler(registry, interval_seconds=5, cycles=1)

    def test_scheduler_rejects_zero_cycles(self):
        with TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            with self.assertRaises(ValueError):
                run_scheduler(registry, interval_seconds=60, cycles=0)


if __name__ == "__main__":
    unittest.main()
