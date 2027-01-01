import unittest
from tempfile import TemporaryDirectory

from darztech.agent.orchestration import orchestrate_tasks
from darztech.store import Registry


class RuntimeOrchestrationTests(unittest.TestCase):
    def make_registry(self, tmp):
        registry = Registry(tmp)
        registry.initialize(seed_demo=False)
        return registry

    def test_tasks_run_serially_and_receipt_is_hash_linked(self):
        with TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            order = []
            def runner(task):
                order.append(task)
                return {"status": "COMPLETED", "run_id": f"run-{len(order)}",
                        "event_hash": f"hash-{len(order)}", "trace_digest": "trace"}
            report = orchestrate_tasks(registry, ["first", "second"], runner,
                                       lambda: {"allowed": True, "status": "PASS"})
            self.assertEqual(order, ["first", "second"])
            self.assertEqual(report["status"], "COMPLETED")
            self.assertEqual(report["tasks_completed"], 2)
            self.assertEqual(report["tasks_remaining"], 0)
            self.assertEqual(registry.supervisor_events()[-1]["event_type"],
                             "AGENT_ORCHESTRATION_RECEIPT")
            self.assertEqual(registry.verify()["overall"], "PASS")

    def test_preflight_hold_stops_before_task_and_counts_it_remaining(self):
        with TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            called = []
            report = orchestrate_tasks(registry, ["one", "two"],
                                       lambda task: called.append(task) or {"status": "COMPLETED"},
                                       lambda: {"allowed": False, "status": "HOLD",
                                                "assessment": "LOW_MEMORY"})
            self.assertEqual(called, [])
            self.assertEqual(report["status"], "HOLD")
            self.assertEqual(report["tasks_started"], 0)
            self.assertEqual(report["tasks_remaining"], 2)
            self.assertEqual(report["receipts"][0]["status"], "NOT_STARTED")

    def test_failed_task_stops_remaining_work(self):
        with TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            called = []
            def runner(task):
                called.append(task)
                return {"status": "HOLD", "run_id": "held"}
            report = orchestrate_tasks(registry, ["one", "two", "three"], runner,
                                       lambda: {"allowed": True, "status": "PASS"})
            self.assertEqual(called, ["one"])
            self.assertEqual(report["tasks_completed"], 0)
            self.assertEqual(report["tasks_remaining"], 2)
            self.assertEqual(report["status"], "HOLD")

    def test_task_count_and_empty_tasks_are_bounded(self):
        with TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            with self.assertRaises(ValueError):
                orchestrate_tasks(registry, [], lambda task: {"status": "COMPLETED"})
            with self.assertRaises(ValueError):
                orchestrate_tasks(registry, [""] , lambda task: {"status": "COMPLETED"})
            with self.assertRaises(ValueError):
                orchestrate_tasks(registry, [str(i) for i in range(11)],
                                  lambda task: {"status": "COMPLETED"})

    def test_non_object_runner_response_rejected(self):
        with TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            with self.assertRaises(TypeError):
                orchestrate_tasks(registry, ["one"], lambda task: "bad",
                                  lambda: {"allowed": True})


if __name__ == "__main__":
    unittest.main()
