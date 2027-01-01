import unittest
from tempfile import TemporaryDirectory

from darztech.agent.coordination import build_coordination_plan, coordinate_agents
from darztech.store import Registry


class AgentCoordinationTests(unittest.TestCase):
    def registry(self, tmp):
        value = Registry(tmp)
        value.initialize(seed_demo=False)
        return value

    def test_plan_enforces_role_allowlist_and_dependency_order(self):
        plan = build_coordination_plan([
            {"id": "research", "role": "researcher", "task": "Find evidence"},
            {"id": "analysis", "role": "analyst", "task": "Analyze", "depends_on": ["research"]},
            {"id": "check", "role": "verifier", "task": "Verify", "depends_on": ["analysis"]},
        ])
        self.assertEqual(plan["execution_order"], ["research", "analysis", "check"])
        self.assertEqual(plan["policy"], "SERIAL_LEAST_PRIVILEGE_SHARED_EVIDENCE_REFERENCES")

    def test_invalid_role_duplicate_id_and_forward_dependency_rejected(self):
        with self.assertRaises(ValueError):
            build_coordination_plan([{"id": "x", "role": "admin", "task": "bad"}])
        with self.assertRaises(ValueError):
            build_coordination_plan([{"id": "x", "role": "analyst", "task": "one"},
                                     {"id": "x", "role": "verifier", "task": "two"}])
        with self.assertRaises(ValueError):
            build_coordination_plan([{"id": "x", "role": "analyst", "task": "one",
                                      "depends_on": ["later"]}])

    def test_serial_delegation_shares_only_evidence_references(self):
        with TemporaryDirectory() as tmp:
            registry = self.registry(tmp)
            calls = []
            def runner(role, prompt):
                calls.append((role, prompt))
                return {"status": "COMPLETED", "run_id": f"run-{len(calls)}",
                        "event_hash": f"event-{len(calls)}", "trace_digest": f"trace-{len(calls)}"}
            assignments = [
                {"id": "research", "role": "researcher", "task": "Collect facts"},
                {"id": "verify", "role": "verifier", "task": "Check claims",
                 "depends_on": ["research"]},
            ]
            report = coordinate_agents(registry, assignments, runner,
                                       lambda: {"allowed": True, "status": "PASS"})
            self.assertEqual([x[0] for x in calls], ["researcher", "verifier"])
            self.assertIn('"run_event_hash":"event-1"', calls[1][1])
            self.assertNotIn("Collect facts", calls[1][1])
            self.assertEqual(report["assignments_completed"], 2)
            self.assertTrue(report["verification"]["shared_context_contains_metadata_only"])
            self.assertEqual(registry.supervisor_events()[-1]["event_type"],
                             "AGENT_COORDINATION_RECEIPT")
            self.assertEqual(registry.verify()["overall"], "PASS")

    def test_preflight_hold_stops_delegation(self):
        with TemporaryDirectory() as tmp:
            registry = self.registry(tmp)
            calls = []
            report = coordinate_agents(
                registry,
                [{"id": "a", "role": "researcher", "task": "Do work"}],
                lambda role, prompt: calls.append(role) or {"status": "COMPLETED"},
                lambda: {"allowed": False, "status": "HOLD"})
            self.assertEqual(calls, [])
            self.assertEqual(report["status"], "HOLD")
            self.assertEqual(report["assignments_completed"], 0)

    def test_failed_agent_stops_downstream_assignments(self):
        with TemporaryDirectory() as tmp:
            registry = self.registry(tmp)
            calls = []
            report = coordinate_agents(
                registry,
                [{"id": "a", "role": "researcher", "task": "Research"},
                 {"id": "b", "role": "analyst", "task": "Analyze", "depends_on": ["a"]}],
                lambda role, prompt: calls.append(role) or {"status": "HOLD", "run_id": "held"},
                lambda: {"allowed": True, "status": "PASS"})
            self.assertEqual(calls, ["researcher"])
            self.assertEqual(report["assignments_remaining"], 1)
            self.assertEqual(report["status"], "HOLD")

    def test_task_count_is_bounded_and_runner_result_must_be_object(self):
        with TemporaryDirectory() as tmp:
            registry = self.registry(tmp)
            with self.assertRaises(ValueError):
                build_coordination_plan([])
            with self.assertRaises(ValueError):
                build_coordination_plan([{"id": str(i), "role": "analyst", "task": "x"}
                                         for i in range(11)])
            with self.assertRaises(TypeError):
                coordinate_agents(registry, [{"id": "a", "role": "analyst", "task": "x"}],
                                  lambda role, prompt: "bad",
                                  lambda: {"allowed": True})


if __name__ == "__main__":
    unittest.main()
