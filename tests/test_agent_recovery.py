import unittest

from darztech.agent.recovery import build_recovery_plan


def event(seq, category):
    return {"seq": seq, "event_type": "AGENT_FAILURE",
            "payload": {"category": category, "run_id": "synthetic"}}


class RecoveryPlanTests(unittest.TestCase):
    def integrity(self, status="PASS"):
        return {"overall": status, "chain_valid": status == "PASS"}

    def test_known_transport_failure_gets_safe_diagnostic(self):
        plan = build_recovery_plan([event(1, "MODEL_TRANSPORT_ERROR")], self.integrity())
        self.assertEqual(plan["status"], "PLAN_READY")
        self.assertEqual(plan["actions"][0]["action_type"], "SAFE_DIAGNOSTIC")

    def test_tool_policy_failure_requires_human_review(self):
        plan = build_recovery_plan([event(1, "TOOL_POLICY_OR_ARGUMENT_DENIAL")], self.integrity())
        self.assertEqual(plan["actions"][0]["action_type"], "HUMAN_REVIEW")

    def test_unknown_failure_holds(self):
        plan = build_recovery_plan([event(1, "UNRECOGNIZED")], self.integrity())
        self.assertEqual(plan["status"], "HOLD")
        self.assertEqual(plan["actions"][0]["action_type"], "HOLD")

    def test_integrity_failure_stops_all_recovery(self):
        plan = build_recovery_plan([event(1, "MODEL_TRANSPORT_ERROR")], self.integrity("FAIL"))
        self.assertEqual(plan["status"], "HOLD")
        self.assertEqual(len(plan["actions"]), 1)
        self.assertEqual(plan["actions"][0]["category"], "REGISTRY_INTEGRITY_FAILURE")

    def test_empty_history_is_noop(self):
        plan = build_recovery_plan([], self.integrity())
        self.assertEqual(plan["status"], "PLAN_READY")
        self.assertEqual(plan["actions"][0]["action_type"], "NO_OP")

    def test_plan_never_performs_mutations_or_replays(self):
        plan = build_recovery_plan([event(1, "MALFORMED_TOOL_CALL")], self.integrity())
        self.assertEqual(plan["safety"]["mutations_performed"], 0)
        self.assertEqual(plan["safety"]["protected_actions_replayed"], 0)
        self.assertEqual(plan["safety"]["automatic_repairs"], 0)


if __name__ == "__main__":
    unittest.main()
