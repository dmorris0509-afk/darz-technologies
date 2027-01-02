import unittest

from darztech.agent.routing import choose_model, route_and_record


def event(seq, summaries):
    return {"seq": seq, "event_hash": f"{seq:064x}",
            "payload": {"model_summaries": summaries}}


class AdaptiveRoutingTests(unittest.TestCase):
    def test_fast_response_chooses_lowest_latency_passing_model(self):
        report = event(3, [
            {"model": "qwen3:8b", "cases": [{"case": "final_response", "passed": True, "latency_ms": 9000}]},
            {"model": "llama3.2:3b", "cases": [{"case": "final_response", "passed": True, "latency_ms": 1200}]},
        ])
        result = choose_model("fast_response", [report])
        self.assertEqual(result["model"], "llama3.2:3b")
        self.assertEqual(result["status"], "ROUTED")

    def test_tool_call_requires_tool_call_pass(self):
        report = event(4, [
            {"model": "gemma3:12b", "cases": [{"case": "tool_call_shape", "passed": False, "latency_ms": 500}]},
            {"model": "qwen3:8b", "cases": [{"case": "tool_call_shape", "passed": True, "latency_ms": 9000}]},
        ])
        self.assertEqual(choose_model("tool_call", [report])["model"], "qwen3:8b")

    def test_structured_json_does_not_route_to_failure(self):
        report = event(5, [
            {"model": "gemma3:12b", "cases": [{"case": "structured_json", "passed": False, "latency_ms": 100}]},
        ])
        self.assertEqual(choose_model("structured_json", [report])["status"], "UNVERIFIED")

    def test_missing_evidence_fails_closed(self):
        self.assertEqual(choose_model("tool_call", [])["status"], "UNVERIFIED")

    def test_newest_evidence_wins_per_model(self):
        older = event(1, [{"model": "qwen3:8b", "cases": [{"case": "tool_call_shape", "passed": True, "latency_ms": 100}]}])
        newer = event(2, [{"model": "qwen3:8b", "cases": [{"case": "tool_call_shape", "passed": False, "latency_ms": 90}]}])
        self.assertEqual(choose_model("tool_call", [newer, older])["status"], "UNVERIFIED")


    def test_route_and_record_persists_evidence_reference(self):
        class FakeRegistry:
            def __init__(self):
                self.events = []
            def agent_model_benchmarks(self):
                return [event(7, [{"model": "llama3.2:3b",
                                   "cases": [{"case": "tool_call_shape", "passed": True, "latency_ms": 12}]}])]
            def append_event(self, event_type, payload):
                self.events.append((event_type, payload))
                return {"event_hash": "f" * 64}
        registry = FakeRegistry()
        result = route_and_record(registry, "tool_call")
        self.assertEqual(result["status"], "ROUTED")
        self.assertEqual(result["route_event_hash"], "f" * 64)
        self.assertEqual(registry.events[0][0], "AGENT_MODEL_ROUTE")
        self.assertEqual(registry.events[0][1]["evidence_event_hash"], f"{7:064x}")

    def test_unverified_route_does_not_persist_route_event(self):
        class FakeRegistry:
            def agent_model_benchmarks(self):
                return []
            def append_event(self, *args):
                raise AssertionError("unverified route must not be recorded as a selection")
        self.assertEqual(route_and_record(FakeRegistry(), "tool_call")["status"], "UNVERIFIED")

    def test_rejects_unknown_task(self):
        with self.assertRaises(ValueError):
            choose_model("shell_access", [])


if __name__ == "__main__":
    unittest.main()
