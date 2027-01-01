import unittest
from tempfile import TemporaryDirectory

from darztech.agent.reliability import build_reliability_report, reliability_and_record
from darztech.store import Registry


def event(seq, kind="AGENT_FAILURE", category="MODEL_TRANSPORT_ERROR", payload=None):
    body = payload if payload is not None else {"category": category}
    return {"seq": seq, "event_type": kind, "payload": body,
            "occurred_at": f"2027-01-01T00:{seq:02d}:00Z",
            "event_hash": f"{seq:064x}"}


class ReliabilityIntelligenceTests(unittest.TestCase):
    def integrity(self, status="PASS"):
        return {"overall": status, "chain_valid": status == "PASS"}

    def test_increasing_signal_is_flagged_without_probability_claim(self):
        events = [event(1, "OTHER"), event(2, "OTHER"), event(3, "OTHER"),
                  event(4, "OTHER"), event(5), event(6), event(7), event(8)]
        report = build_reliability_report(events, self.integrity())
        item = report["indicators"][0]
        self.assertEqual(report["assessment"], "ELEVATED_OBSERVED_SIGNAL")
        self.assertEqual(item["trend"], "INCREASING_SIGNAL")
        self.assertIn("not a probability", item["interpretation"])

    def test_decreasing_signal_is_not_elevated(self):
        events = [event(1), event(2), event(3), event(4),
                  event(5, "OTHER"), event(6, "OTHER"), event(7, "OTHER"), event(8, "OTHER")]
        report = build_reliability_report(events, self.integrity())
        self.assertEqual(report["indicators"][0]["trend"], "DECREASING_SIGNAL")
        self.assertEqual(report["assessment"], "NO_INCREASING_SIGNAL_DETECTED")

    def test_insufficient_history_does_not_make_forecast(self):
        report = build_reliability_report([event(1), event(2)], self.integrity())
        self.assertEqual(report["assessment"], "INSUFFICIENT_DATA")
        self.assertFalse(report["minimum_data_met"])

    def test_no_signals_has_no_indicators(self):
        report = build_reliability_report([event(i, "OTHER") for i in range(1, 10)],
                                          self.integrity())
        self.assertEqual(report["indicators"], [])
        self.assertEqual(report["assessment"], "INSUFFICIENT_DATA")

    def test_supervisor_and_assurance_signals_are_included(self):
        events = [event(1, "AGENT_SUPERVISOR_REPORT",
                        payload={"metrics": {"failed_evaluations": 1}, "warning_alerts": 1}),
                  event(2, "AGENT_ASSURANCE_CYCLE",
                        payload={"status": "WARN"})]
        report = build_reliability_report(events, self.integrity())
        self.assertEqual({item["category"] for item in report["indicators"]},
                         {"FAILED_EVALUATIONS", "SUPERVISOR_WARNINGS", "ASSURANCE_WARN"})

    def test_integrity_failure_holds_without_assessment(self):
        report = build_reliability_report([event(1)], self.integrity("FAIL"))
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["indicators"], [])

    def test_digest_is_deterministic(self):
        events = [event(i) for i in range(1, 9)]
        self.assertEqual(build_reliability_report(events, self.integrity())["digest"],
                         build_reliability_report(events, self.integrity())["digest"])

    def test_recording_adds_assessment_receipt_only(self):
        with TemporaryDirectory() as tmp:
            registry = Registry(tmp)
            registry.initialize(seed_demo=False)
            for i in range(1, 9):
                registry.append_event("AGENT_FAILURE", {"category": "MODEL_TRANSPORT_ERROR"})
            before = len(registry.supervisor_events())
            report = reliability_and_record(registry)
            events = registry.supervisor_events()
            self.assertEqual(len(events), before + 1)
            self.assertEqual(events[-1]["event_type"], "AGENT_RELIABILITY_ASSESSMENT")
            self.assertEqual(report["safety"]["repairs_performed"], 0)
            self.assertEqual(registry.verify()["overall"], "PASS")


if __name__ == "__main__":
    unittest.main()
