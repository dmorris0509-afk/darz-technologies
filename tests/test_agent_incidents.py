import unittest
from tempfile import TemporaryDirectory

from darztech.agent.incidents import build_incident_report, incidents_and_record
from darztech.store import Registry


def ev(seq, kind, payload, stamp=None):
    return {"seq": seq, "event_type": kind, "payload": payload,
            "occurred_at": stamp or f"2027-01-01T00:0{seq}:00Z",
            "event_hash": f"{seq:064x}"}


class IncidentIntelligenceTests(unittest.TestCase):
    def integrity(self, status="PASS"):
        return {"overall": status, "chain_valid": status == "PASS"}

    def test_repeated_failures_are_correlated_with_source_hashes(self):
        events = [ev(1, "AGENT_FAILURE", {"category": "MODEL_TRANSPORT_ERROR"}),
                  ev(2, "AGENT_FAILURE", {"category": "MODEL_TRANSPORT_ERROR"}),
                  ev(3, "AGENT_RECOVERY_PLAN", {"actions": [
                      {"category": "MODEL_TRANSPORT_ERROR", "action_type": "SAFE_DIAGNOSTIC"}]})]
        report = build_incident_report(events, self.integrity())
        item = report["incidents"][0]
        self.assertEqual(report["status"], "WARN")
        self.assertEqual(item["recorded_failure_count"], 2)
        self.assertEqual(item["correlated_signal_count"], 3)
        self.assertEqual(len(item["source_event_hashes"]), 3)
        self.assertIn("does not establish causation", item["interpretation"])

    def test_empty_history_has_no_synthetic_incident(self):
        report = build_incident_report([], self.integrity())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["incidents"], [])
        self.assertEqual(report["incident_count"], 0)

    def test_supervisor_and_assurance_signals_are_correlated(self):
        events = [
            ev(1, "AGENT_SUPERVISOR_REPORT", {"metrics": {"failed_evaluations": 1},
                                                "warning_alerts": 1}),
            ev(2, "AGENT_ASSURANCE_CYCLE", {"status": "WARN"}),
        ]
        report = build_incident_report(events, self.integrity())
        self.assertEqual({x["category"] for x in report["incidents"]},
                         {"FAILED_EVALUATIONS", "SUPERVISOR_WARNINGS", "ASSURANCE_WARN"})

    def test_unknown_event_types_are_ignored(self):
        report = build_incident_report([ev(1, "UNRECOGNIZED_EVENT", {"category": "x"})],
                                       self.integrity())
        self.assertEqual(report["incidents"], [])

    def test_integrity_failure_holds_without_incident_claims(self):
        report = build_incident_report(
            [ev(1, "AGENT_FAILURE", {"category": "MODEL_TRANSPORT_ERROR"})],
            self.integrity("FAIL"))
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["incidents"], [])

    def test_digest_is_deterministic(self):
        events = [ev(1, "AGENT_FAILURE", {"category": "MALFORMED_TOOL_CALL"})]
        a = build_incident_report(events, self.integrity())
        b = build_incident_report(events, self.integrity())
        self.assertEqual(a["digest"], b["digest"])

    def test_recording_appends_only_report_receipt(self):
        with TemporaryDirectory() as tmp:
            registry = Registry(tmp)
            registry.initialize(seed_demo=False)
            registry.append_event("AGENT_FAILURE", {"category": "MODEL_TRANSPORT_ERROR"})
            before = len(registry.supervisor_events())
            report = incidents_and_record(registry)
            events = registry.supervisor_events()
            self.assertEqual(len(events), before + 1)
            self.assertEqual(events[-1]["event_type"], "AGENT_INCIDENT_REPORT")
            self.assertEqual(report["safety"]["repairs_performed"], 0)
            self.assertEqual(registry.verify()["overall"], "PASS")


if __name__ == "__main__":
    unittest.main()
