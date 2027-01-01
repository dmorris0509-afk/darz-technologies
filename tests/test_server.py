import json, threading, unittest
from http.server import ThreadingHTTPServer
from tempfile import TemporaryDirectory
from urllib.request import urlopen, Request
from darztech.store import Registry
from darztech.server import make_handler

class ServerTests(unittest.TestCase):
    def test_local_api_and_dashboard(self):
        with TemporaryDirectory() as tmp:
            registry=Registry(tmp); registry.initialize()
            server=ThreadingHTTPServer(("127.0.0.1",0),make_handler(registry))
            thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
            try:
                base=f"http://127.0.0.1:{server.server_port}"
                with urlopen(base+"/api/health") as response:
                    self.assertEqual(json.load(response)["mode"],"local-only")
                with urlopen(base+"/") as response:
                    self.assertIn(b"DAR-Z Technologies",response.read())
                with urlopen(base+"/monitor.html") as response:
                    self.assertIn(b"AGENT HEALTH &amp; GOVERNANCE",response.read())
                req=Request(base+"/api/demo-event",data=b"{}",headers={"Content-Type":"application/json"},method="POST")
                with urlopen(req) as response: self.assertTrue(json.load(response)["created"])
                with urlopen(base+"/api/verify") as response: self.assertEqual(json.load(response)["overall"],"PASS")
                with urlopen(base+"/api/agent/overview") as response:
                    overview=json.load(response)
                    self.assertEqual(overview["mode"],"LOCAL_ONLY")
                    self.assertEqual(overview["operation_count"],0)
                    self.assertEqual(overview["evaluation_status"],"NOT_PERSISTED")
                    self.assertEqual(overview["evaluation_total"],0)
                with urlopen(base+"/api/agent/operations") as response:
                    self.assertEqual(json.load(response)["operations"],[])
                with urlopen(base+"/api/agent/audit-ledger") as response:
                    ledger=json.load(response)
                    self.assertEqual(ledger["status"], "PASS")
                    self.assertFalse(ledger["content_exposed"])
                    self.assertFalse(ledger["execution_authorized"])
                    self.assertEqual(ledger["counts"]["charters"], 0)
                with urlopen(base+"/monitor.html") as response:
                    self.assertIn(b"GOVERNANCE AUDIT LEDGER", response.read())
                with urlopen(base+"/api/agent/constitutional") as response:
                    constitutional=json.load(response)
                    self.assertEqual(constitutional["assessment"]["status"], "HOLD")
                    self.assertIn("NO_CONSTITUTIONAL_CHARTER_REGISTERED", constitutional["assessment"]["issues"])
                    self.assertFalse(constitutional["content_exposed"])
                    self.assertEqual(constitutional["charters"], [])
                    self.assertEqual(constitutional["amendments"], [])
                with urlopen(base+"/monitor.html") as response:
                    self.assertIn(b"CONSTITUTIONAL CONTROL PLANE", response.read())
                with urlopen(base+"/api/agent/knowledge") as response:
                    self.assertEqual(json.load(response)["knowledge"], [])
                with urlopen(base+"/api/agent/research") as response:
                    self.assertIsNone(json.load(response)["latest_discovery"])
                registry.register_evidence(b"PRIVATE SOURCE TEXT MUST NOT APPEAR", "private.txt", "text/plain", "PRIVATE_LOCAL")
                with urlopen(base+"/api/agent/evidence") as response:
                    evidence_api=json.load(response)
                    self.assertEqual(evidence_api["registered_source_count"], 2)
                    self.assertFalse(evidence_api["content_exposed"])
                    self.assertNotIn("passages", evidence_api)
                with urlopen(base+"/api/agent/claims") as response:
                    claims_api=json.load(response)
                    self.assertEqual(claims_api["claims"], [])
                    self.assertFalse(claims_api["content_exposed"])
                with urlopen(base+"/api/agent/consensus") as response:
                    self.assertIsNone(json.load(response)["latest_consensus"])
                with urlopen(base+"/api/agent/evaluations") as response:
                    self.assertEqual(json.load(response)["evaluations"],[])
                with urlopen(base+"/api/agent/failures") as response:
                    self.assertEqual(json.load(response)["failures"],[])
                with urlopen(base+"/api/agent/recovery") as response:
                    self.assertIsNone(json.load(response)["latest_plan"])
                with urlopen(base+"/api/agent/assurance") as response:
                    self.assertIsNone(json.load(response)["latest_cycle"])
                with urlopen(base+"/api/agent/incidents") as response:
                    self.assertIsNone(json.load(response)["latest_report"])
                with urlopen(base+"/api/agent/reliability") as response:
                    self.assertIsNone(json.load(response)["latest_assessment"])
                with urlopen(base+"/api/agent/capacity") as response:
                    self.assertIsNone(json.load(response)["latest_snapshot"])
                with urlopen(base+"/api/agent/preflight") as response:
                    self.assertIsNone(json.load(response)["latest_preflight"])
                with urlopen(base+"/api/agent/resource-guard") as response:
                    self.assertIsNone(json.load(response)["latest_guard"])
                registry.append_event("AGENT_RESOURCE_GUARD", {
                    "version": "1.1", "status": "PASS", "assessment": "RESOURCE_GUARD_CLEAR",
                    "digest": "a" * 64, "signals": [], "policy": {}, "safety": {}})
                with urlopen(base+"/api/agent/resource-guard") as response:
                    self.assertEqual(json.load(response)["latest_guard"]["payload"]["version"], "1.1")
                with urlopen(base+"/api/agent/workload") as response:
                    self.assertIsNone(json.load(response)["latest_workload"])
                registry.append_event("AGENT_WORKLOAD_PERFORMANCE", {
                    "version": "1.0", "status": "PASS", "models_tested": 1,
                    "runs_per_model": 2, "digest": "f" * 64, "model_summaries": []})
                with urlopen(base+"/api/agent/workload") as response:
                    self.assertEqual(json.load(response)["latest_workload"]["payload"]["version"], "1.0")
                registry.append_event("AGENT_CAPACITY_SNAPSHOT", {
                    "version": "0.9", "status": "PASS", "assessment": "RESOURCE_SNAPSHOT_CAPTURED",
                    "digest": "e" * 64})
                with urlopen(base+"/api/agent/capacity") as response:
                    self.assertEqual(json.load(response)["latest_snapshot"]["payload"]["version"], "0.9")
                registry.append_event("AGENT_RELIABILITY_ASSESSMENT", {
                    "version": "0.8", "status": "INFO", "assessment": "INSUFFICIENT_DATA",
                    "digest": "e" * 64, "minimum_data_met": False, "indicator_count": 0,
                    "safety": {"repairs_performed": 0}})
                with urlopen(base+"/api/agent/reliability") as response:
                    self.assertEqual(json.load(response)["latest_assessment"]["payload"]["version"], "0.8")
                registry.append_event("AGENT_INCIDENT_REPORT", {
                    "version": "0.7", "status": "PASS", "mode": "OBSERVATION_ONLY",
                    "digest": "d" * 64, "incident_count": 0, "events_inspected": 0,
                    "safety": {"repairs_performed": 0}})
                with urlopen(base+"/api/agent/incidents") as response:
                    self.assertEqual(json.load(response)["latest_report"]["payload"]["version"], "0.7")
                registry.append_event("AGENT_ASSURANCE_CYCLE", {
                    "version": "0.6", "status": "PASS", "digest": "c" * 64,
                    "checks": {"regression": {"status": "PASS", "cases_passed": 7}},
                    "safety": {"protected_actions_executed": 0, "repairs_performed": 0},
                })
                with urlopen(base+"/api/agent/assurance") as response:
                    cycle = json.load(response)["latest_cycle"]
                    self.assertEqual(cycle["payload"]["checks"]["regression"]["cases_passed"], 7)
                registry.append_event("AGENT_RECOVERY_PLAN", {
                    "version": "0.4", "status": "PLAN_READY", "mode": "PLAN_ONLY",
                    "digest": "b" * 64, "failure_records": 1, "action_count": 1,
                    "hold_actions": 0,
                    "actions": [{"category": "MODEL_TRANSPORT_ERROR",
                                 "action_type": "SAFE_DIAGNOSTIC",
                                 "recommendation": "Check local service reachability."}],
                    "safety": {"mutations_performed": 0, "protected_actions_replayed": 0,
                               "automatic_repairs": 0, "human_approval_required_for_repairs": True},
                })
                with urlopen(base+"/api/agent/recovery") as response:
                    plan = json.load(response)["latest_plan"]
                    self.assertEqual(plan["payload"]["actions"][0]["action_type"], "SAFE_DIAGNOSTIC")
                with urlopen(base+"/monitor.html") as response:
                    self.assertIn(b"Latest recovery plan", response.read())
                registry.record_agent_evaluation(run_id="test-run", status="PASS",
                    checks_passed=4, checks_total=4, evaluation_digest="a"*64)
                with urlopen(base+"/api/agent/evaluations") as response:
                    history=json.load(response)["evaluations"]
                    self.assertEqual(history[0]["payload"]["status"],"PASS")
                with urlopen(base+"/api/agent/overview") as response:
                    self.assertEqual(json.load(response)["evaluation_status"],"RECORDED")
            finally:
                server.shutdown(); server.server_close(); thread.join(timeout=2)

if __name__=="__main__": unittest.main()
