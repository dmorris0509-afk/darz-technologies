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
                with urlopen(base+"/api/agent/evaluations") as response:
                    self.assertEqual(json.load(response)["evaluations"],[])
                with urlopen(base+"/api/agent/failures") as response:
                    self.assertEqual(json.load(response)["failures"],[])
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
