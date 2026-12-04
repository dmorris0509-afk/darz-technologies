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
                req=Request(base+"/api/demo-event",data=b"{}",headers={"Content-Type":"application/json"},method="POST")
                with urlopen(req) as response: self.assertTrue(json.load(response)["created"])
                with urlopen(base+"/api/verify") as response: self.assertEqual(json.load(response)["overall"],"PASS")
            finally:
                server.shutdown(); server.server_close(); thread.join(timeout=2)

if __name__=="__main__": unittest.main()
