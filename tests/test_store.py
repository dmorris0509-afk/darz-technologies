import hashlib, tempfile, unittest
from darztech.store import Registry

class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.registry=Registry(self.temp.name)
        self.registry.initialize(seed_demo=False)
    def tearDown(self): self.temp.cleanup()
    def test_first_event_links_to_genesis(self):
        event=self.registry.append_event("TEST",{"safe":True})
        self.assertEqual(event["previous_hash"],"GENESIS")
        self.assertEqual(self.registry.verify()["overall"],"PASS")
    def test_evidence_content_addressed(self):
        content=b"test evidence bytes"
        record=self.registry.register_evidence(content,"proof.txt","text/plain")
        self.assertEqual(record["digest"],hashlib.sha256(content).hexdigest())
        self.assertEqual(self.registry.verify()["overall"],"PASS")
    def test_chain_detects_payload_tampering(self):
        self.registry.append_event("TEST",{"outcome":"HOLD"})
        with self.registry.connect() as db:
            db.execute("UPDATE events SET payload_json=? WHERE seq=1",('{"outcome":"PERMIT"}',))
        self.assertEqual(self.registry.verify()["overall"],"FAIL")
    def test_demo_is_explicitly_held(self):
        result=self.registry.add_demo_record()
        self.assertEqual(result["event"]["payload"]["finding"],"HOLD")
        self.assertFalse(result["event"]["payload"]["execution_permitted"])
        self.assertEqual(self.registry.verify()["overall"],"PASS")

if __name__=="__main__": unittest.main()
