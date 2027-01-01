import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from darztech.store import Registry
from darztech.agent.institutional_readiness import InstitutionalReadinessEngine
from darztech.server import make_handler


class InstitutionalReadinessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = InstitutionalReadinessEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def test_empty_registry_is_incomplete_not_ready(self):
        result = self.engine.assess()
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertIn("NO_CONSTITUTIONAL_CHARTER_REGISTERED", result["blockers"])
        self.assertIn("NO_GOVERNANCE_POLICIES_REGISTERED", result["blockers"])
        self.assertFalse(result["execution_authorized"])
        self.assertFalse(result["source_truth_established"])

    def test_existing_evidence_does_not_imply_governance_readiness(self):
        self.registry.register_evidence(b"sample evidence", "readiness-source.txt", "text/plain", "PUBLIC_DEMO")
        result = self.engine.assess()
        self.assertEqual(result["inventory"]["registered_evidence"], 1)
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertIn("NO_CONSTITUTIONAL_CHARTER_REGISTERED", result["blockers"])

    def test_assessment_is_read_only_and_digest_is_deterministic(self):
        before = len(self.registry.events())
        first = self.engine.assess()
        second = self.engine.assess()
        after = len(self.registry.events())
        self.assertEqual(before, after)
        self.assertEqual(first["report_digest"], second["report_digest"])

    def test_readiness_api_returns_summary_without_component_details(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.registry))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"http://127.0.0.1:{server.server_port}/api/governance/institutional-readiness") as response:
                result = json.load(response)
            self.assertEqual(result["status"], "INCOMPLETE")
            self.assertIn("NO_GOVERNANCE_POLICIES_REGISTERED", result["blockers"])
            self.assertNotIn("component_assessments", result)
            self.assertFalse(result["component_details_exposed"])
            self.assertFalse(result["execution_authorized"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
