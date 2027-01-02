import unittest
from tempfile import TemporaryDirectory

from darztech.agent.constitutional_audit_ledger import ConstitutionalAuditLedger
from darztech.agent.constitutional_governance import ConstitutionalGovernanceEngine
from darztech.agent.governance_control import GovernanceControlPlane
from darztech.store import Registry


class ConstitutionalAuditLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = ConstitutionalAuditLedger(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def test_empty_registry_returns_clean_audit_ledger(self):
        result = self.engine.assess()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["counts"]["charters"], 0)
        self.assertEqual(result["counts"]["human_decisions"], 0)
        self.assertFalse(result["evidence_content_exposed"])
        self.assertFalse(result["execution_authorized"])
        self.assertTrue(result["ledger_digest"])

    def test_ledger_includes_charter_and_policy_metadata(self):
        source = self.registry.register_evidence(b"Audit ledger source.",
            "audit-source.txt", "text/plain", "PRIVATE_LOCAL")["digest"]
        ConstitutionalGovernanceEngine(self.registry).register("AUDIT-CHARTER", 1,
            "Audit Charter", ["Evidence first"], ["AI workflow"],
            ["AUDIT-POLICY"], source, "operator")
        GovernanceControlPlane(self.registry).register_policy("AUDIT-POLICY", "AI workflow",
            ["Reviewer"], ["human approval"], source, "operator", "Review policy.")
        result = self.engine.assess()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["counts"]["charters"], 1)
        self.assertEqual(result["counts"]["policies"], 1)
        self.assertEqual({x["record_type"] for x in result["entries"]}, {"CHARTER", "POLICY"})
        self.assertIn(source, result["entries"][0]["source_digest"])

    def test_invalid_limit_is_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.assess(0)

    def _event_count(self):
        with self.registry.connect() as db:
            return db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def test_audit_assessment_is_hash_linked(self):
        before = self.registry.verify()["event_count"] if "event_count" in self.registry.verify() else self._event_count()
        result = self.engine.assess()
        after = self.registry.verify()["event_count"] if "event_count" in self.registry.verify() else self._event_count()
        self.assertEqual(after, before + 1)
        self.assertTrue(result["ledger_digest"])


if __name__ == "__main__":
    unittest.main()
