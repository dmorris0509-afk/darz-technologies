import unittest
from tempfile import TemporaryDirectory

from darztech.store import Registry
from darztech.agent.evidence_impact import EvidenceImpactEngine
from darztech.agent.governance_lifecycle import GovernanceLifecycleEngine


class EvidenceImpactTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = EvidenceImpactEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def test_exact_digest_claim_dependency_and_supersession_impact(self):
        source = self.registry.register_evidence(
            b"Source text for a claim.\\n", "source.txt", "text/plain", "PUBLIC_REFERENCE")
        unrelated = self.registry.register_evidence(
            b"Unrelated source.\\n", "unrelated.txt", "text/plain", "PUBLIC_REFERENCE")
        with self.registry.connect() as db:
            db.execute("""CREATE TABLE agent_claims (
                claim_id TEXT PRIMARY KEY, proposition TEXT, stance TEXT, source_digest TEXT,
                source_line INTEGER, passage_digest TEXT, status TEXT, created_at TEXT,
                reviewed_at TEXT, reviewer TEXT, review_note TEXT)""")
            db.execute("INSERT INTO agent_claims VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)",
                       ("claim-1", "A proposition", "SUPPORTS", source["digest"], 1,
                        "a" * 64, "PROPOSED", "2027-01-01T00:00:00+00:00"))
        GovernanceLifecycleEngine(self.registry).evidence_review(
            source["digest"], "operator", "SUPERSEDED", "Marked superseded for impact test.")
        report = self.engine.assess()
        impacted = next(x for x in report["sources"] if x["source_digest"] == source["digest"])
        untouched = next(x for x in report["sources"] if x["source_digest"] == unrelated["digest"])
        self.assertEqual(impacted["dependency_count"], 1)
        self.assertEqual(impacted["dependents"][0]["record_id"], "claim-1")
        self.assertEqual(impacted["impact_status"], "DEPENDENCY_REVIEW_REQUIRED")
        self.assertEqual(untouched["dependency_count"], 0)
        self.assertEqual(report["mutations"]["claims"], 0)
        self.assertFalse(report["execution_authorized"])

    def test_unreviewed_source_is_visible_without_inventing_dependencies(self):
        source = self.registry.register_evidence(
            b"Standalone source.\\n", "standalone.txt", "text/plain", "PUBLIC_REFERENCE")
        report = self.engine.assess()
        item = next(x for x in report["sources"] if x["source_digest"] == source["digest"])
        self.assertEqual(item["latest_human_review_outcome"], "NO_REVIEW_RECEIPT")
        self.assertEqual(item["impact_status"], "DEPENDENCY_REVIEW_STATUS_UNKNOWN")
        self.assertEqual(item["dependency_count"], 0)

    def test_invalid_limit_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.assess(0)


if __name__ == "__main__":
    unittest.main()
