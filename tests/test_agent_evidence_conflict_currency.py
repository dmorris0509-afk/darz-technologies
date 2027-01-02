import unittest
from tempfile import TemporaryDirectory
from darztech.store import Registry
from darztech.agent.evidence_conflict_currency import EvidenceConflictCurrencyEngine
from darztech.agent.governance_lifecycle import GovernanceLifecycleEngine


class EvidenceConflictCurrencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.engine = EvidenceConflictCurrencyEngine(self.registry)

    def tearDown(self):
        self.tmp.cleanup()

    def test_explicit_structured_conflict_is_flagged_with_exact_source_refs(self):
        a = self.registry.register_evidence(
            b"CLAIM [SUPPORTS]: human approval is required for consequential actions\n",
            "source-a.txt", "text/plain", "PUBLIC_REFERENCE")
        b = self.registry.register_evidence(
            b"CLAIM [REFUTES]: human approval is required for consequential actions\n",
            "source-b.txt", "text/plain", "PUBLIC_REFERENCE")
        report = self.engine.assess()
        self.assertEqual(report["explicit_conflict_count"], 1)
        conflict = report["explicit_conflicts"][0]
        self.assertEqual(conflict["status"], "CONFLICT_FLAG_FOR_HUMAN_REVIEW")
        self.assertEqual(conflict["supporting_refs"][0]["source_digest"], a["digest"])
        self.assertEqual(conflict["refuting_refs"][0]["source_digest"], b["digest"])
        self.assertEqual(report["source_currency"], "NOT_ESTABLISHED")

    def test_operator_supersession_label_is_reported_not_inferred(self):
        source = self.registry.register_evidence(b"Historical policy note.\n",
            "old-policy.txt", "text/plain", "PUBLIC_REFERENCE")
        GovernanceLifecycleEngine(self.registry).evidence_review(
            source["digest"], "operator", "SUPERSEDED", "Operator marked this source superseded.")
        report = self.engine.assess()
        item = next(x for x in report["sources"] if x["source_digest"] == source["digest"])
        self.assertEqual(item["supersession_status"], "MARKED_SUPERSEDED")
        self.assertEqual(report["superseded_source_count"], 1)

    def test_assessment_does_not_mutate_evidence_or_lifecycle_records(self):
        self.registry.register_evidence(b"Simple reference.\n", "reference.txt",
            "text/plain", "PUBLIC_REFERENCE")
        before = len(self.registry.events(100))
        report = self.engine.assess()
        after = len(self.registry.events(100))
        self.assertEqual(after, before + 2)  # bounded evidence inspection + assessment receipts only
        self.assertEqual(report["mutations"]["evidence"], 0)
        self.assertEqual(report["mutations"]["reviews"], 0)
        self.assertEqual(report["mutations"]["claims"], 0)
        self.assertEqual(report["mutations"]["knowledge"], 0)

    def test_rejects_invalid_age_and_limit(self):
        with self.assertRaises(ValueError):
            self.engine.assess(0, 10)
        with self.assertRaises(ValueError):
            self.engine.assess(90, 501)


if __name__ == "__main__":
    unittest.main()
