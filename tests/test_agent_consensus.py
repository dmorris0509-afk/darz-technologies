import json
import unittest
from tempfile import TemporaryDirectory

from darztech.agent.consensus import assess_consensus
from darztech.store import Registry


class AgentConsensusTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.registry = Registry(self.tmp.name)
        self.registry.initialize(seed_demo=False)
        self.runs = []
        for index in range(3):
            run_id = f"run-{index}"
            event = self.registry.append_event("AGENT_RUN_RECEIPT", {
                "run_id": run_id, "status": "COMPLETED", "reason": "synthetic test receipt"})
            self.runs.append((run_id, event["event_hash"]))

    def tearDown(self):
        self.tmp.cleanup()

    def finding(self, index, stance, proposition="The registry verifies successfully."):
        run_id, run_hash = self.runs[index]
        return {"agent_id": f"agent-{index}", "run_id": run_id,
                "run_event_hash": run_hash, "role": "verifier",
                "status": "COMPLETED", "proposition": proposition,
                "stance": stance, "evidence_refs": [run_hash]}

    def test_two_independent_agents_support_is_corroboration_not_proof(self):
        report = assess_consensus(self.registry, [
            self.finding(0, "SUPPORTS"), self.finding(1, "SUPPORTS")])
        claim = report["claims_assessed"][0]
        self.assertEqual(claim["outcome"], "CORROBORATED")
        self.assertEqual(claim["confidence_label"], "MULTI_AGENT_CORROBORATION")
        self.assertEqual(claim["independent_agent_count"], 2)
        self.assertIn("Agent agreement is corroboration, not proof.", report["limitations"])
        self.assertEqual(self.registry.verify()["overall"], "PASS")

    def test_support_and_refute_is_contested(self):
        report = assess_consensus(self.registry, [
            self.finding(0, "SUPPORTS"), self.finding(1, "REFUTES")])
        self.assertEqual(report["claims_assessed"][0]["outcome"], "CONTESTED")
        self.assertEqual(report["status"], "REVIEW_REQUIRED")

    def test_single_agent_is_insufficient(self):
        report = assess_consensus(self.registry, [self.finding(0, "SUPPORTS")])
        self.assertEqual(report["claims_assessed"][0]["outcome"],
                         "INSUFFICIENT_INDEPENDENT_SUPPORT")

    def test_case_and_whitespace_normalization_groups_exact_text(self):
        report = assess_consensus(self.registry, [
            self.finding(0, "SUPPORTS", " Registry verifies   successfully. "),
            self.finding(1, "SUPPORTS", "registry verifies successfully.")])
        self.assertEqual(len(report["claims_assessed"]), 1)
        self.assertEqual(report["claims_assessed"][0]["outcome"], "CORROBORATED")

    def test_missing_or_mismatched_evidence_reference_rejected(self):
        bad = self.finding(0, "SUPPORTS")
        bad["evidence_refs"] = ["0" * 64]
        with self.assertRaises(ValueError):
            assess_consensus(self.registry, [bad])
        bad = self.finding(0, "SUPPORTS")
        bad["run_id"] = "not-the-run"
        with self.assertRaises(ValueError):
            assess_consensus(self.registry, [bad])

    def test_duplicate_agent_stance_and_invalid_role_rejected(self):
        with self.assertRaises(ValueError):
            assess_consensus(self.registry, [
                self.finding(0, "SUPPORTS"), self.finding(0, "REFUTES")])
        bad = self.finding(0, "SUPPORTS")
        bad["role"] = "superuser"
        with self.assertRaises(ValueError):
            assess_consensus(self.registry, [bad])

    def test_consensus_receipt_is_persisted(self):
        assess_consensus(self.registry, [self.finding(0, "SUPPORTS")])
        event = self.registry.supervisor_events()[-1]
        self.assertEqual(event["event_type"], "AGENT_CONSENSUS_ASSESSMENT")
        self.assertEqual(event["payload"]["version"], "1.6")


if __name__ == "__main__":
    unittest.main()
