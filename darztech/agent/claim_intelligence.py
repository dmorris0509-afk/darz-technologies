from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from ..store import Registry, canonical, utc_now
from .evidence_intelligence import EvidenceIntelligenceEngine


class ClaimIntelligenceEngine:
    """Create human-reviewable claims tied to exact registered source passages."""

    def __init__(self, registry: Registry):
        self.registry = registry
        self.registry.initialize(seed_demo=False)
        with self.registry.connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS agent_claims (
                    claim_id TEXT PRIMARY KEY,
                    proposition TEXT NOT NULL,
                    stance TEXT NOT NULL,
                    source_digest TEXT NOT NULL,
                    source_line INTEGER NOT NULL,
                    passage_digest TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    reviewed_at TEXT,
                    reviewer TEXT,
                    review_note TEXT
                )
            """)

    def scan(self, limit: int = 100) -> dict[str, Any]:
        report = EvidenceIntelligenceEngine(self.registry).inspect(limit=limit)
        created, existing = [], 0
        for claim in report["structured_claims"]:
            passage = next((p for p in report["passages"]
                            if p["source_digest"] == claim["source_digest"]
                            and p["line_start"] == claim["line"]), None)
            if passage is None:
                continue
            with self.registry.connect() as db:
                row = db.execute(
                    "SELECT claim_id FROM agent_claims WHERE source_digest=? AND source_line=? AND passage_digest=?",
                    (claim["source_digest"], claim["line"], passage["passage_digest"])).fetchone()
                if row:
                    existing += 1
                    continue
                claim_id = str(uuid.uuid4())
                db.execute("INSERT INTO agent_claims VALUES (?, ?, ?, ?, ?, ?, 'PROPOSED', ?, NULL, NULL, NULL)",
                           (claim_id, claim["proposition"], claim["stance"], claim["source_digest"],
                            claim["line"], passage["passage_digest"], utc_now()))
            created.append({"claim_id": claim_id, "proposition": claim["proposition"],
                            "source_stance": claim["stance"], "source_digest": claim["source_digest"],
                            "source_line": claim["line"], "passage_digest": passage["passage_digest"],
                            "status": "PROPOSED"})
        summary = {"engine": "DAR-Z Verified Knowledge & Claim Intelligence",
                   "version": "2.0", "status": "CLAIMS_PROPOSED" if created else "NO_NEW_STRUCTURED_CLAIMS",
                   "claims_created": len(created), "existing_claims": existing, "claims": created,
                   "source_inspection_event_hash": report["event_hash"],
                   "limitations": [
                       "Only explicit CLAIM [SUPPORTS] and CLAIM [REFUTES] source statements are converted into claim proposals.",
                       "A source stance is not proof that the proposition is true or false.",
                       "Verification means a human reviewer confirmed that the exact statement appears in the registered source passage; it does not establish the proposition's real-world truth.",
                       "Source authority and credibility are not inferred.",
                       "No automatic promotion to local memory occurs."
                   ]}
        summary["digest"] = hashlib.sha256(canonical(summary).encode("utf-8")).hexdigest()
        event = self.registry.append_event("AGENT_CLAIM_SCAN", {
            "version": "2.0", "status": summary["status"], "claims_created": len(created),
            "existing_claims": existing, "claim_ids": [x["claim_id"] for x in created],
            "source_inspection_event_hash": report["event_hash"], "digest": summary["digest"]})
        summary["event_hash"] = event["event_hash"]
        return summary

    def review(self, claim_id: str, decision: str, reviewer: str, note: str) -> dict[str, Any]:
        if decision not in {"VERIFY_SOURCE_STATEMENT", "REJECT"}:
            raise ValueError("decision must be VERIFY_SOURCE_STATEMENT or REJECT")
        if not all(isinstance(x, str) and x.strip() for x in (claim_id, reviewer, note)):
            raise ValueError("claim_id, reviewer, and review note are required")
        if len(note) > 2000 or len(reviewer) > 120:
            raise ValueError("reviewer or note exceeds its length bound")
        if self.registry.verify().get("overall") != "PASS":
            raise RuntimeError("registry integrity must PASS before claim review")
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM agent_claims WHERE claim_id=?", (claim_id,)).fetchone()
        if row is None:
            raise ValueError("unknown claim")
        if row["status"] != "PROPOSED":
            raise ValueError("only PROPOSED claims can be reviewed")
        source = self._read_source(row["source_digest"])
        lines = source.splitlines()
        if row["source_line"] < 1 or row["source_line"] > len(lines):
            raise RuntimeError("source passage line is no longer available")
        line = lines[row["source_line"] - 1]
        digest = hashlib.sha256(line.encode("utf-8")).hexdigest()
        if digest != row["passage_digest"]:
            raise RuntimeError("source passage digest no longer matches claim provenance")
        expected = f"CLAIM [{row['stance']}]: {row['proposition']}"
        if line.strip().casefold() != expected.casefold():
            raise RuntimeError("claim text does not exactly match its registered source passage")
        status = "SOURCE_STATEMENT_VERIFIED" if decision == "VERIFY_SOURCE_STATEMENT" else "REJECTED"
        reviewed_at = utc_now()
        with self.registry.connect() as db:
            db.execute("UPDATE agent_claims SET status=?, reviewed_at=?, reviewer=?, review_note=? WHERE claim_id=?",
                       (status, reviewed_at, reviewer.strip(), note.strip(), claim_id))
        event = self.registry.append_event("AGENT_CLAIM_REVIEWED", {
            "version": "2.0", "claim_id": claim_id, "status": status,
            "decision": decision, "reviewer": reviewer.strip(), "source_digest": row["source_digest"],
            "source_line": row["source_line"], "passage_digest": row["passage_digest"],
            "review_note_digest": hashlib.sha256(note.strip().encode("utf-8")).hexdigest()})
        return {"claim_id": claim_id, "status": status, "source_digest": row["source_digest"],
                "source_line": row["source_line"], "passage_digest": row["passage_digest"],
                "event_hash": event["event_hash"],
                "meaning": "The reviewer confirmed source-text fidelity only; real-world truth is not established."
                if status == "SOURCE_STATEMENT_VERIFIED" else "Claim rejected; no knowledge promotion occurred."}

    def list(self, limit: int = 100) -> list[dict[str, Any]]:
        if not 1 <= limit <= 500:
            raise ValueError("limit must be between 1 and 500")
        with self.registry.connect() as db:
            rows = db.execute(
                "SELECT claim_id, proposition, stance, source_digest, source_line, passage_digest, status, created_at, reviewed_at, reviewer FROM agent_claims ORDER BY created_at DESC LIMIT ?",
                (limit,)).fetchall()
        return [dict(row) for row in rows]

    def _read_source(self, digest: str) -> str:
        with self.registry.connect() as db:
            row = db.execute("SELECT * FROM evidence WHERE digest=?", (digest,)).fetchone()
        if row is None:
            raise RuntimeError("claim source is no longer registered")
        item = dict(row)
        if item["media_type"].split(";", 1)[0].strip().lower() != "text/plain":
            raise RuntimeError("claim verification currently requires a plain-text source")
        path = (self.registry.evidence_dir / item["relative_path"]).resolve()
        if self.registry.evidence_dir.resolve() not in path.parents or not path.is_file():
            raise RuntimeError("claim source path is unavailable or unsafe")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise RuntimeError("claim source digest mismatch")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RuntimeError("claim source is not valid UTF-8") from exc
