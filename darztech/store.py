from __future__ import annotations
import hashlib, json, os, platform, sqlite3, subprocess, uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

class ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()

class Registry:
    """Local-first append-only event register with content-addressed evidence."""
    def __init__(self, home: str | Path | None = None):
        default = Path.home() / "Library" / "Application Support" / "DARZ-Technologies"
        self.home = Path(home or os.environ.get("DARZ_HOME", default)).expanduser()
        self.db_path = self.home / "registry.sqlite3"
        self.evidence_dir = self.home / "evidence"

    def connect(self) -> sqlite3.Connection:
        self.home.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.db_path, factory=ClosingConnection)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    def initialize(self, seed_demo: bool = True) -> None:
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL, occurred_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL, previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evidence (
                    digest TEXT PRIMARY KEY, original_name TEXT NOT NULL,
                    media_type TEXT NOT NULL, size_bytes INTEGER NOT NULL,
                    classification TEXT NOT NULL, relative_path TEXT NOT NULL,
                    stored_at TEXT NOT NULL
                );
            """)
        if seed_demo:
            with self.connect() as db:
                count = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if count == 0:
                self.add_demo_record()

    def append_event(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not event_type or not isinstance(payload, dict):
            raise ValueError("event_type and object payload are required")
        event_id, occurred_at = str(uuid.uuid4()), utc_now()
        with self.connect() as db:
            row = db.execute("SELECT seq, event_hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            seq = row["seq"] + 1 if row else 1
            previous_hash = row["event_hash"] if row else "GENESIS"
            body = {"seq":seq,"event_id":event_id,"event_type":event_type,
                    "occurred_at":occurred_at,"payload":payload,"previous_hash":previous_hash}
            event_hash = hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
            db.execute("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)",
                (seq,event_id,event_type,occurred_at,canonical(payload),previous_hash,event_hash))
        return {**body,"event_hash":event_hash}

    def register_evidence(self, data: bytes, original_name: str,
                          media_type: str="application/octet-stream",
                          classification: str="PRIVATE_LOCAL") -> dict[str, Any]:
        if not isinstance(data, bytes) or not data:
            raise ValueError("evidence must be non-empty bytes")
        digest = hashlib.sha256(data).hexdigest()
        relative = Path(digest[:2]) / digest
        target = self.evidence_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                raise RuntimeError("content-addressed path contains different bytes")
        else:
            temporary = target.with_suffix(".tmp")
            temporary.write_bytes(data)
            temporary.replace(target)
        record = {"digest":digest,"original_name":Path(original_name).name[:180],
                  "media_type":media_type[:120],"size_bytes":len(data),
                  "classification":classification,"relative_path":relative.as_posix(),"stored_at":utc_now()}
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?)",
                (record["digest"],record["original_name"],record["media_type"],record["size_bytes"],
                 record["classification"],record["relative_path"],record["stored_at"]))
        self.append_event("EVIDENCE_REGISTERED", {"digest":digest,"original_name":record["original_name"],
                          "size_bytes":len(data),"classification":classification})
        return record

    def add_demo_record(self) -> dict[str, Any]:
        body = ("DAR-Z SYNTHETIC FIXTURE — NOT A REAL INSTITUTIONAL RECORD\n"
                "Claim: A sample decision requires explicit authority before execution.\n"
                "Evidence: This synthetic fixture is registered by the local demo.\n").encode("utf-8")
        evidence = self.register_evidence(body,"synthetic-authority-boundary.txt","text/plain","PUBLIC_DEMO")
        event = self.append_event("ASSERTION_EVALUATED",{
            "assertion_id":"DARZ-DEMO-ASSERTION-001","evidence_digest":evidence["digest"],
            "finding":"HOLD","reason":"No explicit authorization credential is present in this synthetic fixture.",
            "execution_permitted":False})
        return {"evidence":evidence,"event":event}

    def capture_host_profile(self) -> dict[str, Any]:
        def version(command):
            try:
                result=subprocess.run(command,capture_output=True,text=True,timeout=2,check=False)
                lines=(result.stdout or result.stderr).strip().splitlines()
                return lines[0][:160] if lines else None
            except (OSError, subprocess.TimeoutExpired):
                return None
        profile={"asset_alias":"DARZ-MAC-LOCAL-001","classification":"PRIVATE_LOCAL",
            "system":platform.system(),"os_release":platform.release(),
            "mac_version":platform.mac_ver()[0] or None,"architecture":platform.machine(),
            "python":platform.python_version(),
            "toolchain":{"git":version(["git","--version"]),"node":version(["node","--version"]),
                         "docker":version(["docker","--version"])},
            "captured_at":utc_now(),
            "privacy_note":"No username, hostname, serial number, IP address, home path, or secret values are collected."}
        data=json.dumps(profile,indent=2,sort_keys=True).encode("utf-8")
        evidence=self.register_evidence(data,"mac-local-profile.json","application/json","PRIVATE_LOCAL")
        event=self.append_event("HOST_PROFILE_CAPTURED",{"asset_alias":profile["asset_alias"],
                             "evidence_digest":evidence["digest"],"classification":"PRIVATE_LOCAL"})
        return {"profile":profile,"evidence":evidence,"event":event}

    def events(self, limit: int=25) -> list[dict[str, Any]]:
        limit=max(1,min(int(limit),100))
        with self.connect() as db:
            rows=db.execute("SELECT * FROM events ORDER BY seq DESC LIMIT ?",(limit,)).fetchall()
        result=[]
        for row in rows:
            item=dict(row); item["payload"]=json.loads(item.pop("payload_json")); result.append(item)
        return result

    def supervisor_events(self, limit: int = 5000) -> list[dict[str, Any]]:
        """Return bounded event history for deterministic supervisory analysis."""
        limit = max(1, min(int(limit), 5000))
        with self.connect() as db:
            rows = db.execute(
                "SELECT seq, event_id, event_type, occurred_at, payload_json, previous_hash, event_hash "
                "FROM events ORDER BY seq DESC LIMIT ?", (limit,)
            ).fetchall()
        return [{**dict(row), "payload": json.loads(row["payload_json"])} for row in reversed(rows)]

    def record_agent_operation(self, *, run_id: str, step: int, tool: str,
                               status: str, approval: str, argument_digest: str | None,
                               result_digest: str | None, failure_code: str | None = None) -> dict[str, Any]:
        """Append a privacy-minimized operation receipt; never persist prompts or arguments."""
        if status not in {"EXECUTED", "DENIED"}:
            raise ValueError("invalid agent operation status")
        if approval not in {"NOT_REQUIRED", "PREAPPROVED", "APPROVED", "DENIED", "PENDING"}:
            raise ValueError("invalid approval state")
        payload = {
            "run_id": str(run_id), "step": int(step), "tool": str(tool)[:120],
            "status": status, "approval": approval,
            "argument_digest": argument_digest, "result_digest": result_digest,
            "failure_code": failure_code,
        }
        return self.append_event("AGENT_OPERATION", payload)

    def agent_operations(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return newest privacy-minimized agent operation receipts."""
        limit = max(1, min(int(limit), 200))
        with self.connect() as db:
            rows = db.execute(
                "SELECT seq, event_id, occurred_at, payload_json, previous_hash, event_hash "
                "FROM events WHERE event_type = 'AGENT_OPERATION' ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [{**dict(row), "payload": json.loads(row["payload_json"])} for row in rows]

    def record_agent_evaluation(self, *, run_id: str, status: str,
                                checks_passed: int, checks_total: int,
                                evaluation_digest: str) -> dict[str, Any]:
        """Persist a privacy-minimized deterministic evaluation result."""
        if status not in {"PASS", "FAIL"}:
            raise ValueError("evaluation status must be PASS or FAIL")
        if not 0 <= int(checks_passed) <= int(checks_total) or int(checks_total) < 1:
            raise ValueError("invalid evaluation check counts")
        if len(evaluation_digest) != 64:
            raise ValueError("evaluation_digest must be a SHA-256 hex digest")
        return self.append_event("AGENT_EVALUATION", {
            "run_id": str(run_id), "status": status,
            "checks_passed": int(checks_passed), "checks_total": int(checks_total),
            "evaluation_digest": evaluation_digest,
        })

    def agent_model_benchmarks(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return newest persisted model benchmark evidence."""
        limit = max(1, min(int(limit), 500))
        with self.connect() as db:
            rows = db.execute(
                "SELECT seq, event_id, occurred_at, payload_json, previous_hash, event_hash "
                "FROM events WHERE event_type = 'AGENT_MODEL_BENCHMARK' ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [{**dict(row), "payload": json.loads(row["payload_json"])} for row in rows]

    def agent_failures(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self.connect() as db:
            rows = db.execute(
                "SELECT seq, event_id, occurred_at, payload_json, previous_hash, event_hash "
                "FROM events WHERE event_type = 'AGENT_FAILURE' ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [{**dict(row), "payload": json.loads(row["payload_json"])} for row in rows]

    def agent_evaluations(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self.connect() as db:
            rows = db.execute(
                "SELECT seq, event_id, occurred_at, payload_json, previous_hash, event_hash "
                "FROM events WHERE event_type = 'AGENT_EVALUATION' ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [{**dict(row), "payload": json.loads(row["payload_json"])} for row in rows]

    def agent_overview(self) -> dict[str, Any]:
        """Return aggregate agent governance status without raw task or tool content."""
        with self.connect() as db:
            counts = db.execute(
                "SELECT event_type, COUNT(*) AS total FROM events "
                "WHERE event_type IN ('AGENT_OPERATION', 'AGENT_RUN_RECEIPT') GROUP BY event_type"
            ).fetchall()
            approvals = db.execute(
                "SELECT json_extract(payload_json, '$.approval') AS approval, COUNT(*) AS total "
                "FROM events WHERE event_type = 'AGENT_OPERATION' GROUP BY approval"
            ).fetchall()
            outcomes = db.execute(
                "SELECT json_extract(payload_json, '$.status') AS status, COUNT(*) AS total "
                "FROM events WHERE event_type = 'AGENT_OPERATION' GROUP BY status"
            ).fetchall()
            latest = db.execute(
                "SELECT occurred_at, event_hash FROM events WHERE event_type = 'AGENT_OPERATION' "
                "ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            failure_rows = db.execute(
                "SELECT json_extract(payload_json, '$.category') AS category, COUNT(*) AS total "
                "FROM events WHERE event_type = 'AGENT_FAILURE' GROUP BY category"
            ).fetchall()
            evaluation_rows = db.execute(
                "SELECT json_extract(payload_json, '$.status') AS status, COUNT(*) AS total "
                "FROM events WHERE event_type = 'AGENT_EVALUATION' GROUP BY status"
            ).fetchall()
            latest_evaluation = db.execute(
                "SELECT occurred_at, payload_json FROM events WHERE event_type = 'AGENT_EVALUATION' "
                "ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        verification = self.verify()
        return {
            "mode": "LOCAL_ONLY",
            "registry_integrity": verification,
            "operation_count": sum(int(row['total']) for row in counts if row['event_type'] == 'AGENT_OPERATION'),
            "run_count": sum(int(row['total']) for row in counts if row['event_type'] == 'AGENT_RUN_RECEIPT'),
            "approval_counts": {str(row['approval']): int(row['total']) for row in approvals},
            "outcome_counts": {str(row['status']): int(row['total']) for row in outcomes},
            "latest_operation": dict(latest) if latest else None,
            "failure_counts": {str(row["category"]): int(row["total"]) for row in failure_rows},
            "failure_total": sum(int(row["total"]) for row in failure_rows),
            "evaluation_counts": {str(row["status"]): int(row["total"]) for row in evaluation_rows},
            "evaluation_total": sum(int(row["total"]) for row in evaluation_rows),
            "latest_evaluation": ({"occurred_at": latest_evaluation["occurred_at"],
                                   "payload": json.loads(latest_evaluation["payload_json"])} if latest_evaluation else None),
            "evaluation_status": "RECORDED" if latest_evaluation else "NOT_PERSISTED",
            "model_status": "NOT_PROBED",
        }

    def summary(self) -> dict[str, Any]:
        with self.connect() as db:
            event_count=db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            evidence_count=db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
            latest=db.execute("SELECT event_type, occurred_at FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return {"mode":"LOCAL_ONLY","event_count":event_count,"evidence_count":evidence_count,
                "latest_event":dict(latest) if latest else None,"verification":self.verify()}

    def verify(self) -> dict[str, Any]:
        valid=True; expected_previous="GENESIS"
        with self.connect() as db:
            rows=db.execute("SELECT * FROM events ORDER BY seq ASC").fetchall()
            evidence_rows=db.execute("SELECT * FROM evidence").fetchall()
        for row in rows:
            body={"seq":row["seq"],"event_id":row["event_id"],"event_type":row["event_type"],
                  "occurred_at":row["occurred_at"],"payload":json.loads(row["payload_json"]),
                  "previous_hash":row["previous_hash"]}
            calculated=hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
            if row["previous_hash"]!=expected_previous or row["event_hash"]!=calculated:
                valid=False
            expected_previous=row["event_hash"]
        evidence_valid=True
        for item in evidence_rows:
            path=self.evidence_dir/item["relative_path"]
            if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=item["digest"]:
                evidence_valid=False
        return {"chain_valid":valid,"events_checked":len(rows),"evidence_integrity_valid":evidence_valid,
                "evidence_files_checked":len(evidence_rows),"overall":"PASS" if valid and evidence_valid else "FAIL"}
