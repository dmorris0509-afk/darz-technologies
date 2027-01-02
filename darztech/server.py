from __future__ import annotations
import json, mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse
from .store import Registry

SITE_DIR=Path(__file__).resolve().parent.parent/"site"

def make_handler(registry: Registry):
    class Handler(BaseHTTPRequestHandler):
        server_version="DARZ-Local/0.1"
        def send_bytes(self,status,data,content_type):
            self.send_response(status)
            self.send_header("Content-Type",content_type)
            self.send_header("Content-Length",str(len(data)))
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Cache-Control","no-store")
            self.end_headers(); self.wfile.write(data)
        def send_json(self,status,value):
            self.send_bytes(status,json.dumps(value,ensure_ascii=False).encode("utf-8"),"application/json; charset=utf-8")
        def do_GET(self):
            path=urlparse(self.path).path
            if path=="/api/health": return self.send_json(200,{"status":"ok","mode":"local-only"})
            if path=="/api/summary": return self.send_json(200,registry.summary())
            if path=="/api/events": return self.send_json(200,{"events":registry.events()})
            if path=="/api/agent/overview": return self.send_json(200,registry.agent_overview())
            if path=="/api/governance/dossiers":
                try:
                    from .agent.dossier_review_workspace import DossierReviewWorkspace
                    return self.send_json(200, DossierReviewWorkspace(registry).list())
                except Exception:
                    return self.send_json(200, {"version": "5.3", "status": "HOLD", "dossiers": [],
                        "reviews": [], "issues": ["WORKSPACE_UNAVAILABLE"],
                        "source_content_exposed": False, "execution_authorized": False})
            if path=="/api/governance/reviews":
                try:
                    from .agent.governance_review_workspace import GovernanceReviewWorkspace
                    workspace = GovernanceReviewWorkspace(registry)
                    return self.send_json(200, workspace.list_packages() | {"review_integrity": workspace.verify_reviews()})
                except Exception:
                    return self.send_json(200, {"version": "3.7", "packages": [], "reviews": [],
                        "review_integrity": {"status": "HOLD", "issues": ["WORKSPACE_UNAVAILABLE"]},
                        "execution_authorized": False, "source_content_exposed": False})
            if path=="/api/governance/operating-system":
                try:
                    from .agent.governance_operating_system import GovernanceOperatingSystem
                    engine = GovernanceOperatingSystem(registry)
                    drafts = engine.list_drafts()
                    summaries = [{"draft_id": x["draft_id"], "draft_type": x["draft_type"],
                        "payload_digest": x["payload_digest"], "author": x["author"],
                        "status": x["status"], "decision": x.get("decision"),
                        "reviewer": x.get("reviewer"), "registered_id": x.get("registered_id"),
                        "registered_version": x.get("registered_version"), "recorded_at": x["recorded_at"]}
                        for x in drafts]
                    return self.send_json(200, {"status": "PASS", "drafts": summaries,
                        "assessment": engine.assess(), "draft_content_exposed": False,
                        "execution_authorized": False})
                except Exception:
                    return self.send_json(200, {"status": "HOLD", "drafts": [],
                        "issues": ["ASSESSMENT_UNAVAILABLE"], "draft_content_exposed": False,
                        "execution_authorized": False})
            if path=="/api/governance/institutional-readiness":
                try:
                    from .agent.institutional_readiness import InstitutionalReadinessEngine
                    report = InstitutionalReadinessEngine(registry).assess()
                    report.pop("component_assessments", None)
                    return self.send_json(200, report | {"component_details_exposed": False})
                except Exception:
                    return self.send_json(200, {"version": "3.9", "status": "HOLD",
                        "blockers": ["ASSESSMENT_UNAVAILABLE"], "execution_authorized": False,
                        "source_truth_established": False})
            if path=="/api/governance/review-intelligence":
                try:
                    from .agent.governance_review_intelligence import GovernanceReviewIntelligence
                    return self.send_json(200, GovernanceReviewIntelligence(registry).assess())
                except Exception:
                    return self.send_json(200, {"version": "3.8", "status": "HOLD",
                        "integrity_issues": ["ASSESSMENT_UNAVAILABLE"], "execution_authorized": False,
                        "source_content_exposed": False})
            if path=="/api/agent/audit-ledger":
                try:
                    from .agent.constitutional_audit_ledger import ConstitutionalAuditLedger
                    report = ConstitutionalAuditLedger(registry).assess(record_event=False)
                    report.pop("entries", None)
                    return self.send_json(200, report | {"content_exposed": False})
                except Exception:
                    return self.send_json(200, {"status": "HOLD", "issues": ["ASSESSMENT_UNAVAILABLE"],
                        "content_exposed": False, "execution_authorized": False})
            if path=="/api/agent/constitutional":
                try:
                    from .agent.constitutional_governance import ConstitutionalGovernanceEngine
                    engine = ConstitutionalGovernanceEngine(registry)
                    amendments = engine.list_amendments()
                    return self.send_json(200, {"assessment": engine.assess(),
                        "charters": engine.list_charters(), "amendments": amendments,
                        "content_exposed": False})
                except Exception:
                    return self.send_json(200, {"assessment": {"status": "HOLD",
                        "issues": ["ASSESSMENT_UNAVAILABLE"], "execution_authorized": False},
                        "charters": [], "amendments": [], "content_exposed": False})
            if path=="/api/agent/operations": return self.send_json(200,{"operations":registry.agent_operations(50)})
            if path=="/api/agent/evaluations": return self.send_json(200,{"evaluations":registry.agent_evaluations(50)})
            if path=="/api/agent/failures": return self.send_json(200,{"failures":registry.agent_failures(50)})
            if path=="/api/agent/assurance":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_ASSURANCE_CYCLE"]
                return self.send_json(200, {"latest_cycle": events[-1] if events else None})
            if path=="/api/agent/recovery":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_RECOVERY_PLAN"]
                latest = events[-1] if events else None
                return self.send_json(200, {"latest_plan": latest})
            if path=="/api/agent/incidents":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_INCIDENT_REPORT"]
                return self.send_json(200, {"latest_report": events[-1] if events else None})
            if path=="/api/agent/workload":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_WORKLOAD_PERFORMANCE"]
                return self.send_json(200, {"latest_workload": events[-1] if events else None})
            if path=="/api/agent/claims":
                from .agent.claim_intelligence import ClaimIntelligenceEngine
                claims = ClaimIntelligenceEngine(registry).list(100)
                return self.send_json(200, {"claims": claims, "content_exposed": False})
            if path=="/api/agent/evidence":
                with registry.connect() as db:
                    rows = db.execute("SELECT digest, original_name, media_type, size_bytes, classification, stored_at FROM evidence ORDER BY stored_at DESC LIMIT 500").fetchall()
                return self.send_json(200, {"registered_source_count": len(rows), "sources": [dict(row) for row in rows], "content_exposed": False})
            if path=="/api/agent/research":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_RESEARCH_DISCOVERY"]
                return self.send_json(200, {"latest_discovery": events[-1] if events else None})
            if path=="/api/agent/knowledge":
                from .agent.knowledge import KnowledgeEngine
                return self.send_json(200, {"knowledge": KnowledgeEngine(registry).list(50)})
            if path=="/api/agent/consensus":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_CONSENSUS_ASSESSMENT"]
                return self.send_json(200, {"latest_consensus": events[-1] if events else None})
            if path=="/api/agent/coordination":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_COORDINATION_RECEIPT"]
                return self.send_json(200, {"latest_coordination": events[-1] if events else None})
            if path=="/api/agent/orchestration":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_ORCHESTRATION_RECEIPT"]
                return self.send_json(200, {"latest_orchestration": events[-1] if events else None})
            if path=="/api/agent/preflight":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_RESOURCE_PREFLIGHT"]
                return self.send_json(200, {"latest_preflight": events[-1] if events else None})
            if path=="/api/agent/resource-guard":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_RESOURCE_GUARD"]
                return self.send_json(200, {"latest_guard": events[-1] if events else None})
            if path=="/api/agent/capacity":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_CAPACITY_SNAPSHOT"]
                return self.send_json(200, {"latest_snapshot": events[-1] if events else None})
            if path=="/api/agent/reliability":
                events = [item for item in registry.supervisor_events(limit=5000)
                          if item.get("event_type") == "AGENT_RELIABILITY_ASSESSMENT"]
                return self.send_json(200, {"latest_assessment": events[-1] if events else None})

            if path=="/api/verify":
                result=registry.verify()
                return self.send_json(200 if result["overall"]=="PASS" else 409,result)
            return self.serve_static(path)
        def do_POST(self):
            path=urlparse(self.path).path
            if path=="/api/governance/dossiers":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > 8192:
                        return self.send_json(400, {"status": "HOLD", "error": "request body size invalid"})
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("request must be a JSON object")
                    from .agent.dossier_review_workspace import DossierReviewWorkspace
                    result = DossierReviewWorkspace(registry).create(
                        payload.get("question"), payload.get("required_topics", []),
                        payload.get("profile_id", "GOVERNANCE_SUPPORT"), payload.get("limit", 100))
                    return self.send_json(201 if result.get("status") == "REGISTERED_FOR_HUMAN_REVIEW" else 409, result)
                except (ValueError, TypeError, json.JSONDecodeError) as exc:
                    return self.send_json(400, {"status": "HOLD", "error": str(exc), "execution_authorized": False})
                except RuntimeError as exc:
                    return self.send_json(409, {"status": "HOLD", "error": str(exc), "execution_authorized": False})
            if path=="/api/governance/dossiers/decision-links":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > 8192:
                        return self.send_json(400, {"status": "HOLD", "error": "request body size invalid"})
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("request must be a JSON object")
                    from .agent.dossier_review_workspace import DossierReviewWorkspace
                    result = DossierReviewWorkspace(registry).link_decision(
                        payload.get("dossier_id"), payload.get("dossier_digest"),
                        payload.get("decision_receipt_id"), payload.get("linked_by"), payload.get("note"))
                    return self.send_json(201, result)
                except (ValueError, TypeError, json.JSONDecodeError) as exc:
                    return self.send_json(400, {"status": "HOLD", "error": str(exc), "execution_authorized": False})
                except RuntimeError as exc:
                    return self.send_json(409, {"status": "HOLD", "error": str(exc), "execution_authorized": False})
            if path=="/api/governance/dossiers/closures":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > 8192:
                        return self.send_json(400, {"status": "HOLD", "error": "request body size invalid"})
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("request must be a JSON object")
                    from .agent.dossier_review_workspace import DossierReviewWorkspace
                    result = DossierReviewWorkspace(registry).close_case(
                        payload.get("dossier_id"), payload.get("dossier_digest"),
                        payload.get("decision_receipt_id"), payload.get("closed_by"), payload.get("rationale"))
                    return self.send_json(201, result)
                except (ValueError, TypeError, json.JSONDecodeError) as exc:
                    return self.send_json(400, {"status": "HOLD", "error": str(exc), "execution_authorized": False})
                except RuntimeError as exc:
                    return self.send_json(409, {"status": "HOLD", "error": str(exc), "execution_authorized": False})
            if path=="/api/governance/dossiers/reviews":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > 8192:
                        return self.send_json(400, {"status": "HOLD", "error": "request body size invalid"})
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("request must be a JSON object")
                    from .agent.dossier_review_workspace import DossierReviewWorkspace
                    result = DossierReviewWorkspace(registry).record_review(
                        payload.get("dossier_id"), payload.get("dossier_digest"),
                        payload.get("decision"), payload.get("reviewer"), payload.get("note"))
                    return self.send_json(201, result)
                except (ValueError, TypeError, json.JSONDecodeError) as exc:
                    return self.send_json(400, {"status": "HOLD", "error": str(exc), "execution_authorized": False})
                except RuntimeError as exc:
                    return self.send_json(409, {"status": "HOLD", "error": str(exc), "execution_authorized": False})
            if path=="/api/governance/reviews":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > 8192:
                        return self.send_json(400, {"status": "HOLD", "error": "request body size invalid"})
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("request must be a JSON object")
                    from .agent.governance_review_workspace import GovernanceReviewWorkspace
                    result = GovernanceReviewWorkspace(registry).record_review(
                        payload.get("package_id"), payload.get("decision"),
                        payload.get("reviewer"), payload.get("note"))
                    return self.send_json(201, result)
                except (ValueError, TypeError, json.JSONDecodeError) as exc:
                    return self.send_json(400, {"status": "HOLD", "error": str(exc), "execution_authorized": False})
                except RuntimeError as exc:
                    return self.send_json(409, {"status": "HOLD", "error": str(exc), "execution_authorized": False})
            if path=="/api/demo-event":
                try:
                    result=registry.add_demo_record()
                    return self.send_json(201,{"created":True,"event":result["event"]})
                except Exception as exc:
                    return self.send_json(400,{"created":False,"error":str(exc)})
            return self.send_json(404,{"error":"not found"})
        def serve_static(self,url_path):
            relative=unquote(url_path.lstrip("/")) or "index.html"
            candidate=(SITE_DIR/relative).resolve()
            if SITE_DIR.resolve() not in candidate.parents and candidate!=SITE_DIR.resolve():
                return self.send_json(403,{"error":"forbidden"})
            if not candidate.is_file(): return self.send_json(404,{"error":"not found"})
            kind=mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
            return self.send_bytes(200,candidate.read_bytes(),kind)
        def log_message(self,fmt,*args):
            print("DARZ",self.address_string(),fmt % args)
    return Handler

def serve(host="127.0.0.1",port=8767):
    if host not in ("127.0.0.1","localhost","::1"):
        raise ValueError("Local workstation server must bind to loopback.")
    registry=Registry(); registry.initialize()
    server=ThreadingHTTPServer((host,port),make_handler(registry))
    print(f"DAR-Z Technologies workstation: http://{host}:{port}")
    print(f"Registry: {registry.db_path}")
    print("Local-only mode; do not expose this unauthenticated service to a network.")
    try: server.serve_forever()
    except KeyboardInterrupt: print("\nStopping DAR-Z local workstation.")
    finally: server.server_close()
