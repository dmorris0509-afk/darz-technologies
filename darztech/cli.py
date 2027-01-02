import argparse, json, platform
from . import __version__
from .agent.memory import MemoryStore
from .agent import AgentRuntime, OllamaModel, ToolRegistry, ToolSpec
from .server import serve
from .store import Registry


def main():
    parser = argparse.ArgumentParser(prog="darztech", description="DAR-Z Technologies evidence and assurance workstation")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in [("init", "Initialize local evidence registry"),
                            ("capture-host", "Capture privacy-filtered Mac profile"),
                            ("verify", "Verify event chain and evidence files"),
                            ("summary", "Show registry status"),
                            ("doctor", "Check workstation runtime")]:
        sub.add_parser(name, help=help_text)
    web = sub.add_parser("serve", help="Start the loopback-only dashboard")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8767)
    memory = sub.add_parser("memory", help="Manage local agent memory")
    memory_sub = memory.add_subparsers(dest="memory_command", required=True)
    add = memory_sub.add_parser("add", help="Store a local memory note")
    add.add_argument("content")
    add.add_argument("--tag", action="append", default=[])
    add.add_argument("--classification", choices=["PRIVATE_LOCAL", "PUBLIC_DEMO"], default="PRIVATE_LOCAL")
    search = memory_sub.add_parser("search", help="Retrieve local memory notes by keyword overlap")
    search.add_argument("query")
    search.add_argument("--limit", type=int, default=5)
    agent = sub.add_parser("agent", help="Run a local agent with human approval gates")
    agent_sub = agent.add_subparsers(dest="agent_command", required=True)
    run_agent = agent_sub.add_parser("run", help="Run a task with local Ollama and review protected actions")
    run_agent.add_argument("task")
    model_choice = run_agent.add_mutually_exclusive_group()
    model_choice.add_argument("--model", default=None, help="Explicit installed Ollama model (default: qwen3:8b)")
    model_choice.add_argument("--routing-profile", choices=["fast_response", "tool_call", "structured_json"],
                              help="Select a model using the latest persisted benchmark evidence")
    run_agent.add_argument("--max-steps", type=int, default=6)
    run_agent.add_argument("--model-retries", type=int, default=1, choices=range(0, 3))
    orchestrate_agent = agent_sub.add_parser("orchestrate", help="Run up to ten local agent tasks sequentially with resource preflight between tasks")
    orchestrate_agent.add_argument("tasks", nargs="+")
    orchestrate_agent.add_argument("--model", default="qwen3:8b")
    orchestrate_agent.add_argument("--max-steps", type=int, default=6)
    coordinate_agent = agent_sub.add_parser("coordinate", help="Delegate up to ten tasks to bounded local agent roles")
    coordinate_agent.add_argument("--assignment", action="append", required=True,
                                  help="Assignment in ID:ROLE:TASK form; dependencies follow earlier assignments")
    coordinate_agent.add_argument("--model", default="llama3.2:3b")
    coordinate_agent.add_argument("--max-steps", type=int, default=6)
    consensus_agent = agent_sub.add_parser("consensus", help="Assess structured multi-agent claims against local run evidence")
    consensus_agent.add_argument("--finding", action="append", required=True,
                                 help="JSON object containing agent_id, run_id, run_event_hash, role, status, proposition, stance, evidence_refs")
    research_agent = agent_sub.add_parser("research", help="Search local evidence and identify research gaps")
    research_agent.add_argument("question")
    research_agent.add_argument("--limit", type=int, default=10)
    intake_agent = agent_sub.add_parser("evidence-intake", help="Explicitly register a local evidence file with operator-declared origin metadata")
    intake_agent.add_argument("path")
    intake_agent.add_argument("--classification", choices=["PRIVATE_LOCAL", "PUBLIC_REFERENCE", "PUBLIC_DEMO", "INSTITUTIONAL_RECORD", "RESTRICTED"], required=True)
    intake_agent.add_argument("--origin-type", required=True)
    intake_agent.add_argument("--origin-label", required=True)
    intake_agent.add_argument("--source-family", required=True)
    intake_agent.add_argument("--declared-by", required=True)
    intake_agent.add_argument("--media-type", default="application/octet-stream")
    evidence_agent = agent_sub.add_parser("evidence", help="Inspect registered local evidence and source provenance")
    evidence_agent.add_argument("--digest", default=None, help="Inspect one exact content digest")
    evidence_agent.add_argument("--limit", type=int, default=100)
    claim_agent = agent_sub.add_parser("claims", help="Scan source statements and review provenance-linked claims")
    claim_sub = claim_agent.add_subparsers(dest="claims_command", required=True)
    claim_sub.add_parser("scan", help="Create idempotent proposals from explicit structured source claims")
    claim_sub.add_parser("graph", help="Assess proposition-to-source provenance across recorded claims")
    claim_list = claim_sub.add_parser("list", help="List claim metadata and review status")
    claim_list.add_argument("--limit", type=int, default=100)
    claim_review = claim_sub.add_parser("review", help="Verify source-text fidelity or reject a claim")
    claim_review.add_argument("claim_id")
    claim_review.add_argument("--decision", choices=["VERIFY_SOURCE_STATEMENT", "REJECT"], required=True)
    claim_review.add_argument("--reviewer", required=True)
    claim_review.add_argument("--note", required=True)
    decision_agent = agent_sub.add_parser("decision", help="Assess evidence readiness for a human decision; does not decide or execute")
    decision_agent.add_argument("question")
    decision_agent.add_argument("--required-topic", action="append", default=[])
    decision_agent.add_argument("--limit", type=int, default=100)
    trace_agent = agent_sub.add_parser("decision-trace", help="Trace a human decision to charter, policy, evidence, authority and assurance records")
    trace_agent.add_argument("receipt_id")
    ledger_agent = agent_sub.add_parser("audit-ledger", help="Build a read-only consolidated constitutional governance audit ledger")
    ledger_agent.add_argument("--limit", type=int, default=500)
    package_agent = agent_sub.add_parser("evidence-package", help="Export a local, privacy-minimized constitutional governance evidence package")
    package_agent.add_argument("--output-dir", default=None, help="Destination directory (default: local registry governance-packages)")
    package_agent.add_argument("--package-id", default=None)
    package_agent.add_argument("--limit", type=int, default=500)
    verify_package_agent = agent_sub.add_parser("verify-package", help="Verify an exported governance evidence package and its SHA-256 manifest")
    verify_package_agent.add_argument("package_dir")
    agent_sub.add_parser("review-intelligence", help="Analyze governance package review outcomes and evidence gaps")
    agent_sub.add_parser("institutional-readiness", help="Assess cross-system institutional governance completeness and integrity")
    operating_agent = agent_sub.add_parser("operating-system", help="Manage controlled evidence-backed institutional charter and policy workflows")
    operating_sub = operating_agent.add_subparsers(dest="operating_command", required=True)
    oc = operating_sub.add_parser("charter-draft", help="Create an evidence-backed charter draft for independent human review")
    oc.add_argument("charter_id"); oc.add_argument("title"); oc.add_argument("source_digest")
    oc.add_argument("--principle", action="append", required=True); oc.add_argument("--permitted-category", action="append", required=True)
    oc.add_argument("--required-policy", action="append", default=[]); oc.add_argument("--author", required=True)
    op = operating_sub.add_parser("policy-draft", help="Create an evidence-backed policy draft for independent human review")
    op.add_argument("policy_id"); op.add_argument("category"); op.add_argument("source_digest")
    op.add_argument("--required-role", action="append", required=True); op.add_argument("--required-topic", action="append", required=True)
    op.add_argument("--author", required=True); op.add_argument("--policy-text", required=True)
    orev = operating_sub.add_parser("review", help="Independently approve or reject a charter or policy draft")
    orev.add_argument("draft_id"); orev.add_argument("decision", choices=["APPROVE", "REJECT"])
    orev.add_argument("--reviewer", required=True); orev.add_argument("--note", required=True)
    foundation = operating_sub.add_parser("foundation", help="Assess passage-level evidence coverage for a proposed charter; does not draft or register")
    foundation.add_argument("title")
    foundation.add_argument("--principle", action="append", required=True)
    foundation.add_argument("--source-digest", action="append", required=True)
    foundation.add_argument("--limit", type=int, default=100)
    operating_sub.add_parser("list", help="List local operating-system drafts and review outcomes")
    operating_sub.add_parser("assess", help="Assess operating-system workflow completeness and integrity")
    governance_agent = agent_sub.add_parser("governance", help="Register institutional policies and record human decision receipts")
    governance_sub = governance_agent.add_subparsers(dest="governance_command", required=True)
    gp = governance_sub.add_parser("register", help="Register an immutable operator-authored policy version")
    gp.add_argument("policy_id"); gp.add_argument("category"); gp.add_argument("source_digest")
    gp.add_argument("--required-role", action="append", required=True)
    gp.add_argument("--required-topic", action="append", required=True)
    gp.add_argument("--authored-by", required=True); gp.add_argument("--policy-text", required=True)
    gp.add_argument("--version", type=int, default=1)
    governance_sub.add_parser("policies", help="List registered policy metadata")
    governance_sub.add_parser("verify", help="Verify policy and decision records against audit events")
    gs = governance_sub.add_parser("status", help="Assess multi-role approval state for an assessment")
    gs.add_argument("policy_id"); gs.add_argument("version", type=int); gs.add_argument("assessment_digest")
    gd = governance_sub.add_parser("record", help="Record a human decision against a policy version")
    gd.add_argument("policy_id"); gd.add_argument("version", type=int); gd.add_argument("assessment_digest")
    gd.add_argument("decision", choices=["APPROVE", "REJECT", "ESCALATE", "EXCEPTION_REQUESTED"])
    gd.add_argument("--approver", required=True); gd.add_argument("--approver-role", required=True); gd.add_argument("--note", required=True)
    governance_sub.add_parser("decisions", help="List human decision receipts")
    authority_agent = agent_sub.add_parser("authority", help="Manage institutional authority records")
    authority_sub = authority_agent.add_subparsers(dest="authority_command", required=True)
    ad = authority_sub.add_parser("declare"); ad.add_argument("person"); ad.add_argument("role"); ad.add_argument("scope"); ad.add_argument("source_digest")
    ad.add_argument("--valid-from", required=True); ad.add_argument("--expires-at", required=True); ad.add_argument("--declared-by", required=True); ad.add_argument("--delegated-by", default="")
    ar = authority_sub.add_parser("revoke"); ar.add_argument("authority_id"); ar.add_argument("--revoked-by", required=True); ar.add_argument("--reason", required=True)
    authority_sub.add_parser("list"); authority_sub.add_parser("assess")
    sod_agent = agent_sub.add_parser("sod", help="Assess separation of duties and record conflict declarations")
    sod_sub = sod_agent.add_subparsers(dest="sod_command", required=True)
    sc = sod_sub.add_parser("declare-conflict")
    sc.add_argument("person"); sc.add_argument("related_party"); sc.add_argument("relationship"); sc.add_argument("scope"); sc.add_argument("source_digest"); sc.add_argument("--declared-by", required=True)
    sa = sod_sub.add_parser("assess")
    sa.add_argument("policy_id"); sa.add_argument("version", type=int); sa.add_argument("assessment_digest")
    sod_sub.add_parser("conflicts")
    constitutional_agent = agent_sub.add_parser("constitutional", help="Register and assess the constitutional governance control plane")
    constitutional_sub = constitutional_agent.add_subparsers(dest="constitutional_command", required=True)
    cc = constitutional_sub.add_parser("register", help="Register an immutable evidence-linked constitutional charter")
    cc.add_argument("charter_id"); cc.add_argument("version", type=int); cc.add_argument("title"); cc.add_argument("source_digest")
    cc.add_argument("--principle", action="append", required=True); cc.add_argument("--permitted-category", action="append", required=True)
    cc.add_argument("--required-policy", action="append", default=[]); cc.add_argument("--authored-by", required=True)
    cp = constitutional_sub.add_parser("propose", help="Submit a proposed charter amendment for human review")
    cp.add_argument("charter_id"); cp.add_argument("base_version", type=int); cp.add_argument("title"); cp.add_argument("source_digest")
    cp.add_argument("--principle", action="append", required=True); cp.add_argument("--permitted-category", action="append", required=True)
    cp.add_argument("--required-policy", action="append", default=[]); cp.add_argument("--proposed-by", required=True); cp.add_argument("--reason", required=True)
    cr = constitutional_sub.add_parser("review", help="Approve or reject a pending amendment; approval creates a new immutable charter version")
    cr.add_argument("proposal_id"); cr.add_argument("decision", choices=["APPROVE", "REJECT"]); cr.add_argument("--reviewer", required=True); cr.add_argument("--note", required=True)
    constitutional_sub.add_parser("proposals", help="List amendment proposals and human review outcomes")
    constitutional_sub.add_parser("list", help="List constitutional charter metadata")
    constitutional_sub.add_parser("verify", help="Verify charter records against hash-linked events")
    constitutional_sub.add_parser("assess", help="Assess policy hierarchy and governance coverage against the latest charter")
    alignment_agent = agent_sub.add_parser("constitutional-alignment", help="Read-only alignment of charter, policy, evidence and authority metadata")
    alignment_agent.add_argument("--charter-id", default=None)
    lifecycle_agent = agent_sub.add_parser("governance-lifecycle", help="Manage institutional governance lifecycle records")
    lifecycle_sub = lifecycle_agent.add_subparsers(dest="lifecycle_command", required=True)
    lp = lifecycle_sub.add_parser("policy")
    lp.add_argument("policy_id"); lp.add_argument("version", type=int); lp.add_argument("action", choices=["SUSPEND", "RETIRE", "REACTIVATE"]); lp.add_argument("source_digest"); lp.add_argument("--actor", required=True); lp.add_argument("--reason", required=True)
    ls = lifecycle_sub.add_parser("succession")
    ls.add_argument("authority_id"); ls.add_argument("successor_person"); ls.add_argument("successor_role"); ls.add_argument("source_digest"); ls.add_argument("--actor", required=True); ls.add_argument("--reason", required=True)
    le = lifecycle_sub.add_parser("evidence-review")
    le.add_argument("source_digest"); le.add_argument("outcome", choices=["REVALIDATED", "REVIEW_REQUIRED", "SUPERSEDED", "ACCEPT_FOR_CONTEXT", "ACCEPT_AS_SUPPORTING_EVIDENCE", "REJECT"]); le.add_argument("--actor", required=True); le.add_argument("--note", required=True); le.add_argument("--authority-basis", default="")
    lifecycle_sub.add_parser("assess"); lifecycle_sub.add_parser("list")
    lifecycle_agent = agent_sub.add_parser("lifecycle", help="Assess evidence, claim, origin, and knowledge lifecycle state")
    lifecycle_agent.add_argument("--stale-after-days", type=int, default=90)
    source_intelligence = agent_sub.add_parser("source-intelligence", help="Screen registered evidence for explicit conflicts, review age, and supersession labels")
    source_intelligence.add_argument("--stale-after-days", type=int, default=90)
    source_intelligence.add_argument("--limit", type=int, default=100)
    evidence_impact = agent_sub.add_parser("evidence-impact", help="Map exact evidence dependencies and flag governance impact for human review")
    evidence_impact.add_argument("--limit", type=int, default=500)
    trust_boundary = agent_sub.add_parser("trust-boundary", help="Assess evidence integrity, provenance, review, authority and admissibility boundaries")
    trust_boundary.add_argument("--limit", type=int, default=500)
    evidence_dossier = agent_sub.add_parser("evidence-dossier", help="Build an auditable evidence dossier for a human institutional decision")
    evidence_dossier.add_argument("question")
    evidence_dossier.add_argument("--required-topic", action="append", default=[])
    evidence_dossier.add_argument("--profile", choices=["CONTEXT_RESEARCH", "GOVERNANCE_SUPPORT", "HIGH_IMPACT_DECISION"], default="GOVERNANCE_SUPPORT")
    evidence_dossier.add_argument("--limit", type=int, default=100)
    issuer_keys = agent_sub.add_parser("issuer-keys", help="Manage trusted execution-authorization issuer keys in macOS Keychain")
    issuer_keys_sub = issuer_keys.add_subparsers(dest="issuer_keys_command", required=True)
    issuer_keys_list = issuer_keys_sub.add_parser("list", help="List issuer key metadata without exposing secret material")
    issuer_keys_list.add_argument("--issuer")
    issuer_keys_create = issuer_keys_sub.add_parser("create", help="Generate a new 256-bit issuer key in macOS Keychain")
    issuer_keys_create.add_argument("issuer_id")
    issuer_keys_rotate = issuer_keys_sub.add_parser("rotate", help="Rotate an issuer's active key and retire the old key")
    issuer_keys_rotate.add_argument("issuer_id")
    issuer_keys_revoke = issuer_keys_sub.add_parser("revoke", help="Revoke an active issuer key and delete its Keychain secret")
    issuer_keys_revoke.add_argument("issuer_id")
    issuer_keys_revoke.add_argument("key_id")
    issuer_enrollment = agent_sub.add_parser("issuer-enrollment", help="Enroll issuer keys against evidence-backed authority with separate human review")
    issuer_enrollment_sub = issuer_enrollment.add_subparsers(dest="issuer_enrollment_command", required=True)
    issuer_enrollment_request = issuer_enrollment_sub.add_parser("request", help="Create a pending evidence-bound issuer enrollment")
    issuer_enrollment_request.add_argument("issuer_id"); issuer_enrollment_request.add_argument("key_id"); issuer_enrollment_request.add_argument("authority_id")
    issuer_enrollment_request.add_argument("--tool", action="append", required=True); issuer_enrollment_request.add_argument("--requested-by", required=True)
    issuer_enrollment_review = issuer_enrollment_sub.add_parser("review", help="Approve or reject a pending enrollment; reviewer must differ from requester")
    issuer_enrollment_review.add_argument("enrollment_id"); issuer_enrollment_review.add_argument("decision", choices=["APPROVE", "REJECT"])
    issuer_enrollment_review.add_argument("--reviewer", required=True); issuer_enrollment_review.add_argument("--note", required=True)
    issuer_enrollment_status = issuer_enrollment_sub.add_parser("status", help="Suspend or revoke an enrolled issuer")
    issuer_enrollment_status.add_argument("enrollment_id"); issuer_enrollment_status.add_argument("action", choices=["SUSPEND", "REVOKE"])
    issuer_enrollment_status.add_argument("--actor", required=True); issuer_enrollment_status.add_argument("--note", required=True)
    issuer_enrollment_sub.add_parser("list", help="List issuer enrollment metadata")
    oidc = agent_sub.add_parser("oidc", help="Verify OIDC RS256 ID tokens against explicitly pinned JWKS")
    oidc_sub = oidc.add_subparsers(dest="oidc_command", required=True)
    oidc_register = oidc_sub.add_parser("register-provider", help="Pin an OIDC issuer, client ID and JWKS against registered evidence")
    oidc_register.add_argument("provider_id"); oidc_register.add_argument("issuer"); oidc_register.add_argument("client_id")
    oidc_register.add_argument("jwks_file"); oidc_register.add_argument("evidence_digest"); oidc_register.add_argument("--registered-by", required=True)
    oidc_sub.add_parser("list-providers", help="List pinned OIDC provider metadata")
    oidc_bind = oidc_sub.add_parser("bind-subject", help="Bind a provider subject to an enrolled identity using registered evidence")
    oidc_bind.add_argument("provider_id"); oidc_bind.add_argument("enrollment_id"); oidc_bind.add_argument("subject_id")
    oidc_bind.add_argument("evidence_digest"); oidc_bind.add_argument("--declared-by", required=True)
    oidc_challenge = oidc_sub.add_parser("challenge", help="Create a one-use OIDC nonce for an enrolled issuer")
    oidc_challenge.add_argument("provider_id"); oidc_challenge.add_argument("enrollment_id")
    oidc_verify = oidc_sub.add_parser("verify", help="Verify and consume a signed OIDC ID token")
    oidc_verify.add_argument("provider_id"); oidc_verify.add_argument("enrollment_id")
    oidc_verify.add_argument("nonce"); oidc_verify.add_argument("token_file")
    oidc_revoke = oidc_sub.add_parser("revoke-provider", help="Revoke an OIDC provider trust anchor")
    oidc_revoke.add_argument("provider_id"); oidc_revoke.add_argument("--actor", required=True); oidc_revoke.add_argument("--note", required=True)
    identity_auth = agent_sub.add_parser("identity-auth", help="Verify externally signed Ed25519 identity assertions for enrolled issuers")
    identity_sub = identity_auth.add_subparsers(dest="identity_command", required=True)
    identity_provider = identity_sub.add_parser("register-provider", help="Pin an external identity provider Ed25519 public key against registered evidence")
    identity_provider.add_argument("provider_id"); identity_provider.add_argument("public_key_hex")
    identity_provider.add_argument("evidence_digest"); identity_provider.add_argument("--registered-by", required=True)
    identity_sub.add_parser("list-providers", help="List pinned identity provider metadata")
    identity_revoke = identity_sub.add_parser("revoke-provider", help="Revoke a pinned identity provider trust anchor")
    identity_revoke.add_argument("provider_id"); identity_revoke.add_argument("--actor", required=True); identity_revoke.add_argument("--note", required=True)
    identity_challenge = identity_sub.add_parser("challenge", help="Create a short-lived identity challenge for an enrolled issuer")
    identity_challenge.add_argument("enrollment_id"); identity_challenge.add_argument("provider_id")
    identity_verify = identity_sub.add_parser("verify", help="Verify an identity provider's signed assertion JSON file")
    identity_verify.add_argument("assertion_file")
    evidence_standards = agent_sub.add_parser("evidence-standards", help="List and assess profile-based institutional evidence acceptance criteria")
    standards_sub = evidence_standards.add_subparsers(dest="standards_command", required=True)
    standards_sub.add_parser("list", help="List built-in evidence acceptance profiles")
    standards_assess = standards_sub.add_parser("assess", help="Assess registered evidence against a use-case profile")
    standards_assess.add_argument("profile_id", choices=["CONTEXT_RESEARCH", "GOVERNANCE_SUPPORT", "HIGH_IMPACT_DECISION"])
    standards_assess.add_argument("--limit", type=int, default=500)
    revalidation_agent = agent_sub.add_parser("evidence-revalidation", help="Open and review human evidence-dependency impact cases")
    revalidation_sub = revalidation_agent.add_subparsers(dest="revalidation_command", required=True)
    revalidation_open = revalidation_sub.add_parser("open", help="Open cases for exact dependencies affected by source lifecycle outcomes")
    revalidation_open.add_argument("--limit", type=int, default=500)
    revalidation_sub.add_parser("list", help="List impact cases and their latest human review")
    revalidation_review = revalidation_sub.add_parser("review", help="Record a human disposition without modifying dependent records")
    revalidation_review.add_argument("case_id")
    revalidation_review.add_argument("decision", choices=["REVIEWED_NO_CHANGE", "REASSESSMENT_REQUIRED", "ESCALATED"])
    revalidation_review.add_argument("--reviewer", required=True)
    revalidation_review.add_argument("--note", required=True)
    origins_agent = agent_sub.add_parser("origins", help="Record and assess operator-declared evidence source origins")
    origins_sub = origins_agent.add_subparsers(dest="origins_command", required=True)
    origins_sub.add_parser("assess", help="Assess source-origin declarations and exact duplicate content")
    origins_declare = origins_sub.add_parser("declare", help="Attach explicit origin metadata to a registered evidence digest")
    origins_declare.add_argument("digest")
    origins_declare.add_argument("--origin-type", required=True)
    origins_declare.add_argument("--origin-label", required=True)
    origins_declare.add_argument("--source-family", required=True)
    origins_declare.add_argument("--declared-by", required=True)
    knowledge_agent = agent_sub.add_parser("knowledge", help="Propose, review, and inspect evidence-gated local knowledge")
    knowledge_sub = knowledge_agent.add_subparsers(dest="knowledge_command", required=True)
    propose_knowledge = knowledge_sub.add_parser("propose", help="Propose knowledge with local event provenance")
    propose_knowledge.add_argument("content")
    propose_knowledge.add_argument("--source-ref", action="append", required=True)
    propose_knowledge.add_argument("--tag", action="append", default=[])
    review_knowledge = knowledge_sub.add_parser("review", help="Promote or reject a knowledge proposal")
    review_knowledge.add_argument("knowledge_id")
    review_knowledge.add_argument("--decision", choices=["PROMOTE", "REJECT"], required=True)
    review_knowledge.add_argument("--reviewer", required=True)
    review_knowledge.add_argument("--note", required=True)
    list_knowledge = knowledge_sub.add_parser("list", help="List local knowledge proposal metadata")
    list_knowledge.add_argument("--limit", type=int, default=50)
    ledger_agent = agent_sub.add_parser("ledger", help="Inspect privacy-minimized agent operation receipts")
    ledger_agent.add_argument("--limit", type=int, default=50)
    evaluations_agent = agent_sub.add_parser("evaluations", help="Inspect persisted agent evaluation history")
    evaluations_agent.add_argument("--limit", type=int, default=50)
    failures_agent = agent_sub.add_parser("failures", help="Inspect classified agent failure history")
    failures_agent.add_argument("--limit", type=int, default=50)
    agent_sub.add_parser("regression", help="Run deterministic agent safety regression scenarios")
    benchmark_agent = agent_sub.add_parser("benchmark", help="Benchmark installed local Ollama models")
    benchmark_agent.add_argument("--models", nargs="+", default=["qwen3:8b", "llama3.2:3b", "gemma3:12b"])
    benchmark_agent.add_argument("--timeout", type=float, default=120.0)
    route_agent = agent_sub.add_parser("route", help="Select a local model using persisted benchmark evidence")
    route_agent.add_argument("--task-type", choices=["fast_response", "tool_call", "structured_json"], required=True)
    supervisor_agent = agent_sub.add_parser("supervise", help="Inspect agent governance, reliability, and benchmark trends")
    agent_sub.add_parser("recover", help="Build a non-executing recovery plan from local evidence")
    agent_sub.add_parser("assurance", help="Run one bounded local assurance cycle")
    incidents_agent = agent_sub.add_parser("incidents", help="Correlate persisted assurance and failure evidence")
    incidents_agent.add_argument("--limit", type=int, default=5000)
    reliability_agent = agent_sub.add_parser("reliability", help="Assess evidence-backed reliability trends")
    reliability_agent.add_argument("--limit", type=int, default=5000)
    agent_sub.add_parser("capacity", help="Capture local host and model resource telemetry")
    workload_agent = agent_sub.add_parser("workload", help="Measure bounded local inference workload performance")
    workload_agent.add_argument("--models", nargs="+", default=["qwen3:8b", "llama3.2:3b", "gemma3:12b"])
    workload_agent.add_argument("--runs", type=int, default=2)
    workload_agent.add_argument("--timeout", type=float, default=120.0)
    agent_sub.add_parser("resource-guard", help="Assess local runtime resource safety and repeated-sample history")
    schedule_agent = agent_sub.add_parser("schedule", help="Run periodic local assurance checks in the foreground")
    schedule_agent.add_argument("--interval-seconds", type=int, default=3600)
    schedule_agent.add_argument("--cycles", type=int, default=None,
                                help="Stop after this many cycles; omit to run until interrupted")
    args = parser.parse_args()
    registry = Registry()
    if args.command == "serve":
        serve(args.host, args.port)
        return 0
    registry.initialize()
    if args.command == "init":
        print(json.dumps(registry.summary(), indent=2))
    elif args.command == "capture-host":
        r = registry.capture_host_profile()
        print(json.dumps({"asset_alias": r["profile"]["asset_alias"], "classification": "PRIVATE_LOCAL",
                          "evidence_digest": r["evidence"]["digest"], "event_hash": r["event"]["event_hash"]}, indent=2))
    elif args.command == "verify":
        result = registry.verify()
        print(json.dumps(result, indent=2))
        return 0 if result["overall"] == "PASS" else 2
    elif args.command == "summary":
        print(json.dumps(registry.summary(), indent=2))
    elif args.command == "doctor":
        print(json.dumps({"version": __version__, "python": platform.python_version(),
                          "registry_path": str(registry.db_path), "registry_exists": registry.db_path.exists(),
                          "verification": registry.verify()}, indent=2))
    elif args.command == "agent":
        if args.agent_command == "issuer-keys":
            from .agent.issuer_key_management import IssuerKeyManager, MacOSKeychainSecretStore
            manager = IssuerKeyManager(registry, MacOSKeychainSecretStore())
            if args.issuer_keys_command == "list":
                report = {"keys": manager.list_keys(args.issuer)}
            elif args.issuer_keys_command == "create":
                report = manager.create(args.issuer_id)
            elif args.issuer_keys_command == "rotate":
                report = manager.rotate(args.issuer_id)
            else:
                report = manager.revoke(args.issuer_id, args.key_id)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0
        elif args.agent_command == "oidc":
            from pathlib import Path
            from .agent.issuer_key_management import IssuerKeyManager, MacOSKeychainSecretStore
            from .agent.issuer_enrollment import InstitutionalIssuerEnrollment
            from .agent.oidc_identity import OIDCIdentityTokenVerifier
            manager = IssuerKeyManager(registry, MacOSKeychainSecretStore())
            oidc_verifier = OIDCIdentityTokenVerifier(registry, manager)
            if args.oidc_command == "register-provider":
                report = oidc_verifier.register_provider(args.provider_id, args.issuer, args.client_id,
                    json.loads(Path(args.jwks_file).read_text(encoding="utf-8")),
                    args.evidence_digest, args.registered_by)
            elif args.oidc_command == "list-providers":
                report = {"providers": oidc_verifier.list_providers()}
            elif args.oidc_command == "challenge":
                report = oidc_verifier.create_challenge(args.provider_id, args.enrollment_id)
            elif args.oidc_command == "bind-subject":
                report = oidc_verifier.bind_subject(args.provider_id, args.enrollment_id,
                    args.subject_id, args.evidence_digest, args.declared_by)
            elif args.oidc_command == "revoke-provider":
                report = oidc_verifier.revoke_provider(args.provider_id, args.actor, args.note)
            else:
                enrollments = InstitutionalIssuerEnrollment(registry, manager).list_enrollments()
                matches = [r for r in enrollments if r["enrollment_id"] == args.enrollment_id and r["status"] == "ENROLLED"]
                if len(matches) != 1:
                    raise PermissionError("OIDC verification requires one enrolled issuer")
                token_text = Path(args.token_file).read_text(encoding="utf-8").strip()
                if token_text.startswith("{"):
                    token_text = json.loads(token_text)["id_token"]
                report = oidc_verifier.verify_id_token(args.provider_id, args.enrollment_id,
                    token_text, args.nonce, matches[0]["declared_person"], matches[0]["declared_role"])
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0
        elif args.agent_command == "identity-auth":
            from pathlib import Path
            from .agent.issuer_key_management import IssuerKeyManager, MacOSKeychainSecretStore
            from .agent.identity_authentication import IdentityAssertionVerifier
            manager = IssuerKeyManager(registry, MacOSKeychainSecretStore())
            identity = IdentityAssertionVerifier(registry, manager)
            if args.identity_command == "register-provider":
                try:
                    public_key = bytes.fromhex(args.public_key_hex)
                except ValueError as exc:
                    raise ValueError("public_key_hex must be hexadecimal") from exc
                report = identity.register_provider(args.provider_id, public_key, args.evidence_digest, args.registered_by)
            elif args.identity_command == "list-providers":
                report = {"providers": identity.list_providers()}
            elif args.identity_command == "challenge":
                report = identity.create_challenge(args.enrollment_id, args.provider_id)
            elif args.identity_command == "revoke-provider":
                report = identity.revoke_provider(args.provider_id, args.actor, args.note)
            else:
                report = identity.verify_assertion(json.loads(Path(args.assertion_file).read_text(encoding="utf-8")))
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0
        elif args.agent_command == "issuer-enrollment":
            from .agent.issuer_key_management import IssuerKeyManager, MacOSKeychainSecretStore
            from .agent.issuer_enrollment import InstitutionalIssuerEnrollment
            manager = IssuerKeyManager(registry, MacOSKeychainSecretStore())
            enrollment = InstitutionalIssuerEnrollment(registry, manager)
            if args.issuer_enrollment_command == "request":
                report = enrollment.enroll(args.issuer_id, args.key_id, args.authority_id, args.tool, args.requested_by)
            elif args.issuer_enrollment_command == "review":
                report = enrollment.review(args.enrollment_id, args.decision, args.reviewer, args.note)
            elif args.issuer_enrollment_command == "status":
                report = enrollment.change_status(args.enrollment_id, args.action, args.actor, args.note)
            else:
                report = {"enrollments": enrollment.list_enrollments()}
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0
        elif args.agent_command == "ledger":
            print(json.dumps(registry.agent_operations(args.limit), indent=2, ensure_ascii=False))
        elif args.agent_command == "evaluations":
            print(json.dumps(registry.agent_evaluations(args.limit), indent=2, ensure_ascii=False))
        elif args.agent_command == "failures":
            print(json.dumps(registry.agent_failures(args.limit), indent=2, ensure_ascii=False))
        elif args.agent_command == "supervise":
            from .agent.supervisor import supervise_and_record
            report = supervise_and_record(registry)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 2 if report["status"] == "HOLD" else 0
        elif args.agent_command == "recover":
            from .agent.recovery import recover_and_record
            plan = recover_and_record(registry)
            print(json.dumps(plan, indent=2, ensure_ascii=False))
            return 2 if plan["status"] == "HOLD" else 0
        elif args.agent_command == "incidents":
            from .agent.incidents import incidents_and_record
            report = incidents_and_record(registry, args.limit)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 2 if report["status"] == "HOLD" else 0
        elif args.agent_command == "reliability":
            from .agent.reliability import reliability_and_record
            report = reliability_and_record(registry, args.limit)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 2 if report["status"] == "HOLD" else 0
        elif args.agent_command == "workload":
            from .agent.workload import workload_and_record
            report = workload_and_record(registry, args.models, args.runs, args.timeout)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 2 if report["status"] == "HOLD" else 0
        elif args.agent_command == "resource-guard":
            from .agent.resource_guard import resource_guard_and_record
            report = resource_guard_and_record(registry)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 2 if report["status"] == "HOLD" else 0
        elif args.agent_command == "capacity":
            from .agent.capacity import capacity_and_record
            report = capacity_and_record(registry)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 2 if report["status"] == "HOLD" else 0
        elif args.agent_command == "assurance":
            from .agent.scheduler import run_assurance_cycle
            report = run_assurance_cycle(registry)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 2 if report["status"] == "HOLD" else 0
        elif args.agent_command == "schedule":
            from .agent.scheduler import run_scheduler
            try:
                reports = run_scheduler(registry, interval_seconds=args.interval_seconds,
                                        cycles=args.cycles)
            except KeyboardInterrupt:
                print("\nLocal assurance scheduler stopped by operator.")
                return 130
            print(json.dumps(reports, indent=2, ensure_ascii=False))
            return 2 if any(item["status"] == "HOLD" for item in reports) else 0
        elif args.agent_command == "route":
            from .agent.routing import route_and_record
            decision = route_and_record(registry, args.task_type)
            print(json.dumps(decision, indent=2, ensure_ascii=False))
            return 0 if decision["status"] == "ROUTED" else 2
        elif args.agent_command == "benchmark":
            from .agent.benchmark import benchmark_models
            import hashlib
            from .store import canonical
            report = benchmark_models(args.models, timeout=args.timeout)
            digest = hashlib.sha256(canonical(report).encode("utf-8")).hexdigest()
            event = registry.append_event("AGENT_MODEL_BENCHMARK", {
                "suite_version": report["suite_version"], "status": report["status"],
                "models_tested": report["models_tested"], "digest": digest,
                "model_summaries": [{"model": item["model"], "status": item["status"],
                                     "cases_passed": item["cases_passed"], "cases_total": item["cases_total"],
                                     "mean_latency_ms": item["mean_latency_ms"],
                                     "cases": [{"case": case["case"], "passed": case["passed"],
                                                "latency_ms": case["latency_ms"]} for case in item["cases"]]}
                                    for item in report["results"]]})
            report["digest"] = digest
            report["event_hash"] = event["event_hash"]
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0 if report["status"] == "PASS" else 2
        elif args.agent_command == "regression":
            from .agent.regression import run_regression_suite
            report = run_regression_suite()
            event = registry.append_event("AGENT_REGRESSION_SUITE", {
                "suite": report["suite"], "suite_version": report["suite_version"],
                "status": report["status"], "cases_passed": report["cases_passed"],
                "cases_total": report["cases_total"], "digest": report["digest"]})
            report["event_hash"] = event["event_hash"]
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0 if report["status"] == "PASS" else 2
        elif args.agent_command == "claims":
            from .agent.claim_intelligence import ClaimIntelligenceEngine
            engine = ClaimIntelligenceEngine(registry)
            if args.claims_command == "scan":
                result = engine.scan()
            elif args.claims_command == "graph":
                from .agent.claim_graph import ClaimGraphEngine
                result = ClaimGraphEngine(registry).assess()
            elif args.claims_command == "list":
                result = engine.list(args.limit)
            else:
                result = engine.review(args.claim_id, args.decision, args.reviewer, args.note)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        elif args.agent_command == "evidence-intake":
            from .agent.evidence_intake import EvidenceIntakeEngine
            result = EvidenceIntakeEngine(registry).register_file(args.path, args.classification,
                args.origin_type, args.origin_label, args.source_family, args.declared_by,
                args.media_type)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        elif args.agent_command == "evidence":
            from .agent.evidence_intelligence import EvidenceIntelligenceEngine
            report = EvidenceIntelligenceEngine(registry).inspect(args.digest, args.limit)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0 if report["status"] == "INSPECTED" else 2
        elif args.agent_command == "research":
            from .agent.research import ResearchDiscoveryEngine
            report = ResearchDiscoveryEngine(registry).discover(args.question, args.limit)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0 if report["status"] == "LOCAL_RECORDS_FOUND" else 2
        elif args.agent_command == "audit-ledger":
            from .agent.constitutional_audit_ledger import ConstitutionalAuditLedger
            result = ConstitutionalAuditLedger(registry).assess(args.limit)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if result["status"] == "PASS" else 2
        elif args.agent_command == "evidence-package":
            from .agent.governance_evidence_package import GovernanceEvidencePackageGenerator
            result = GovernanceEvidencePackageGenerator(registry).generate(args.output_dir, args.package_id, args.limit)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        elif args.agent_command == "verify-package":
            from .agent.governance_evidence_verifier import GovernanceEvidencePackageVerifier
            result = GovernanceEvidencePackageVerifier().verify(args.package_dir)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if result["status"] == "PASS" else 2
        elif args.agent_command == "review-intelligence":
            from .agent.governance_review_intelligence import GovernanceReviewIntelligence
            result = GovernanceReviewIntelligence(registry).assess()
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if result["status"] == "HOLD" else 0
        elif args.agent_command == "institutional-readiness":
            from .agent.institutional_readiness import InstitutionalReadinessEngine
            result = InstitutionalReadinessEngine(registry).assess()
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if result["status"] == "HOLD" else 0
        elif args.agent_command == "operating-system":
            from .agent.governance_operating_system import GovernanceOperatingSystem
            engine = GovernanceOperatingSystem(registry)
            if args.operating_command == "charter-draft":
                result = engine.draft_charter(args.charter_id, args.title, args.principle,
                    args.permitted_category, args.required_policy, args.source_digest, args.author)
            elif args.operating_command == "policy-draft":
                result = engine.draft_policy(args.policy_id, args.category, args.required_role,
                    args.required_topic, args.source_digest, args.author, args.policy_text)
            elif args.operating_command == "review":
                result = engine.review(args.draft_id, args.decision, args.reviewer, args.note)
            elif args.operating_command == "foundation":
                result = engine.assess_charter_foundation(args.title, args.principle,
                    args.source_digest, args.limit)
            elif args.operating_command == "list":
                result = engine.list_drafts()
            else:
                result = engine.assess()
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if isinstance(result, dict) and result.get("status") in {"HOLD", "FOUNDATION_GAPS"} else 0
        elif args.agent_command == "decision-trace":
            from .agent.decision_traceability import DecisionTraceabilityEngine
            result = DecisionTraceabilityEngine(registry).assess(args.receipt_id)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if result["status"] == "TRACEABLE_FOR_HUMAN_REVIEW" else 2
        elif args.agent_command == "decision":
            from .agent.decision_assurance import DecisionAssuranceEngine
            report = DecisionAssuranceEngine(registry).assess(args.question, args.required_topic, args.limit)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 2 if report["status"] != "READY_FOR_HUMAN_REVIEW" else 0
        elif args.agent_command == "governance":
            from .agent.governance_control import GovernanceControlPlane
            engine = GovernanceControlPlane(registry)
            if args.governance_command == "register":
                result = engine.register_policy(args.policy_id, args.category, args.required_role,
                    args.required_topic, args.source_digest, args.authored_by, args.policy_text, args.version)
            elif args.governance_command == "policies":
                result = engine.list_policies()
            elif args.governance_command == "verify":
                result = engine.verify()
            elif args.governance_command == "status":
                result = engine.assessment_status(args.policy_id, args.version, args.assessment_digest)
            elif args.governance_command == "record":
                result = engine.record_decision(args.policy_id, args.version, args.assessment_digest,
                    args.decision, args.approver, args.approver_role, args.note)
            else:
                result = engine.list_decisions()
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if not isinstance(result, dict) or result.get("status") not in {"HOLD"} else 2
        elif args.agent_command == "constitutional":
            from .agent.constitutional_governance import ConstitutionalGovernanceEngine
            engine = ConstitutionalGovernanceEngine(registry)
            if args.constitutional_command == "register":
                result = engine.register(args.charter_id, args.version, args.title, args.principle,
                    args.permitted_category, args.required_policy, args.source_digest, args.authored_by)
            elif args.constitutional_command == "propose":
                result = engine.propose_amendment(args.charter_id, args.base_version, args.title,
                    args.principle, args.permitted_category, args.required_policy, args.source_digest,
                    args.proposed_by, args.reason)
            elif args.constitutional_command == "review":
                result = engine.review_amendment(args.proposal_id, args.decision, args.reviewer, args.note)
            elif args.constitutional_command == "proposals":
                result = engine.list_amendments()
            elif args.constitutional_command == "list":
                result = engine.list_charters()
            elif args.constitutional_command == "verify":
                result = engine.verify()
            else:
                result = engine.assess()
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if isinstance(result, dict) and result.get("status") == "HOLD" else 0
        elif args.agent_command == "constitutional-alignment":
            from .agent.constitutional_alignment import ConstitutionalAlignmentEngine
            result = ConstitutionalAlignmentEngine(registry).assess(args.charter_id)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if result["status"] == "ALIGNED_FOR_HUMAN_REVIEW" else 2
        elif args.agent_command == "governance-lifecycle":
            from .agent.governance_lifecycle import GovernanceLifecycleEngine
            engine = GovernanceLifecycleEngine(registry)
            if args.lifecycle_command == "policy":
                result = engine.policy_transition(args.policy_id, args.version, args.action, args.source_digest, args.actor, args.reason)
            elif args.lifecycle_command == "succession":
                result = engine.succession(args.authority_id, args.successor_person, args.successor_role, args.source_digest, args.actor, args.reason)
            elif args.lifecycle_command == "evidence-review":
                result = engine.evidence_review(args.source_digest, args.actor, args.outcome, args.note, args.authority_basis)
            elif args.lifecycle_command == "list":
                result = engine.list_records()
            else:
                result = engine.assess()
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if isinstance(result, dict) and result.get("status") == "HOLD" else 0
        elif args.agent_command == "sod":
            from .agent.separation_duties import SeparationOfDutiesEngine
            engine = SeparationOfDutiesEngine(registry)
            if args.sod_command == "declare-conflict":
                result = engine.declare(args.person, args.related_party, args.relationship, args.scope, args.source_digest, args.declared_by)
            elif args.sod_command == "conflicts":
                result = engine.list_declarations()
            else:
                result = engine.assess(args.policy_id, args.version, args.assessment_digest)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if isinstance(result, dict) and result.get("status") == "HOLD" else 0
        elif args.agent_command == "authority":
            from .agent.authority_registry import InstitutionalAuthorityRegistry
            engine = InstitutionalAuthorityRegistry(registry)
            if args.authority_command == "declare":
                result = engine.declare(args.person, args.role, args.scope, args.source_digest, args.valid_from, args.expires_at, args.declared_by, args.delegated_by)
            elif args.authority_command == "revoke":
                result = engine.revoke(args.authority_id, args.revoked_by, args.reason)
            elif args.authority_command == "list":
                result = engine.list_records()
            else:
                result = engine.assess()
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if isinstance(result, dict) and result.get("status") == "HOLD" else 0
        elif args.agent_command == "lifecycle":
            from .agent.evidence_lifecycle import EvidenceLifecycleEngine
            result = EvidenceLifecycleEngine(registry).assess(args.stale_after_days)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        elif args.agent_command == "source-intelligence":
            from .agent.evidence_conflict_currency import EvidenceConflictCurrencyEngine
            result = EvidenceConflictCurrencyEngine(registry).assess(args.stale_after_days, args.limit)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        elif args.agent_command == "evidence-dossier":
            from .agent.institutional_evidence_dossier import InstitutionalEvidenceDossier
            result = InstitutionalEvidenceDossier(registry).build(
                args.question, args.required_topic, args.profile, args.limit)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if result.get("status") == "HOLD" else 0
        elif args.agent_command == "evidence-standards":
            from .agent.evidence_acceptance_matrix import EvidenceAcceptanceMatrix
            engine = EvidenceAcceptanceMatrix(registry)
            result = engine.profiles() if args.standards_command == "list" else engine.assess(args.profile_id, args.limit)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if isinstance(result, dict) and result.get("status") == "HOLD" else 0
        elif args.agent_command == "trust-boundary":
            from .agent.evidence_trust_boundary import EvidenceTrustBoundaryEngine
            result = EvidenceTrustBoundaryEngine(registry).assess(args.limit)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if result.get("status") == "HOLD" else 0
        elif args.agent_command == "evidence-impact":
            from .agent.evidence_impact import EvidenceImpactEngine
            result = EvidenceImpactEngine(registry).assess(args.limit)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if result.get("status") == "HOLD" else 0
        elif args.agent_command == "evidence-revalidation":
            from .agent.evidence_revalidation import EvidenceRevalidationWorkflow
            engine = EvidenceRevalidationWorkflow(registry)
            if args.revalidation_command == "open":
                result = engine.open_cases(args.limit)
            elif args.revalidation_command == "list":
                result = engine.list_cases()
            else:
                result = engine.review(args.case_id, args.decision, args.reviewer, args.note)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 2 if isinstance(result, dict) and result.get("status") == "HOLD" else 0
        elif args.agent_command == "origins":
            from .agent.source_origin import SourceOriginEngine
            engine = SourceOriginEngine(registry)
            if args.origins_command == "assess":
                result = engine.assess()
            else:
                result = engine.record(args.digest, args.origin_type, args.origin_label,
                                       args.source_family, args.declared_by)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        elif args.agent_command == "knowledge":
            from .agent.knowledge import KnowledgeEngine
            engine = KnowledgeEngine(registry)
            if args.knowledge_command == "propose":
                result = engine.propose(args.content, args.source_ref, args.tag)
            elif args.knowledge_command == "review":
                result = engine.review(args.knowledge_id, args.decision, args.reviewer, args.note)
            else:
                result = engine.list(args.limit)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        elif args.agent_command == "consensus":
            from .agent.consensus import assess_consensus
            findings = [json.loads(value) for value in args.finding]
            report = assess_consensus(registry, findings)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0 if report["status"] == "CORROBORATION_RECORDED" else 2
        elif args.agent_command == "coordinate":
            from .agent.coordination import coordinate_agents
            assignments = []
            for raw in args.assignment:
                parts = raw.split(":", 2)
                if len(parts) != 3:
                    raise SystemExit("--assignment must use ID:ROLE:TASK")
                task_id, role, task = parts
                dependencies = [assignments[-1]["id"]] if assignments else []
                assignments.append({"id": task_id, "role": role, "task": task,
                                    "depends_on": dependencies})
            tools = ToolRegistry()
            tools.register(ToolSpec(
                name="registry_summary",
                description="Read the local registry summary. No changes are made.",
                parameters={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
                handler=registry.summary, requires_approval=False))
            tools.register(ToolSpec(
                name="verify_registry",
                description="Verify local event and evidence integrity. Read-only.",
                parameters={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
                handler=registry.verify, requires_approval=False))
            def run_role(role, prompt):
                runtime = AgentRuntime(OllamaModel(model=args.model), tools, registry,
                                       max_steps=args.max_steps)
                return runtime.run(prompt)
            report = coordinate_agents(registry, assignments, run_role)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0 if report["status"] == "COMPLETED" else 2
        elif args.agent_command == "orchestrate":
            from .agent.orchestration import orchestrate_tasks
            tools = ToolRegistry()
            tools.register(ToolSpec(
                name="registry_summary",
                description="Read the local registry summary. No changes are made.",
                parameters={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
                handler=registry.summary, requires_approval=False))
            tools.register(ToolSpec(
                name="verify_registry",
                description="Verify local event and evidence integrity. Read-only.",
                parameters={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
                handler=registry.verify, requires_approval=False))
            def run_one(task):
                runtime = AgentRuntime(OllamaModel(model=args.model), tools, registry,
                                       max_steps=args.max_steps)
                return runtime.run(task)
            report = orchestrate_tasks(registry, args.tasks, run_one)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 0 if report["status"] == "COMPLETED" else 2
        elif args.agent_command == "run":
            from .agent.preflight import runtime_preflight
            preflight = runtime_preflight(registry)
            if not preflight["allowed"]:
                print(json.dumps({"status": "HOLD", "reason": "runtime resource preflight blocked execution",
                                  "preflight": preflight}, indent=2, ensure_ascii=False))
                return 2
            tools = ToolRegistry()
            tools.register(ToolSpec(
                name="registry_summary",
                description="Read the local registry summary. No changes are made.",
                parameters={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
                handler=registry.summary,
                requires_approval=False,
            ))
            tools.register(ToolSpec(
                name="verify_registry",
                description="Verify local event and evidence integrity. Read-only.",
                parameters={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
                handler=registry.verify,
                requires_approval=False,
            ))
            tools.register(ToolSpec(
                name="capture_host_profile",
                description="Capture a privacy-filtered host profile into the local evidence registry.",
                parameters={"type": "object", "properties": {}, "required": [], "additionalProperties": False},
                handler=registry.capture_host_profile,
                requires_approval=True,
            ))

            def review(spec, arguments):
                print("\n" + "=" * 68)
                print("PROTECTED ACTION — HUMAN REVIEW REQUIRED")
                print("Tool:", spec.name)
                print("Purpose:", spec.description)
                print("Exact arguments:", json.dumps(arguments, indent=2, ensure_ascii=False))
                print("This action may write to your local registry.")
                try:
                    answer = input("Type APPROVE to execute this exact call; anything else denies: ")
                except (EOFError, KeyboardInterrupt):
                    print("Approval unavailable; action denied.")
                    return False
                approved = answer.strip() == "APPROVE"
                print("Decision:", "APPROVED" if approved else "DENIED")
                return approved

            route_decision = None
            if args.routing_profile:
                from .agent.routing import route_and_record
                route_decision = route_and_record(registry, args.routing_profile)
                if route_decision["status"] != "ROUTED":
                    print(json.dumps({"status": "HOLD", "reason": "routing evidence unavailable",
                                      "routing": route_decision}, indent=2, ensure_ascii=False))
                    return 2
                selected_model = route_decision["model"]
            else:
                selected_model = args.model or "qwen3:8b"
            runtime = AgentRuntime(OllamaModel(model=selected_model), tools, registry,
                                   max_steps=args.max_steps, max_model_retries=args.model_retries)
            result = runtime.run(args.task, approval_handler=review)
            result["model_selection"] = {
                "model": selected_model,
                "mode": "EVIDENCE_ROUTED" if route_decision else ("EXPLICIT" if args.model else "DEFAULT"),
                "routing_profile": args.routing_profile,
                "route_event_hash": route_decision.get("route_event_hash") if route_decision else None,
            }
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if result["status"] == "COMPLETED" else 2
    elif args.command == "memory":
        store = MemoryStore(registry)
        if args.memory_command == "add":
            result = store.remember(args.content, args.tag, args.classification)
            print(json.dumps({key: value for key, value in result.items() if key != "content"}, indent=2))
        elif args.memory_command == "search":
            print(json.dumps(store.retrieve(args.query, args.limit), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
