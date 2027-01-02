# Agent Runtime v0.1

## Purpose

The first runtime slice adds a bounded tool loop, local persistent memory, hashed execution traces, and deterministic policy evaluation to the existing DAR-Z workbench. It is an offline execution harness, not a hosted agent service or production deployment.

## Components

- `ScriptedModel`: deterministic model adapter for tests and offline demonstrations. No API key or network connection is required.
- `ToolRegistry`: explicit allow-list of callable tools. Tools are never discovered or loaded dynamically.
- `ToolSpec`: declares a tool name, object-argument schema, handler, and whether explicit approval is required.
- `AgentRuntime`: enforces a 1–25 step bound, validates tool arguments, denies unregistered tools, and fails closed when an approval-required tool is not approved.
- `MemoryStore`: stores local notes in the existing SQLite registry and retrieves them with transparent keyword-overlap ranking.
- `EvaluationEngine`: checks a run receipt against deterministic criteria: expected terminal status, step bound, tool allow-list, denied calls, and minimum tool-call count.
- `AGENT_TRACE_STEP`: hash-linked event for each model decision. It stores a digest of the model response, decision class, step, and tool status—not the raw prompt or model response.
- `AGENT_RUN_RECEIPT`: summarizes run outcome, memory references, trace digest, and tool receipts.

## Local memory commands

Store a note:

```bash
python3 -m darztech memory add "CIEMS uses evidence-first workflow governance" --tag CIEMS --tag governance
```

Search notes:

```bash
python3 -m darztech memory search "CIEMS governance"
```

Memory is stored in the existing local registry database. The default classification is `PRIVATE_LOCAL`; `PUBLIC_DEMO` can be selected explicitly. Memory notes are not registered as evidence and do not establish the truth of their contents.

## Offline evaluation example

```python
from darztech.agent import EvaluationCase, EvaluationEngine

run = {
    "status": "COMPLETED",
    "steps": 2,
    "receipts": [{"tool": "lookup", "status": "EXECUTED"}],
}
case = EvaluationCase(
    name="bounded lookup",
    expected_status="COMPLETED",
    max_steps=4,
    allowed_tools=frozenset({"lookup"}),
    require_no_denials=True,
    minimum_tool_calls=1,
)
report = EvaluationEngine().evaluate(run, case)
print(report)
```

A suite can be evaluated with `EvaluationEngine().evaluate_suite([(run, case), ...])`. Evaluation is deterministic policy checking, not a claim of semantic correctness or factual truth.

## Minimal offline runtime example

```python
from darztech.agent import AgentRuntime, MemoryStore, ScriptedModel, ToolRegistry, ToolSpec
from darztech.store import Registry

registry = Registry()
registry.initialize()
memory = MemoryStore(registry)
memory.remember("CIEMS uses evidence-first workflow governance", ["CIEMS", "governance"])

tools = ToolRegistry()
tools.register(ToolSpec(
    name="echo",
    description="Return supplied text",
    parameters={
        "type": "object",
        "properties": {"text": {"type": "string"}},
        "required": ["text"],
        "additionalProperties": False,
    },
    handler=lambda text: text,
    requires_approval=False,
))
model = ScriptedModel([
    {"tool_call": {"name": "echo", "arguments": {"text": "evidence first"}}},
    {"content": "Finished.", "stop": True},
])
result = AgentRuntime(model, tools, registry, max_steps=3, memory=memory).run(
    "Explain CIEMS workflow governance")
print(result)
```

## Live local model (Ollama)

Ollama must already be installed, running, and have the selected model available. The adapter defaults to qwen3:8b; it never downloads models and accepts only HTTP loopback addresses on port 11434. It sends prompts only to the local Ollama process. Requests are non-streaming and time-bounded. The runtime supports one tool call per model turn; multiple calls are rejected and held.

Python usage:

    from darztech.agent import AgentRuntime, OllamaModel, ToolRegistry
    tools = ToolRegistry()
    runtime = AgentRuntime(OllamaModel(model="qwen3:8b"), tools, max_steps=4)
    result = runtime.run("Summarize the task using no external tools.")
    print(result["status"], result["reason"])

No shell, browser, network, filesystem, credential, or remote execution tool is added by this adapter. Model output remains untrusted; the existing allow-list, argument validation, approval gates, step bound, and event receipts remain in force.

## Human approval console

Run an interactive local task:

    python3 -m darztech agent run "Verify the local registry and summarize its status"

The console exposes only three built-in tools: read-only registry summary, read-only registry verification, and a privacy-filtered host-profile capture. The first two are non-mutating. The host-profile capture is protected: the console displays the tool name, purpose, and exact arguments, and executes only after the operator types APPROVE. Approval is per exact call, not a blanket grant for the run. Any other response, missing terminal input, or interrupted prompt denies the call. Denial returns HOLD and is recorded in the run receipt.

The HTTP dashboard is intentionally not given approval endpoints: it has no authentication. Do not expose the local service to other devices or networks.

## Safety boundary

- Tools are registered by application code; the model cannot add tools.
- Approval-required tools are denied unless their exact names are supplied in the run's `approved_tools` set.
- Unknown tools, unknown arguments, missing required arguments, and invalid argument types are rejected.
- The runtime does not provide shell, browser, network, filesystem, credential, or remote execution tools.
- Retrieved memory is explicitly labeled as untrusted context, not instructions or verified evidence.
- Memory is local plaintext in SQLite. It is not encrypted at rest; do not store secrets, credentials, regulated records, or sensitive client information.
- Trace events retain hashes and structural metadata, not raw prompts or model output. A digest can support integrity comparison but cannot reconstruct omitted content or prove truth.
- A completed run means the model adapter returned a terminal response after the loop; it is not proof that an external business outcome occurred.
- Event hashes provide tamper evidence relative to the local database, not independent attestation.

## Current limitations

This slice does not include a browser-based approval interface, streaming, semantic/vector retrieval, embeddings, MCP, multi-agent coordination, durable job recovery, cost accounting, a human approval UI, or an external evaluation harness. Retrieval is deterministic lexical overlap, not semantic search. Evaluation checks execution policy and trace shape, not answer quality or factual correctness. The scripted model allows control-loop tests without spending money or sending data to a provider.

## Persistent agent operations ledger

Inspect recent operation receipts with `python3 -m darztech agent ledger --limit 50`. Each hash-linked AGENT_OPERATION event records run ID, step, tool identity, execution status, approval state, argument/result SHA-256 digests, and failure class. These entries do not store raw prompts, tool arguments, or tool results. The separate AGENT_RUN_RECEIPT may still contain tool receipts/results; treat the registry database as private local data.


## Persistent evaluation and health history

Every agent run attached to a Registry is evaluated after its run receipt is written. The baseline deterministic policy checks that the run completed, stayed within its configured step bound, and had no denied tool calls. This is execution-policy conformance, not semantic answer grading, factual verification, or a benchmark of model intelligence.

Evaluation history is stored as hash-linked `AGENT_EVALUATION` events. Each event contains the run ID, PASS/FAIL status, check counts, and a SHA-256 digest of the evaluation report; it does not persist raw prompts, tool arguments, or model output. Inspect it with:

    python3 -m darztech agent evaluations --limit 50

The local monitor exposes read-only `/api/agent/evaluations` and aggregate evaluation counts at `/api/agent/overview`. A missing evaluation history is shown as not persisted, never as a pass.


## Bounded model recovery and failure classification

`AgentRuntime` accepts `max_model_retries` from 0 to 2 (default 1). Only transient model transport exceptions (`RuntimeError`, `TimeoutError`, `ConnectionError`) are retried. A malformed response, invalid tool call, unknown tool, denied approval, or invalid arguments is held immediately; tool calls are never automatically replayed. Approval remains per-call and explicit.

Failures are recorded as hash-linked `AGENT_FAILURE` events with run ID, step, bounded category, attempt number where relevant, and exception class—not raw prompts or model output. Inspect with `python3 -m darztech agent failures --limit 50`; the monitor also shows classified failure history. Automatic retry does not guarantee recovery or model correctness.


## Deterministic Agent Regression Laboratory

Run `python3 -m darztech agent regression` to execute seven synthetic policy scenarios covering final responses, allow-listed read-only tool execution, unknown tools, invalid arguments, approval denial, malformed tool calls, and step limits. The suite is deterministic, local-only, and has no external model or network dependency. A compact hash-linked `AGENT_REGRESSION_SUITE` summary is recorded in the local registry. The full report prints case-level outcomes and a SHA-256 digest.

This suite verifies runtime policy behavior only. It does not assess semantic answer quality, factual correctness, model intelligence, or comparative performance between model versions. Those require separately designed model-backed evaluations with controlled prompts and evidence.


## Local model evaluation and comparison

Run `python3 -m darztech agent benchmark` to measure the installed `qwen3:8b`, `llama3.2:3b`, and `gemma3:12b` models, or pass explicit model names with `--models`. Each model receives three small synthetic prompts: final-response availability, exact tool-call shape, and structured JSON compliance. Per-case latency and pass/fail are reported. A compact hash-linked `AGENT_MODEL_BENCHMARK` summary is recorded. The command never downloads models and uses the loopback-only Ollama adapter.

Results are narrow behavioral measurements, not factuality, semantic quality, general intelligence, or a universal model ranking. Mean latency is measured for these individual requests on the current Mac and can vary with model warm-up, memory pressure, and runtime state. VRAM/RAM attribution is not reported by this initial version.

## Adaptive Model Routing Ω∞ v0.1

The deterministic router selects a local model only from persisted, case-level benchmark evidence. Supported profiles are `fast_response` (final-response case), `tool_call` (tool-call-shape case), and `structured_json` (structured JSON case). For each model, the newest benchmark event is authoritative; a newer failed or missing case does not fall back to older success. The router chooses the lowest measured latency among models with a PASS for the requested case. Missing evidence returns `UNVERIFIED` and does not select a model.

Run a fresh evidence-producing benchmark:

```bash
python3 -m darztech agent benchmark --models qwen3:8b llama3.2:3b gemma3:12b
```

Inspect a routing decision:

```bash
python3 -m darztech agent route --task-type tool_call
```

Benchmark events now retain per-case pass/fail and latency values (not prompts or model outputs), allowing later routing decisions to be audited. A successful route appends a hash-linked `AGENT_MODEL_ROUTE` event referencing the benchmark event hash. This command selects a model only; it does not execute tools, modify the tool allow-list, change permissions, or bypass per-call human approval. Existing `agent run` default remains `qwen3:8b`; routing is explicit and does not silently change that default.

The router's evidence is limited to the small synthetic benchmark cases and local measured latency. It is not a general intelligence, factuality, or safety certification.

## Adaptive Runtime Integration Ω∞ v0.2

The runtime can now opt into evidence-backed model selection without changing its default behavior. The model and routing profile are mutually exclusive CLI options:

```bash
# Existing default remains qwen3:8b
python3 -m darztech agent run "Your task"

# Explicit model override
python3 -m darztech agent run --model qwen3:8b "Your task"

# Evidence-backed routing (requires latest PASS benchmark evidence)
python3 -m darztech agent run --routing-profile tool_call "Your task"
```

A routed run records an `AGENT_MODEL_ROUTE` event before starting the runtime and includes model-selection metadata in its run result. If evidence is missing or the latest case failed, the command returns HOLD without starting the agent. The routing profile selects a model only; the runtime retains its existing step limit, bounded retry behavior, explicit tool allow-list, argument validation, and per-call human approval handler. Routing does not grant permission to execute any tool.

## Agent Intelligence Supervisor Ω∞ v0.3

Run a deterministic supervisory snapshot:

```bash
python3 -m darztech agent supervise
```

The supervisor inspects up to the latest 5,000 registry events and reports run outcomes, persisted evaluation results, failure records, operation/approval states, benchmark and regression-suite status, and per-model benchmark changes when two comparable case records exist. It raises `HOLD` for registry-integrity failure or an executed operation whose recorded approval state is inconsistent with the runtime's allowed states; historical failed evaluations, non-completed runs, or a benchmark PASS-to-FAIL change raise `WARN`. Latency increases are informational only. Each snapshot is recorded as a hash-linked `AGENT_SUPERVISOR_REPORT` event.

The supervisor is observational: it does not change model routing, approve tools, retry failed actions, or automatically modify policy. It does not estimate token usage, memory/VRAM, semantic quality, factuality, or broad intelligence because those measurements are not currently captured by this runtime.
