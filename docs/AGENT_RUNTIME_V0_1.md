# Agent Runtime v0.1

## Purpose

The first runtime slice adds a bounded tool loop and local persistent memory to the existing DAR-Z workbench. It is an offline execution harness, not a hosted agent service or production deployment.

## Components

- `ScriptedModel`: deterministic model adapter for tests and offline demonstrations. No API key or network connection is required.
- `ToolRegistry`: explicit allow-list of callable tools. Tools are never discovered or loaded dynamically.
- `ToolSpec`: declares a tool name, object-argument schema, handler, and whether explicit approval is required.
- `AgentRuntime`: enforces a 1–25 step bound, validates tool arguments, denies unregistered tools, and fails closed when an approval-required tool is not approved.
- `MemoryStore`: stores local notes in the existing SQLite registry and retrieves them with transparent keyword-overlap ranking.
- `Registry` integration: memory writes and agent-run receipts append hash-linked events.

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

## Safety boundary

- Tools are registered by application code; the model cannot add tools.
- Approval-required tools are denied unless their exact names are supplied in the run's `approved_tools` set.
- Unknown tools, unknown arguments, missing required arguments, and invalid argument types are rejected.
- The runtime does not provide shell, browser, network, filesystem, credential, or remote execution tools.
- Retrieved memory is explicitly labeled as untrusted context, not instructions or verified evidence.
- Memory is local plaintext in SQLite. It is not encrypted at rest; do not store secrets, credentials, regulated records, or sensitive client information.
- A completed run means the model adapter returned a terminal response after the loop; it is not proof that an external business outcome occurred.
- Event hashes provide tamper evidence relative to the local database, not independent attestation.

## Current limitations

This slice does not include a live LLM provider, streaming, semantic/vector retrieval, embeddings, MCP, multi-agent coordination, durable job recovery, cost accounting, a human approval UI, or an external evaluation harness. Retrieval is deterministic lexical overlap, not semantic search. The scripted model allows control-loop tests without spending money or sending data to a provider.
