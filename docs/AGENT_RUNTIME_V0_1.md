# Agent Runtime v0.1

## Purpose

The first runtime slice adds a bounded tool loop to the existing DAR-Z local-first workbench. It is an offline execution harness, not a hosted agent service or a production deployment.

## Components

- `ScriptedModel`: deterministic model adapter for tests and offline demonstrations. No API key or network connection is required.
- `ToolRegistry`: explicit allow-list of callable tools. Tool schemas are exposed to the model adapter; tools are never discovered or loaded dynamically.
- `ToolSpec`: declares a tool name, description, object-argument schema, handler, and whether explicit approval is required.
- `AgentRuntime`: enforces a 1–25 step bound, validates tool arguments, denies unregistered tools, and fails closed when an approval-required tool is not approved.
- `Registry` integration: each run appends an `AGENT_RUN_RECEIPT` event to the existing hash-linked SQLite event register when a registry is supplied.

## Minimal offline example

```python
from darztech.agent import AgentRuntime, ScriptedModel, ToolRegistry, ToolSpec
from darztech.store import Registry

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
registry = Registry()
registry.initialize()
result = AgentRuntime(model, tools, registry, max_steps=3).run("Run the echo tool")
print(result)
```

## Safety boundary

- Tools are registered by application code; the model cannot add tools.
- Approval-required tools are denied unless their exact names are supplied in the run's `approved_tools` set.
- Unknown tools, unknown arguments, missing required arguments, and invalid argument types are rejected.
- The runtime does not provide shell, browser, network, filesystem, credential, or remote execution tools.
- A completed run means the model adapter returned a terminal response after the loop; it is not proof that an external business outcome occurred.
- Event hashes provide tamper evidence relative to the local database, not independent attestation.
- Do not connect real-world side-effect tools or sensitive institutional data before threat modeling, identity/authorization design, audit review, and security testing.

## Current limitations

This slice does not yet include a live LLM provider, streaming, persistent conversation memory, retrieval/RAG, MCP, multi-agent coordination, durable job recovery, cost accounting, human approval UI, or an external evaluation harness. The scripted model is intentionally deterministic so the control loop can be tested without spending money or sending data to a provider.
