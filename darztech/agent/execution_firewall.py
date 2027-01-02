from __future__ import annotations

import hashlib
from typing import Any, Callable

from .runtime import ToolSpec
from ..store import canonical


class ExecutionAuthorizationFirewall:
    """Additional fail-closed gate backed by an explicitly supplied verifier.

    The verifier is an integration boundary, not an identity provider. This
    package deliberately supplies no default verifier because operator-declared
    names and local governance receipts do not authenticate a person.
    """

    def __init__(self, verifier: Callable[[dict[str, Any]], dict[str, Any]]):
        if not callable(verifier):
            raise ValueError("a trusted authorization verifier is required")
        self.verifier = verifier

    def authorize(self, spec: ToolSpec, arguments: dict[str, Any],
                  argument_digest: str) -> bool:
        if not isinstance(spec, ToolSpec) or not isinstance(arguments, dict):
            return False
        expected_digest = hashlib.sha256(canonical(arguments).encode("utf-8")).hexdigest()
        if not isinstance(argument_digest, str) or argument_digest != expected_digest:
            return False
        request = {
            "tool": spec.name,
            "argument_digest": expected_digest,
            "requires_explicit_action_approval": True,
            "governance_approval_is_not_execution_authority": True,
            "dossier_closure_is_not_execution_authority": True,
        }
        try:
            result = self.verifier(request)
        except Exception:
            return False
        if not isinstance(result, dict):
            return False
        return (
            result.get("status") == "AUTHORIZED_FOR_EXACT_ACTION"
            and result.get("tool") == spec.name
            and result.get("argument_digest") == expected_digest
            and result.get("identity_authenticated") is True
            and result.get("authority_verified") is True
            and result.get("evidence_verified") is True
            and result.get("decision") == "APPROVE"
            and result.get("explicit_action_approval_required") is True
        )
