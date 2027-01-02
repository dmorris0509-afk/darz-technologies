"""Bounded, local-first agent runtime primitives."""
from .evaluation import EvaluationCase, EvaluationEngine
from .memory import MemoryStore
from .ollama import OllamaModel
from .runtime import AgentRuntime, ScriptedModel, ToolRegistry, ToolSpec
from .execution_firewall import ExecutionAuthorizationFirewall

__all__ = ["ExecutionAuthorizationFirewall", "AgentRuntime", "EvaluationCase", "EvaluationEngine", "MemoryStore", "OllamaModel",
           "ScriptedModel", "ToolRegistry", "ToolSpec"]

from .regression import run_regression_suite
from .benchmark import benchmark_model, benchmark_models
