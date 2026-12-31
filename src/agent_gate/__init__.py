"""agent-gate: policy firewall between LLM agents and their tools."""

from agent_gate.gate import GateDecision, GateService

__all__ = ["GateDecision", "GateService", "__version__"]

__version__ = "0.1.0"
