"""Sandboxed local tools and deterministic mock agent for agent-gate demos."""

from agent_gate.demo_agent.agent import (
    AgentRunResult,
    CallOutcome,
    MockAgent,
    PlannedCall,
    run_demo_plan,
)
from agent_gate.demo_agent.tools import (
    DEFAULT_MAX_OUTBOX_SIZE,
    DEFAULT_MAX_READ_BYTES,
    MAX_READ_BYTES_LIMIT,
    READ_FILE_ACCESS_DENIED,
    CannedHttpResponse,
    DemoTools,
    EmailMessage,
    ToolExecutionError,
)

__all__ = [
    "DEFAULT_MAX_OUTBOX_SIZE",
    "DEFAULT_MAX_READ_BYTES",
    "MAX_READ_BYTES_LIMIT",
    "READ_FILE_ACCESS_DENIED",
    "AgentRunResult",
    "CallOutcome",
    "CannedHttpResponse",
    "DemoTools",
    "EmailMessage",
    "MockAgent",
    "PlannedCall",
    "ToolExecutionError",
    "run_demo_plan",
]
