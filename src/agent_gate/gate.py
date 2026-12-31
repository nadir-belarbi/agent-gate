"""Transport-agnostic gate evaluation and fail-closed audit service."""

from __future__ import annotations

import hashlib
import logging
import os
import stat
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from agent_gate.audit import AuditEntry, AuditLogger
from agent_gate.policy import (
    MAX_POLICY_BYTES,
    DecisionAction,
    Policy,
    PolicyLoadError,
    ToolCallRequest,
    load_policy_text,
)
from agent_gate.policy import evaluate as evaluate_policy
from agent_gate.request_parser import SENTINEL_INVALID, reason_code_for_decision

logger = logging.getLogger("agent_gate")

AuditStore = AuditLogger


@dataclass(frozen=True, slots=True)
class GateDecision:
    """Persisted firewall decision returned by GateService."""

    decision_id: str
    action: DecisionAction
    rule_id: str | None
    reason: str
    reason_code: str


def _utc_timestamp() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _new_decision_id() -> str:
    return str(uuid.uuid4())


def load_policy_with_hash(path: Path) -> tuple[Policy, str]:
    """Read raw policy bytes once, hash them with SHA-256, and validate strictly."""
    try:
        with path.open("rb") as handle:
            file_stat = os.fstat(handle.fileno())
            if not stat.S_ISREG(file_stat.st_mode):
                raise PolicyLoadError("Policy path is not a regular file.")
            if file_stat.st_size > MAX_POLICY_BYTES:
                raise PolicyLoadError(
                    f"Policy file exceeds maximum size of {MAX_POLICY_BYTES} bytes."
                )
            raw_bytes = handle.read(MAX_POLICY_BYTES + 1)
    except PolicyLoadError:
        raise
    except FileNotFoundError:
        raise PolicyLoadError("Policy file was not found.") from None
    except OSError:
        if path.is_dir():
            raise PolicyLoadError("Policy path is not a regular file.") from None
        raise PolicyLoadError("Unable to read policy file.") from None

    if len(raw_bytes) > MAX_POLICY_BYTES:
        raise PolicyLoadError(f"Policy file exceeds maximum size of {MAX_POLICY_BYTES} bytes.")

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyLoadError("Policy file is not valid UTF-8.") from None

    policy = load_policy_text(raw_text, max_bytes=MAX_POLICY_BYTES)
    policy_hash = hashlib.sha256(raw_bytes).hexdigest()

    if path.name == "demo.yaml":
        logger.warning("Loaded demo-only policy file; do not use in production.")

    return policy, policy_hash


class GateService:
    """Evaluates tool calls against a policy and commits audit rows fail-closed.

    Shared by both HTTP (`POST /evaluate`) and direct Python library callers.
    """

    def __init__(self, policy: Policy, policy_hash: str, audit_store: AuditStore) -> None:
        self._policy = policy
        self._policy_hash = policy_hash
        self._audit_store = audit_store

    @property
    def policy(self) -> Policy:
        """Return the loaded immutable policy."""
        return self._policy

    @property
    def policy_hash(self) -> str:
        """Return the SHA-256 hex digest of the raw policy bytes."""
        return self._policy_hash

    @property
    def audit_store(self) -> AuditStore:
        """Return the backing append-only audit store."""
        return self._audit_store

    @classmethod
    def from_paths(
        cls,
        policy_path: Path,
        audit_db_path: Path,
        *,
        busy_timeout_ms: int = 5000,
    ) -> GateService:
        """Load policy and initialize the audit store from filesystem paths."""
        policy, policy_hash = load_policy_with_hash(policy_path)
        audit_store = AuditLogger(audit_db_path, busy_timeout_ms=busy_timeout_ms)
        audit_store.initialize()
        return cls(policy, policy_hash, audit_store)

    def evaluate(self, request: ToolCallRequest) -> GateDecision:
        """Evaluate a tool call and commit the audit row before returning."""
        decision = evaluate_policy(self._policy, request)
        if isinstance(request, ToolCallRequest):
            agent_id = request.agent_id
            tool = request.tool
        else:
            agent_id = SENTINEL_INVALID
            tool = SENTINEL_INVALID

        reason_code = reason_code_for_decision(decision.reason)
        decision_id = _new_decision_id()
        entry = AuditEntry(
            id=decision_id,
            timestamp_utc=_utc_timestamp(),
            agent_id=agent_id,
            tool=tool,
            action=decision.action,
            rule_id=decision.rule_id,
            reason_code=reason_code,
            policy_hash=self._policy_hash,
        )
        self._audit_store.record(entry)
        return GateDecision(
            decision_id=decision_id,
            action=decision.action,
            rule_id=decision.rule_id,
            reason=decision.reason,
            reason_code=reason_code,
        )

    def record_rejected(
        self,
        *,
        agent_id: str,
        tool: str,
        reason_code: str,
        reason: str,
    ) -> GateDecision:
        """Commit an audit row for a request rejected before policy evaluation."""
        decision_id = _new_decision_id()
        entry = AuditEntry(
            id=decision_id,
            timestamp_utc=_utc_timestamp(),
            agent_id=agent_id,
            tool=tool,
            action="deny",
            rule_id=None,
            reason_code=reason_code,
            policy_hash=self._policy_hash,
        )
        self._audit_store.record(entry)
        return GateDecision(
            decision_id=decision_id,
            action="deny",
            rule_id=None,
            reason=reason,
            reason_code=reason_code,
        )
