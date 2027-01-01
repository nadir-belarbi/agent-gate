"""Tests for the transport-agnostic GateService Python library."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import cast

import pytest

from agent_gate import GateDecision, GateService
from agent_gate.audit import AuditLogger, AuditWriteError
from agent_gate.policy import ToolCallRequest
from agent_gate.request_parser import SENTINEL_INVALID, SENTINEL_UNKNOWN

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_POLICY = REPO_ROOT / "policies" / "demo.yaml"
EXAMPLE_POLICY = REPO_ROOT / "policies" / "example.yaml"


def test_gate_service_from_paths_evaluates_and_commits_sync(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    gate = GateService.from_paths(DEMO_POLICY, db_path)

    assert gate.policy.default_action == "deny"
    assert len(gate.policy_hash) == 64
    assert gate.audit_store.db_path == db_path

    allow = gate.evaluate(
        ToolCallRequest(
            agent_id="lib-agent",
            tool="read_file",
            arguments={"path": "sandbox/file.txt"},
            context={},
        )
    )
    approval = gate.evaluate(
        ToolCallRequest(
            agent_id="lib-agent",
            tool="send_email",
            arguments={"to": "team@example.com", "subject": "Hi", "body": "Text"},
            context={},
        )
    )
    deny = gate.evaluate(
        ToolCallRequest(
            agent_id="lib-agent",
            tool="shell_exec",
            arguments={"cmd": "id"},
            context={},
        )
    )

    assert isinstance(allow, GateDecision)
    assert allow.action == "allow"
    assert allow.rule_id == "allow-read-sandbox"
    assert allow.reason_code == "MATCHED_ALLOW"

    assert approval.action == "needs_approval"
    assert approval.rule_id == "approve-send-email"
    assert approval.reason_code == "MATCHED_APPROVAL"

    assert deny.action == "deny"
    assert deny.rule_id == "deny-shell-exec"
    assert deny.reason_code == "MATCHED_DENY"

    rows = AuditLogger(db_path).fetch_recent(limit=10)
    assert len(rows) == 3
    assert {row.id for row in rows} == {allow.decision_id, approval.decision_id, deny.decision_id}


def test_gate_service_example_policy_fails_closed(tmp_path: Path) -> None:
    gate = GateService.from_paths(EXAMPLE_POLICY, tmp_path / "audit.db")

    decision = gate.evaluate(
        ToolCallRequest(
            agent_id="lib-agent",
            tool="read_file",
            arguments={"path": "sandbox/file.txt"},
            context={},
        )
    )

    assert decision.action == "deny"
    assert decision.rule_id == "read-sandbox-files"
    assert decision.reason_code == "UNENFORCED_CONSTRAINT"


def test_gate_service_non_request_input_fails_closed_and_audits_sentinels(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    gate = GateService.from_paths(DEMO_POLICY, db_path)

    decision = gate.evaluate(cast(ToolCallRequest, {"agent_id": "raw", "tool": "read_file"}))

    assert decision.action == "deny"
    assert decision.rule_id is None
    assert decision.reason_code == "INVALID_INPUT"

    rows = AuditLogger(db_path).fetch_recent(limit=5)
    assert rows[0].agent_id == SENTINEL_INVALID
    assert rows[0].tool == SENTINEL_UNKNOWN


def test_gate_service_record_rejected_commits_deny(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    gate = GateService.from_paths(DEMO_POLICY, db_path)

    decision = gate.record_rejected(
        agent_id="<unknown>",
        tool="<unknown>",
        reason_code="INVALID_JSON",
        reason="Denied: malformed or unsafe JSON body.",
    )

    assert decision.action == "deny"
    assert decision.rule_id is None
    assert decision.reason_code == "INVALID_JSON"

    rows = AuditLogger(db_path).fetch_recent(limit=5)
    assert len(rows) == 1
    assert rows[0].id == decision.decision_id
    assert rows[0].reason_code == "INVALID_JSON"


def test_gate_service_propagates_audit_write_error(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    gate = GateService.from_paths(DEMO_POLICY, db_path, busy_timeout_ms=50)

    locker = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        locker.execute("BEGIN EXCLUSIVE")
        with pytest.raises(AuditWriteError, match="Audit log write failed"):
            gate.evaluate(
                ToolCallRequest(
                    agent_id="lib-agent",
                    tool="read_file",
                    arguments={"path": "sandbox/file.txt"},
                    context={},
                )
            )
    finally:
        locker.execute("ROLLBACK")
        locker.close()


def test_gate_service_audits_only_policy_declared_tools(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    gate = GateService.from_paths(DEMO_POLICY, db_path)

    undeclared = gate.evaluate(
        ToolCallRequest(
            agent_id="lib-agent",
            tool="FAKE_TOKEN_NOT_REAL",
            arguments={},
            context={},
        )
    )
    rejected = gate.record_rejected(
        agent_id="lib-agent",
        tool="ANOTHER_FAKE_SECRET",
        reason_code="INVALID_INPUT",
        reason="Denied: invalid tool call request.",
    )
    declared = gate.evaluate(
        ToolCallRequest(
            agent_id="lib-agent",
            tool="shell_exec",
            arguments={},
            context={},
        )
    )

    assert undeclared.action == "deny"
    assert rejected.action == "deny"
    assert declared.action == "deny"

    rows = {row.id: row for row in AuditLogger(db_path).fetch_recent(limit=10)}
    assert rows[undeclared.decision_id].tool == "<unknown>"
    assert rows[rejected.decision_id].tool == "<unknown>"
    assert rows[declared.decision_id].tool == "shell_exec"

    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            blob = candidate.read_bytes()
            assert b"FAKE_TOKEN_NOT_REAL" not in blob
            assert b"ANOTHER_FAKE_SECRET" not in blob


def test_gate_service_wildcard_rule_does_not_leak_undeclared_tool(tmp_path: Path) -> None:
    policy_path = tmp_path / "wildcard.yaml"
    policy_path.write_text(
        "version: 1\ndefault_action: deny\nrules:\n"
        "  - id: deny-all\n    tool: '*'\n    action: deny\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "audit.db"
    gate = GateService.from_paths(policy_path, db_path)

    decision = gate.evaluate(
        ToolCallRequest(
            agent_id="lib-agent",
            tool="FAKE_TOKEN_NOT_REAL",
            arguments={},
            context={},
        )
    )
    assert decision.action == "deny"
    rows = AuditLogger(db_path).fetch_recent(limit=5)
    assert rows[0].tool == "<unknown>"
