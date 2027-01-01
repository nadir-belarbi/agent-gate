"""API, security, failure-mode, and canary-leakage tests for POST /evaluate."""

from __future__ import annotations

import concurrent.futures
import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import cast

import httpx
import pytest
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient

import agent_gate.audit as audit_module
from agent_gate.app import (
    REASON_AUDIT_UNAVAILABLE,
    REASON_INTERNAL_ERROR,
    REASON_INVALID_CONTENT_TYPE,
    REASON_INVALID_HOST,
    REASON_INVALID_JSON,
    REASON_PAYLOAD_TOO_LARGE,
    REASON_VALIDATION_FAILED,
    create_app,
)
from agent_gate.audit import AuditLogger
from agent_gate.config import Settings
from agent_gate.gate import load_policy_with_hash
from agent_gate.policy import PolicyLoadError
from agent_gate.request_parser import (
    SENTINEL_INVALID,
    SENTINEL_UNKNOWN,
    extract_safe_audit_fields,
    is_valid_host_header,
    is_valid_json_content_type,
    reason_code_for_decision,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_POLICY = REPO_ROOT / "policies" / "example.yaml"
DEMO_POLICY = REPO_ROOT / "policies" / "demo.yaml"
BASE_URL = "http://127.0.0.1:8000"
CANARY = "CANARY_SECRET_XYZ_987654321"


def _settings(
    tmp_path: Path,
    *,
    policy_path: Path = DEMO_POLICY,
    max_body_bytes: int = 65536,
    busy_timeout_ms: int = 5000,
) -> Settings:
    return Settings(
        policy_path=policy_path,
        audit_db_path=tmp_path / "audit.db",
        max_body_bytes=max_body_bytes,
        db_busy_timeout_ms=busy_timeout_ms,
    )


def _post_json(
    client: TestClient,
    payload: dict[str, object],
    *,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    merged = {"Content-Type": "application/json"}
    if headers:
        merged.update(headers)
    return cast(
        httpx.Response,
        client.post("/evaluate", content=json.dumps(payload).encode("utf-8"), headers=merged),
    )


def test_default_policy_is_example_yaml_and_denies_all(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="agent_gate")
    settings = _settings(tmp_path, policy_path=EXAMPLE_POLICY)
    app = create_app(settings)

    with TestClient(app, base_url=BASE_URL) as client:
        resp = _post_json(
            client,
            {
                "agent_id": "demo-agent",
                "tool": "read_file",
                "arguments": {"path": "sandbox/file.txt"},
                "context": {},
            },
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["action"] == "deny"
    assert body["rule_id"] == "read-sandbox-files"
    assert "demo-only" not in caplog.text


def test_demo_policy_emits_warning_when_explicitly_loaded(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING, logger="agent_gate")
    app = create_app(_settings(tmp_path, policy_path=DEMO_POLICY))

    with TestClient(app, base_url=BASE_URL):
        pass

    assert any(
        record.levelno == logging.WARNING and "demo-only policy" in record.message
        for record in caplog.records
    )


def test_startup_refuses_missing_invalid_non_regular_or_oversized_policy(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    with (
        pytest.raises(PolicyLoadError, match="not found"),
        TestClient(create_app(_settings(tmp_path, policy_path=missing)), base_url=BASE_URL),
    ):
        pass

    with (
        pytest.raises(PolicyLoadError, match="not a regular file"),
        TestClient(create_app(_settings(tmp_path, policy_path=tmp_path)), base_url=BASE_URL),
    ):
        pass

    bad_utf8 = tmp_path / "bad_utf8.yaml"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    with (
        pytest.raises(PolicyLoadError, match="not valid UTF-8"),
        TestClient(create_app(_settings(tmp_path, policy_path=bad_utf8)), base_url=BASE_URL),
    ):
        pass

    oversized = tmp_path / "big.yaml"
    oversized.write_text("x" * (65 * 1024), encoding="utf-8")
    with (
        pytest.raises(PolicyLoadError, match="exceeds maximum size"),
        TestClient(create_app(_settings(tmp_path, policy_path=oversized)), base_url=BASE_URL),
    ):
        pass

    invalid_yaml = tmp_path / "invalid.yaml"
    invalid_yaml.write_text("rules: [unclosed", encoding="utf-8")
    with (
        pytest.raises(PolicyLoadError, match="malformed YAML"),
        TestClient(create_app(_settings(tmp_path, policy_path=invalid_yaml)), base_url=BASE_URL),
    ):
        pass


def test_startup_policy_read_handles_oserror_and_growth_race(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text("version: 1\nrules: []\n", encoding="utf-8")

    def fail_open(self: Path, *_args: object, **_kwargs: object) -> object:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "open", fail_open)
    with pytest.raises(PolicyLoadError, match="Unable to read policy file"):
        load_policy_with_hash(policy_file)

    class _FakeStat:
        st_mode = 0o100644
        st_size = 10

    class _FakeHandle:
        def __enter__(self) -> _FakeHandle:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def fileno(self) -> int:
            return 0

        def read(self, size: int) -> bytes:
            return b"a" * size

    monkeypatch.setattr(Path, "open", lambda *_a, **_kw: _FakeHandle())
    monkeypatch.setattr(os, "fstat", lambda _fd: _FakeStat())
    with pytest.raises(PolicyLoadError, match="exceeds maximum size"):
        load_policy_with_hash(policy_file)

    class _FakeDirStat:
        st_mode = 0o040000
        st_size = 0

    monkeypatch.setattr(os, "fstat", lambda _fd: _FakeDirStat())
    with pytest.raises(PolicyLoadError, match="not a regular file"):
        load_policy_with_hash(policy_file)


def test_evaluate_allow_needs_approval_and_deny_with_demo_policy(tmp_path: Path) -> None:
    settings = _settings(tmp_path, policy_path=DEMO_POLICY)
    app = create_app(settings)

    with TestClient(app, base_url=BASE_URL) as client:
        allow_resp = _post_json(
            client,
            {
                "agent_id": "agent-1",
                "tool": "read_file",
                "arguments": {"path": "sandbox/doc.txt"},
                "context": {},
            },
        )
        approval_resp = _post_json(
            client,
            {
                "agent_id": "agent-1",
                "tool": "send_email",
                "arguments": {"to": "alice@example.com", "subject": "Hi", "body": "Text"},
                "context": {},
            },
        )
        deny_resp = _post_json(
            client,
            {
                "agent_id": "agent-1",
                "tool": "shell_exec",
                "arguments": {"cmd": "ls"},
                "context": {},
            },
        )
        default_deny_resp = _post_json(
            client,
            {
                "agent_id": "agent-1",
                "tool": "unknown_tool",
                "arguments": {},
                "context": {},
            },
        )
        constraint_deny_resp = _post_json(
            client,
            {
                "agent_id": "agent-1",
                "tool": "read_file",
                "arguments": {"path": "../etc/passwd"},
                "context": {},
            },
        )

    assert allow_resp.status_code == 200
    assert allow_resp.json()["action"] == "allow"
    assert allow_resp.json()["rule_id"] == "allow-read-sandbox"

    assert approval_resp.status_code == 200
    assert approval_resp.json()["action"] == "needs_approval"
    assert approval_resp.json()["rule_id"] == "approve-send-email"

    assert deny_resp.status_code == 200
    assert deny_resp.json()["action"] == "deny"
    assert deny_resp.json()["rule_id"] == "deny-shell-exec"

    assert default_deny_resp.status_code == 200
    assert default_deny_resp.json()["action"] == "deny"
    assert default_deny_resp.json()["rule_id"] is None

    assert constraint_deny_resp.status_code == 200
    assert constraint_deny_resp.json()["action"] == "deny"
    assert constraint_deny_resp.json()["rule_id"] == "allow-read-sandbox"

    rows = AuditLogger(settings.audit_db_path).fetch_recent(limit=20)
    assert len(rows) == 5
    assert {r.id for r in rows} == {
        allow_resp.json()["decision_id"],
        approval_resp.json()["decision_id"],
        deny_resp.json()["decision_id"],
        default_deny_resp.json()["decision_id"],
        constraint_deny_resp.json()["decision_id"],
    }
    assert all(len(r.policy_hash) == 64 for r in rows)


def test_evaluate_returns_503_when_lifespan_not_initialized(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path))
    client = TestClient(app, base_url=BASE_URL)

    resp = _post_json(
        client,
        {"agent_id": "a", "tool": "read_file", "arguments": {}, "context": {}},
    )

    assert resp.status_code == 503
    assert resp.json()["action"] == "deny"
    assert resp.json()["reason"] == REASON_AUDIT_UNAVAILABLE


@pytest.mark.parametrize(
    ("content_type", "expected"),
    [
        (None, False),
        ("", False),
        ("text/plain", False),
        ("application/json", True),
        ("APPLICATION/JSON; charset=utf-8", True),
        ('application/json; charset="UTF-8"', True),
        ("application/json; charset=latin-1", False),
        ("application/json; version=1", False),
        ("application/json; brokenparam", False),
    ],
)
def test_content_type_validation(content_type: str | None, expected: bool) -> None:
    assert is_valid_json_content_type(content_type) is expected


def test_evaluate_rejects_bad_content_type_and_audits(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings), base_url=BASE_URL) as client:
        resp = client.post(
            "/evaluate",
            content=b'{"agent_id":"a","tool":"read_file"}',
            headers={"Content-Type": "text/plain"},
        )

    assert resp.status_code == 415
    assert resp.json()["action"] == "deny"
    assert resp.json()["reason"] == REASON_INVALID_CONTENT_TYPE
    rows = AuditLogger(settings.audit_db_path).fetch_recent(limit=5)
    assert len(rows) == 1
    assert rows[0].reason_code == "INVALID_CONTENT_TYPE"
    assert rows[0].agent_id == SENTINEL_UNKNOWN


def test_evaluate_caps_streamed_body_ignoring_content_length(tmp_path: Path) -> None:
    settings = _settings(tmp_path, max_body_bytes=64)
    with TestClient(create_app(settings), base_url=BASE_URL) as client:
        oversized = b'{"data":"' + (b"x" * 200) + b'"}'
        resp = client.post(
            "/evaluate",
            content=oversized,
            headers={
                "Content-Type": "application/json",
                "Content-Length": "10",
            },
        )

    assert resp.status_code == 413
    assert resp.json()["action"] == "deny"
    assert resp.json()["reason"] == REASON_PAYLOAD_TOO_LARGE
    rows = AuditLogger(settings.audit_db_path).fetch_recent(limit=5)
    assert rows[0].reason_code == "PAYLOAD_TOO_LARGE"


@pytest.mark.parametrize(
    "raw_body",
    [
        b"\xff\xfe",
        b"{not json",
        b'{"agent_id":"a","agent_id":"b","tool":"read_file"}',
        b'{"agent_id":"a","tool":"read_file","arguments":{"x":1,"x":2}}',
        b'{"agent_id":"a","tool":"read_file","arguments":{"x":NaN}}',
        b'{"agent_id":"a","tool":"read_file","arguments":{"x":Infinity}}',
        b'{"agent_id":"a","tool":"read_file","arguments":{"x":-Infinity}}',
        b'{"a":' * 17 + b"1" + b"}" * 17,
        b"[]",
        b'"hello"',
        b"123",
    ],
)
def test_evaluate_rejects_malformed_or_unsafe_json(tmp_path: Path, raw_body: bytes) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings), base_url=BASE_URL) as client:
        resp = client.post(
            "/evaluate",
            content=raw_body,
            headers={"Content-Type": "application/json"},
        )

    assert resp.status_code == 400
    assert resp.json()["action"] == "deny"
    assert resp.json()["reason"] == REASON_INVALID_JSON


def test_evaluate_handles_stray_closing_brace_and_escaped_quotes(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings), base_url=BASE_URL) as client:
        stray = client.post(
            "/evaluate",
            content=b"}",
            headers={"Content-Type": "application/json"},
        )
        valid = client.post(
            "/evaluate",
            content=b'{"agent_id":"a","tool":"read_file","arguments":{"path":"sandbox/a\\"b.txt"},"context":{}}',
            headers={"Content-Type": "application/json"},
        )

    assert stray.status_code == 400
    assert valid.status_code == 200
    assert valid.json()["action"] == "allow"


def test_evaluate_overrides_validation_errors_without_echoing_input(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings), base_url=BASE_URL) as client:
        resp = _post_json(
            client,
            {
                "agent_id": f"bad agent {CANARY}",
                "tool": "bad tool!",
                "unexpected": CANARY,
                "arguments": {},
                "context": {},
            },
        )
        missing_fields = _post_json(client, {"arguments": {}})
        non_str_fields = _post_json(client, {"agent_id": 123, "tool": ["x"]})

    assert resp.status_code == 422
    assert resp.json()["action"] == "deny"
    assert resp.json()["reason"] == REASON_VALIDATION_FAILED
    assert CANARY not in resp.text

    assert missing_fields.status_code == 422
    assert non_str_fields.status_code == 422

    rows = AuditLogger(settings.audit_db_path).fetch_recent(limit=10)
    assert len(rows) == 3
    assert all(r.reason_code == "VALIDATION_ERROR" for r in rows)
    assert all(r.agent_id in {SENTINEL_UNKNOWN, SENTINEL_INVALID} for r in rows)
    assert all(r.tool in {SENTINEL_UNKNOWN, SENTINEL_INVALID} for r in rows)


def test_evaluate_validation_error_keeps_valid_agent_and_tool(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings), base_url=BASE_URL) as client:
        resp = _post_json(
            client,
            {
                "agent_id": "safe-agent",
                "tool": "read_file",
                "extra_secret_key": CANARY,
            },
        )

    assert resp.status_code == 422
    assert CANARY not in resp.text
    rows = AuditLogger(settings.audit_db_path).fetch_recent(limit=5)
    assert rows[0].agent_id == "safe-agent"
    assert rows[0].tool == "read_file"


def test_host_header_validation_and_no_cors() -> None:
    assert is_valid_host_header([(b"host", b"localhost")]) is True
    assert is_valid_host_header([(b"host", b"LOCALHOST")]) is True
    assert is_valid_host_header([(b"host", b"Localhost:8000")]) is True
    assert is_valid_host_header([(b"host", b"LOCALHOST:8000")]) is True
    assert is_valid_host_header([(b"host", b"127.0.0.1:8000")]) is True
    assert is_valid_host_header([(b"host", b"[::1]")]) is True
    assert is_valid_host_header([(b"host", b"[::1]:8000")]) is True
    assert is_valid_host_header([]) is False
    assert is_valid_host_header([(b"host", b"localhost"), (b"host", b"127.0.0.1")]) is False
    assert is_valid_host_header([(b"host", b"\xff")]) is False
    assert is_valid_host_header([(b"host", b"")]) is False
    assert is_valid_host_header([(b"host", b"evil.example")]) is False
    assert is_valid_host_header([(b"host", b"testserver")]) is False
    assert is_valid_host_header([(b"host", b"testserver")], allowed_hosts=("testserver",)) is False
    assert is_valid_host_header([(b"host", b"*")], allowed_hosts=("*",)) is False
    assert is_valid_host_header([(b"host", b"127.0.0.1.evil.example")]) is False
    assert is_valid_host_header([(b"host", b"localhost:bad")]) is False
    assert is_valid_host_header([(b"host", b"localhost:0")]) is False
    assert is_valid_host_header([(b"host", b"localhost:65536")]) is False
    assert is_valid_host_header([(b"host", b"localhost:1:2")]) is False
    assert is_valid_host_header([(b"host", b"local host")]) is False
    assert is_valid_host_header([(b"host", b"[::1]:0")]) is False
    assert is_valid_host_header([(b"host", b"[::1]:99999")]) is False
    assert is_valid_host_header([(b"host", b"[::1]:")]) is False
    assert is_valid_host_header([(b"host", b"[::1]:abc")]) is False
    assert is_valid_host_header([(b"host", b"[::1]:1:2")]) is False
    assert is_valid_host_header([(b"host", b"[::1]extra")]) is False
    assert is_valid_host_header([(b"host", b"[::1%25lo]")]) is False
    assert is_valid_host_header([(b"host", b"[::1%lo]")]) is False
    assert is_valid_host_header([(b"host", b"[not-ipv6]")]) is False
    assert is_valid_host_header([(b"host", b"[[::1]]")]) is False
    assert is_valid_host_header([(b"host", b"[::1")]) is False
    assert is_valid_host_header([(b"host", b"[]")]) is False
    assert is_valid_host_header([(b"host", b"127.0.0.1]")]) is False
    assert (
        is_valid_host_header([(b"host", b"custom.local")], allowed_hosts=("custom.local",)) is True
    )
    assert is_valid_host_header([(b"host", b"127.0.0.1")], allowed_hosts=("custom.local",)) is False


def test_evaluate_blocks_bad_host_header_and_has_no_cors(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings), base_url=BASE_URL) as client:
        bad_eval = _post_json(
            client,
            {"agent_id": "a", "tool": "read_file", "arguments": {}, "context": {}},
            headers={"Host": "attacker.example"},
        )
        testserver_eval = _post_json(
            client,
            {"agent_id": "a", "tool": "read_file", "arguments": {}, "context": {}},
            headers={"Host": "testserver"},
        )
        zone_eval = _post_json(
            client,
            {"agent_id": "a", "tool": "read_file", "arguments": {}, "context": {}},
            headers={"Host": "[::1%25lo]"},
        )
        invalid_ipv6_eval = _post_json(
            client,
            {"agent_id": "a", "tool": "read_file", "arguments": {}, "context": {}},
            headers={"Host": "[not-ipv6]"},
        )
        zero_port_ipv6_eval = _post_json(
            client,
            {"agent_id": "a", "tool": "read_file", "arguments": {}, "context": {}},
            headers={"Host": "[::1]:0"},
        )
        bad_health = client.get("/health", headers={"Host": "attacker.example"})
        upper_host_resp = _post_json(
            client,
            {"agent_id": "a", "tool": "read_file", "arguments": {"path": "sandbox/a.txt"}},
            headers={"Host": "LOCALHOST"},
        )
        mixed_host_resp = _post_json(
            client,
            {"agent_id": "a", "tool": "read_file", "arguments": {"path": "sandbox/a.txt"}},
            headers={"Host": "Localhost:8000"},
        )
        ipv6_resp = _post_json(
            client,
            {"agent_id": "a", "tool": "read_file", "arguments": {"path": "sandbox/a.txt"}},
            headers={"Host": "[::1]:8000"},
        )
        options_resp = client.options(
            "/evaluate",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        good_resp = _post_json(
            client,
            {"agent_id": "a", "tool": "read_file", "arguments": {"path": "sandbox/a.txt"}},
            headers={"Origin": "https://evil.example"},
        )

    assert bad_eval.status_code == 400
    assert bad_eval.json()["action"] == "deny"
    assert bad_eval.json()["reason"] == REASON_INVALID_HOST
    assert testserver_eval.status_code == 400
    assert testserver_eval.json()["action"] == "deny"
    assert zone_eval.status_code == 400
    assert zone_eval.json()["action"] == "deny"
    assert invalid_ipv6_eval.status_code == 400
    assert invalid_ipv6_eval.json()["action"] == "deny"
    assert zero_port_ipv6_eval.status_code == 400
    assert zero_port_ipv6_eval.json()["action"] == "deny"
    assert bad_health.status_code == 400
    assert bad_health.json() == {"detail": "Invalid Host header."}
    assert upper_host_resp.status_code == 200
    assert upper_host_resp.json()["action"] == "allow"
    assert mixed_host_resp.status_code == 200
    assert mixed_host_resp.json()["action"] == "allow"
    assert ipv6_resp.status_code == 200
    assert ipv6_resp.json()["action"] == "allow"
    assert "access-control-allow-origin" not in options_resp.headers
    assert "access-control-allow-origin" not in good_resp.headers

    rows = AuditLogger(settings.audit_db_path).fetch_recent(limit=10)
    assert [r.reason_code for r in rows] == [
        "MATCHED_ALLOW",
        "MATCHED_ALLOW",
        "MATCHED_ALLOW",
        "MATCHED_ALLOW",
        "INVALID_HOST",
        "INVALID_HOST",
        "INVALID_HOST",
        "INVALID_HOST",
        "INVALID_HOST",
    ]


def test_exception_handlers_fail_closed_without_echoing_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path)
    app = create_app(settings)

    @app.get("/force-validation-error")
    def force_validation(item_id: int) -> dict[str, int]:
        return {"item_id": item_id}

    @app.post("/force-boom")
    def force_boom() -> dict[str, str]:
        raise RuntimeError(CANARY)

    with TestClient(app, base_url=BASE_URL, raise_server_exceptions=False) as client:
        not_found = client.get("/does-not-exist")
        val_err = client.get(f"/force-validation-error?item_id={CANARY}")
        boom = client.post("/force-boom")

        def explode_eval(*_args: object, **_kwargs: object) -> object:
            raise RuntimeError(CANARY)

        monkeypatch.setattr("agent_gate.gate.evaluate_policy", explode_eval)
        eval_boom = _post_json(
            client,
            {"agent_id": "a", "tool": "read_file", "arguments": {"path": "sandbox/a.txt"}},
        )

    assert not_found.status_code == 404
    assert not_found.json()["action"] == "deny"

    assert val_err.status_code == 422
    assert val_err.json()["action"] == "deny"
    assert CANARY not in val_err.text

    assert boom.status_code == 500
    assert boom.json()["action"] == "deny"
    assert boom.json()["reason"] == REASON_INTERNAL_ERROR
    assert CANARY not in boom.text

    assert eval_boom.status_code == 500
    assert eval_boom.json()["action"] == "deny"
    assert eval_boom.json()["reason"] == REASON_INTERNAL_ERROR
    assert CANARY not in eval_boom.text

    rows = AuditLogger(settings.audit_db_path).fetch_recent(limit=5)
    assert rows[0].reason_code == "INTERNAL_ERROR"


def test_request_validation_handler_audits_when_raised_on_evaluate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path)
    app = create_app(settings)

    def raise_validation(_ct: str | None) -> bool:
        raise RequestValidationError([])

    monkeypatch.setattr("agent_gate.app.is_valid_json_content_type", raise_validation)

    with TestClient(app, base_url=BASE_URL) as client:
        resp = client.post(
            "/evaluate",
            content=b"{}",
            headers={"Content-Type": "application/json"},
        )

    assert resp.status_code == 422
    assert resp.json()["action"] == "deny"
    rows = AuditLogger(settings.audit_db_path).fetch_recent(limit=5)
    assert rows[0].reason_code == "VALIDATION_ERROR"


def test_exception_handlers_on_evaluate_without_lifespan_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = create_app(_settings(tmp_path))

    def raise_validation(_ct: str | None) -> bool:
        app.state.gate = None
        raise RequestValidationError([])

    monkeypatch.setattr("agent_gate.app.is_valid_json_content_type", raise_validation)
    with TestClient(app, base_url=BASE_URL, raise_server_exceptions=False) as client:
        val_resp = client.post(
            "/evaluate",
            content=b"{}",
            headers={"Content-Type": "application/json"},
        )
    assert val_resp.status_code == 422
    assert val_resp.json()["action"] == "deny"

    no_state_client = TestClient(
        create_app(_settings(tmp_path)), base_url=BASE_URL, raise_server_exceptions=False
    )

    def raise_runtime(_headers: object) -> bool:
        raise RuntimeError(CANARY)

    monkeypatch.setattr("agent_gate.app.is_valid_host_header", raise_runtime)
    boom_resp = no_state_client.post(
        "/evaluate",
        content=b"{}",
        headers={"Content-Type": "application/json"},
    )
    assert boom_resp.status_code == 500
    assert boom_resp.json()["action"] == "deny"
    assert CANARY not in boom_resp.text


def test_extract_safe_audit_fields_non_dict_returns_unknown() -> None:
    assert extract_safe_audit_fields(["not", "a", "dict"]) == (SENTINEL_UNKNOWN, SENTINEL_UNKNOWN)


def test_audit_failure_returns_503_deny_locked_and_unavailable(tmp_path: Path) -> None:
    settings = _settings(tmp_path, busy_timeout_ms=50)
    app = create_app(settings)

    with TestClient(app, base_url=BASE_URL) as client:
        locker = sqlite3.connect(str(settings.audit_db_path), isolation_level=None)
        try:
            locker.execute("BEGIN EXCLUSIVE")
            locked_resp = _post_json(
                client,
                {
                    "agent_id": "a",
                    "tool": "read_file",
                    "arguments": {"path": "sandbox/doc.txt"},
                },
            )
        finally:
            locker.execute("ROLLBACK")
            locker.close()

        settings.audit_db_path.unlink()
        settings.audit_db_path.mkdir()
        unavailable_resp = _post_json(
            client,
            {
                "agent_id": "a",
                "tool": "read_file",
                "arguments": {"path": "sandbox/doc.txt"},
            },
        )

    assert locked_resp.status_code == 503
    assert locked_resp.json()["action"] == "deny"
    assert locked_resp.json()["reason"] == REASON_AUDIT_UNAVAILABLE

    assert unavailable_resp.status_code == 503
    assert unavailable_resp.json()["action"] == "deny"
    assert unavailable_resp.json()["reason"] == REASON_AUDIT_UNAVAILABLE


def test_audit_failure_on_readonly_connection_returns_503_deny(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path)
    app = create_app(settings)

    def readonly_connect(self: AuditLogger) -> sqlite3.Connection:
        conn = sqlite3.connect(
            f"file:{self.db_path.as_posix()}?mode=ro",
            uri=True,
            isolation_level=None,
        )
        conn.execute("PRAGMA query_only = ON")
        return conn

    with TestClient(app, base_url=BASE_URL) as client:
        monkeypatch.setattr(audit_module.AuditLogger, "_connect", readonly_connect)
        resp = _post_json(
            client,
            {
                "agent_id": "a",
                "tool": "read_file",
                "arguments": {"path": "sandbox/doc.txt"},
            },
        )

    assert resp.status_code == 503
    assert resp.json()["action"] == "deny"
    assert resp.json()["reason"] == REASON_AUDIT_UNAVAILABLE


def test_concurrency_and_restart_persistence(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings), base_url=BASE_URL) as client:

        def send_one(idx: int) -> str:
            resp = _post_json(
                client,
                {
                    "agent_id": f"agent-{idx}",
                    "tool": "read_file",
                    "arguments": {"path": "sandbox/ok.txt"},
                    "context": {},
                },
            )
            assert resp.status_code == 200
            return str(resp.json()["decision_id"])

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            ids = list(pool.map(send_one, range(20)))

    with TestClient(create_app(settings), base_url=BASE_URL) as restarted:
        resp = _post_json(
            restarted,
            {
                "agent_id": "after-restart",
                "tool": "read_file",
                "arguments": {"path": "sandbox/ok.txt"},
                "context": {},
            },
        )
        assert resp.status_code == 200
        ids.append(str(resp.json()["decision_id"]))

    rows = AuditLogger(settings.audit_db_path).fetch_recent(limit=50)
    assert len(rows) == 21
    assert {r.id for r in rows} == set(ids)


def test_canary_secret_never_appears_in_responses_logs_or_db_files(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="agent_gate")
    settings = _settings(tmp_path, policy_path=DEMO_POLICY)
    app = create_app(settings)

    with TestClient(app, base_url=BASE_URL, raise_server_exceptions=False) as client:
        responses = [
            _post_json(
                client,
                {
                    "agent_id": "agent-clean",
                    "tool": "read_file",
                    "arguments": {"path": "sandbox/ok.txt", "extra": CANARY},
                    "context": {"secret": CANARY},
                },
            ),
            _post_json(
                client,
                {
                    "agent_id": f"bad agent {CANARY}",
                    "tool": f"bad tool {CANARY}",
                    "arguments": {"token": CANARY},
                    "context": {"token": CANARY},
                },
            ),
            _post_json(
                client,
                {
                    "agent_id": "agent-clean",
                    "tool": CANARY,
                    "arguments": {},
                    "context": {},
                },
            ),
            _post_json(
                client,
                {
                    "agent_id": "agent-clean",
                    "tool": CANARY,
                    "extra_field": 1,
                },
            ),
            client.post(
                "/evaluate",
                content=f'{{"broken": "{CANARY}"'.encode(),
                headers={"Content-Type": "application/json"},
            ),
            client.post(
                "/evaluate",
                content=CANARY.encode("utf-8"),
                headers={"Content-Type": "text/plain"},
            ),
        ]

    for resp in responses:
        assert CANARY not in resp.text

    assert CANARY not in caplog.text

    # Force SQLite checkpoint/read across all DB artifacts
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{settings.audit_db_path}{suffix}")
        if candidate.exists():
            assert CANARY.encode("utf-8") not in candidate.read_bytes()


def test_reason_code_fallback_for_unknown_reason() -> None:
    assert reason_code_for_decision("unexpected") == "EVALUATION_ERROR"
