"""Tests for the health endpoint and runtime configuration."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from agent_gate import __version__
from agent_gate.app import create_app
from agent_gate.config import Settings, load_settings


def test_health_endpoint_returns_ok_in_demo_mode() -> None:
    app = create_app(Settings(mode="demo"))
    client = TestClient(app, base_url="http://127.0.0.1:8000")

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "agent-gate",
        "version": __version__,
        "mode": "demo",
    }


def test_health_endpoint_reflects_live_mode() -> None:
    app = create_app(Settings(mode="live"))
    client = TestClient(app, base_url="http://127.0.0.1:8000")

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["mode"] == "live"


def test_load_settings_defaults_to_demo_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "AGENT_GATE_HOST",
        "AGENT_GATE_PORT",
        "AGENT_GATE_MODE",
        "AGENT_GATE_LOG_LEVEL",
        "AGENT_GATE_POLICY_PATH",
        "AGENT_GATE_AUDIT_DB_PATH",
        "AGENT_GATE_MAX_BODY_BYTES",
        "AGENT_GATE_DB_BUSY_TIMEOUT_MS",
        "AGENT_GATE_ALLOWED_HOSTS",
    ):
        monkeypatch.delenv(var, raising=False)

    settings = load_settings()

    assert settings == Settings(host="127.0.0.1", port=8000, mode="demo", log_level="INFO")
    assert settings.policy_path.as_posix() == "policies/example.yaml"
    assert settings.audit_db_path.as_posix() == "data/audit.db"
    assert settings.max_body_bytes == 65536
    assert settings.db_busy_timeout_ms == 5000
    assert settings.allowed_hosts == ("localhost", "127.0.0.1", "[::1]")


def test_load_settings_reads_day5_env_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_GATE_POLICY_PATH", "  policies/demo.yaml  ")
    monkeypatch.setenv("AGENT_GATE_AUDIT_DB_PATH", "  custom/audit.db  ")
    monkeypatch.setenv("AGENT_GATE_MAX_BODY_BYTES", "4096")
    monkeypatch.setenv("AGENT_GATE_DB_BUSY_TIMEOUT_MS", "2500")
    monkeypatch.setenv("AGENT_GATE_ALLOWED_HOSTS", " LocalHost, 127.0.0.1, localhost, [::1] ")

    settings = load_settings()

    assert settings.policy_path.as_posix() == "policies/demo.yaml"
    assert settings.audit_db_path.as_posix() == "custom/audit.db"
    assert settings.max_body_bytes == 4096
    assert settings.db_busy_timeout_ms == 2500
    assert settings.allowed_hosts == ("localhost", "127.0.0.1", "[::1]")


@pytest.mark.parametrize(
    "bad_hosts",
    [
        "",
        "   ",
        "*",
        "testserver",
        "localhost,testserver",
        "localhost,,127.0.0.1",
        "local host",
        "localhost/path",
        "user@localhost",
        "[::1%25lo]",
        "[not-ipv6]",
        "[::1",
        "127.0.0.1]",
    ],
)
def test_load_settings_rejects_invalid_allowed_hosts(
    monkeypatch: pytest.MonkeyPatch,
    bad_hosts: str,
) -> None:
    monkeypatch.setenv("AGENT_GATE_ALLOWED_HOSTS", bad_hosts)

    with pytest.raises(ValueError, match="AGENT_GATE_ALLOWED_HOSTS"):
        load_settings()


@pytest.mark.parametrize(
    "bad_hosts",
    [
        (),
        ("testserver",),
        ("*",),
        ("[::1%25lo]",),
        ("[not-ipv6]",),
        ("[::1",),
        ("127.0.0.1]",),
    ],
)
def test_settings_rejects_invalid_allowed_hosts_directly(bad_hosts: tuple[str, ...]) -> None:
    with pytest.raises(ValueError, match="allowed_hosts"):
        Settings(allowed_hosts=bad_hosts)


@pytest.mark.parametrize(
    "env_name",
    ["AGENT_GATE_POLICY_PATH", "AGENT_GATE_AUDIT_DB_PATH"],
)
def test_load_settings_rejects_empty_path_env(
    monkeypatch: pytest.MonkeyPatch,
    env_name: str,
) -> None:
    monkeypatch.setenv(env_name, "   ")

    with pytest.raises(ValueError, match=env_name):
        load_settings()


@pytest.mark.parametrize(
    ("env_name", "bad_value"),
    [
        ("AGENT_GATE_MAX_BODY_BYTES", "0"),
        ("AGENT_GATE_MAX_BODY_BYTES", "1048577"),
        ("AGENT_GATE_MAX_BODY_BYTES", "abc"),
        ("AGENT_GATE_DB_BUSY_TIMEOUT_MS", "0"),
        ("AGENT_GATE_DB_BUSY_TIMEOUT_MS", "60001"),
        ("AGENT_GATE_DB_BUSY_TIMEOUT_MS", "xyz"),
    ],
)
def test_load_settings_rejects_invalid_day5_ints(
    monkeypatch: pytest.MonkeyPatch,
    env_name: str,
    bad_value: str,
) -> None:
    monkeypatch.setenv(env_name, bad_value)

    with pytest.raises(ValueError, match=env_name):
        load_settings()


def test_load_settings_rejects_invalid_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_GATE_MODE", "unsafe")

    with pytest.raises(ValueError, match="AGENT_GATE_MODE"):
        load_settings()


@pytest.mark.parametrize("bad_port", ["0", "-1", "65536", "not-a-number"])
def test_load_settings_rejects_invalid_port(
    monkeypatch: pytest.MonkeyPatch,
    bad_port: str,
) -> None:
    monkeypatch.setenv("AGENT_GATE_PORT", bad_port)

    with pytest.raises(ValueError, match="AGENT_GATE_PORT"):
        load_settings()


def test_load_settings_rejects_empty_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_GATE_HOST", "   ")

    with pytest.raises(ValueError, match="AGENT_GATE_HOST"):
        load_settings()


def test_load_settings_rejects_empty_log_level(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_GATE_LOG_LEVEL", "   ")

    with pytest.raises(ValueError, match="AGENT_GATE_LOG_LEVEL"):
        load_settings()
