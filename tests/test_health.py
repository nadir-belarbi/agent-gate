"""Tests for the health endpoint and runtime configuration."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from agent_gate import __version__
from agent_gate.app import create_app
from agent_gate.config import Settings, load_settings


def test_health_endpoint_returns_ok_in_demo_mode() -> None:
    app = create_app(Settings(mode="demo"))
    client = TestClient(app)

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
    client = TestClient(app)

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["mode"] == "live"


def test_load_settings_defaults_to_demo_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "AGENT_GATE_HOST",
        "AGENT_GATE_PORT",
        "AGENT_GATE_MODE",
        "AGENT_GATE_LOG_LEVEL",
    ):
        monkeypatch.delenv(var, raising=False)

    settings = load_settings()

    assert settings == Settings(host="127.0.0.1", port=8000, mode="demo", log_level="INFO")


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
