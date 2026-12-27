"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal, cast

Mode = Literal["demo", "live"]

_VALID_MODES: frozenset[str] = frozenset({"demo", "live"})
_MIN_PORT = 1
_MAX_PORT = 65535


@dataclass(frozen=True, slots=True)
class Settings:
    """Validated runtime settings for the agent-gate service."""

    host: str = "127.0.0.1"
    port: int = 8000
    mode: Mode = "demo"
    log_level: str = "INFO"


def load_settings() -> Settings:
    """Load and validate settings from environment variables.

    Defaults to safe Zero-Key Demo Mode when environment variables are absent.
    """
    raw_host = os.getenv("AGENT_GATE_HOST", "127.0.0.1").strip()
    if not raw_host:
        raise ValueError("AGENT_GATE_HOST must not be empty.")

    raw_port = os.getenv("AGENT_GATE_PORT", "8000").strip()
    try:
        port = int(raw_port)
    except ValueError as exc:
        raise ValueError(f"AGENT_GATE_PORT must be an integer, got {raw_port!r}.") from exc
    if not (_MIN_PORT <= port <= _MAX_PORT):
        raise ValueError(
            f"AGENT_GATE_PORT must be between {_MIN_PORT} and {_MAX_PORT}, got {port}."
        )

    raw_mode = os.getenv("AGENT_GATE_MODE", "demo").strip().lower()
    if raw_mode not in _VALID_MODES:
        raise ValueError(
            f"AGENT_GATE_MODE must be one of {sorted(_VALID_MODES)}, got {raw_mode!r}."
        )
    mode = cast(Mode, raw_mode)

    log_level = os.getenv("AGENT_GATE_LOG_LEVEL", "INFO").strip().upper()
    if not log_level:
        raise ValueError("AGENT_GATE_LOG_LEVEL must not be empty.")

    return Settings(host=raw_host, port=port, mode=mode, log_level=log_level)
