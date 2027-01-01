"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast

Mode = Literal["demo", "live"]

DEFAULT_POLICY_PATH = Path("policies/example.yaml")
DEFAULT_AUDIT_DB_PATH = Path("data/audit.db")
DEFAULT_MAX_BODY_BYTES = 65536
DEFAULT_DB_BUSY_TIMEOUT_MS = 5000
DEFAULT_ALLOWED_HOSTS: tuple[str, ...] = ("localhost", "127.0.0.1", "[::1]")

_VALID_MODES: frozenset[str] = frozenset({"demo", "live"})
DISALLOWED_HOST_VALUES: frozenset[str] = frozenset({"*", "testserver"})
_MIN_PORT = 1
_MAX_PORT = 65535
_MIN_BODY_BYTES = 1
_MAX_BODY_BYTES = 1_048_576
_MIN_BUSY_TIMEOUT_MS = 1
_MAX_BUSY_TIMEOUT_MS = 60_000


def _validate_allowed_host(host: str, *, source: str) -> str:
    item = host.strip().lower()
    if (
        not item
        or item in DISALLOWED_HOST_VALUES
        or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch in "/@" for ch in item)
    ):
        raise ValueError(f"{source} contains an invalid host entry.")
    if item.startswith("[") or "]" in item:
        if not (item.startswith("[") and item.endswith("]")):
            raise ValueError(f"{source} contains an invalid host entry.")
        inner = item[1:-1]
        if "%" in inner:
            raise ValueError(f"{source} contains an invalid host entry.")
        try:
            ipaddress.IPv6Address(inner)
        except ValueError:
            raise ValueError(f"{source} contains an invalid host entry.") from None
    return item


def _load_allowed_hosts_env(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None:
        return default
    hosts: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        item = _validate_allowed_host(part, source=name)
        if item not in seen:
            seen.add(item)
            hosts.append(item)
    return tuple(hosts)


def _load_int_env(name: str, default: int, *, min_value: int, max_value: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    stripped = raw.strip()
    try:
        value = int(stripped)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {stripped!r}.") from exc
    if not (min_value <= value <= max_value):
        raise ValueError(f"{name} must be between {min_value} and {max_value}, got {value}.")
    return value


def _load_path_env(name: str, default: Path) -> Path:
    raw = os.getenv(name)
    if raw is None:
        return default
    stripped = raw.strip()
    if not stripped:
        raise ValueError(f"{name} must not be empty.")
    return Path(stripped)


@dataclass(frozen=True, slots=True)
class Settings:
    """Validated runtime settings for the agent-gate service."""

    host: str = "127.0.0.1"
    port: int = 8000
    mode: Mode = "demo"
    log_level: str = "INFO"
    policy_path: Path = DEFAULT_POLICY_PATH
    audit_db_path: Path = DEFAULT_AUDIT_DB_PATH
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    db_busy_timeout_ms: int = DEFAULT_DB_BUSY_TIMEOUT_MS
    allowed_hosts: tuple[str, ...] = DEFAULT_ALLOWED_HOSTS

    def __post_init__(self) -> None:
        if not self.allowed_hosts:
            raise ValueError("allowed_hosts must not be empty.")
        for host in self.allowed_hosts:
            _validate_allowed_host(host, source="allowed_hosts")


def load_settings() -> Settings:
    """Load and validate settings from environment variables.

    Defaults to safe Zero-Key Demo Mode with the fail-closed example policy
    when environment variables are absent.
    """
    raw_host = os.getenv("AGENT_GATE_HOST", "127.0.0.1").strip()
    if not raw_host:
        raise ValueError("AGENT_GATE_HOST must not be empty.")

    port = _load_int_env("AGENT_GATE_PORT", 8000, min_value=_MIN_PORT, max_value=_MAX_PORT)

    raw_mode = os.getenv("AGENT_GATE_MODE", "demo").strip().lower()
    if raw_mode not in _VALID_MODES:
        raise ValueError(
            f"AGENT_GATE_MODE must be one of {sorted(_VALID_MODES)}, got {raw_mode!r}."
        )
    mode = cast(Mode, raw_mode)

    log_level = os.getenv("AGENT_GATE_LOG_LEVEL", "INFO").strip().upper()
    if not log_level:
        raise ValueError("AGENT_GATE_LOG_LEVEL must not be empty.")

    policy_path = _load_path_env("AGENT_GATE_POLICY_PATH", DEFAULT_POLICY_PATH)
    audit_db_path = _load_path_env("AGENT_GATE_AUDIT_DB_PATH", DEFAULT_AUDIT_DB_PATH)
    max_body_bytes = _load_int_env(
        "AGENT_GATE_MAX_BODY_BYTES",
        DEFAULT_MAX_BODY_BYTES,
        min_value=_MIN_BODY_BYTES,
        max_value=_MAX_BODY_BYTES,
    )
    db_busy_timeout_ms = _load_int_env(
        "AGENT_GATE_DB_BUSY_TIMEOUT_MS",
        DEFAULT_DB_BUSY_TIMEOUT_MS,
        min_value=_MIN_BUSY_TIMEOUT_MS,
        max_value=_MAX_BUSY_TIMEOUT_MS,
    )
    allowed_hosts = _load_allowed_hosts_env("AGENT_GATE_ALLOWED_HOSTS", DEFAULT_ALLOWED_HOSTS)

    return Settings(
        host=raw_host,
        port=port,
        mode=mode,
        log_level=log_level,
        policy_path=policy_path,
        audit_db_path=audit_db_path,
        max_body_bytes=max_body_bytes,
        db_busy_timeout_ms=db_busy_timeout_ms,
        allowed_hosts=allowed_hosts,
    )
