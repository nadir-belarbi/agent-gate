"""Strict HTTP request validation and JSON parsing for agent-gate."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Sequence

from fastapi import Request

from agent_gate.config import DEFAULT_ALLOWED_HOSTS, DISALLOWED_HOST_VALUES
from agent_gate.policy.evaluator import (
    _AGENT_ID_RE,
    _CONCRETE_TOOL_RE,
    REASON_CONSTRAINT_VIOLATION,
    REASON_EMPTY_POLICY,
    REASON_EVALUATION_ERROR,
    REASON_INVALID_INPUT,
    REASON_MATCHED_ALLOW,
    REASON_MATCHED_APPROVAL,
    REASON_MATCHED_DENY,
    REASON_NO_MATCH,
    REASON_UNENFORCED_CONSTRAINT,
    REASON_WRITE_REQUIRES_APPROVAL,
)

MAX_JSON_DEPTH = 16
MAX_AUDIT_FIELD_LENGTH = 128

SENTINEL_UNKNOWN = "<unknown>"
SENTINEL_INVALID = "<invalid>"

REASON_CODE_INVALID_HOST = "INVALID_HOST"
REASON_CODE_INVALID_CONTENT_TYPE = "INVALID_CONTENT_TYPE"
REASON_CODE_PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
REASON_CODE_INVALID_JSON = "INVALID_JSON"
REASON_CODE_VALIDATION_ERROR = "VALIDATION_ERROR"
REASON_CODE_INTERNAL_ERROR = "INTERNAL_ERROR"
REASON_CODE_AUDIT_UNAVAILABLE = "AUDIT_UNAVAILABLE"

_DECISION_REASON_CODES: dict[str, str] = {
    REASON_MATCHED_ALLOW: "MATCHED_ALLOW",
    REASON_MATCHED_APPROVAL: "MATCHED_APPROVAL",
    REASON_WRITE_REQUIRES_APPROVAL: "WRITE_REQUIRES_APPROVAL",
    REASON_MATCHED_DENY: "MATCHED_DENY",
    REASON_NO_MATCH: "NO_MATCH",
    REASON_EMPTY_POLICY: "EMPTY_POLICY",
    REASON_CONSTRAINT_VIOLATION: "CONSTRAINT_VIOLATION",
    REASON_UNENFORCED_CONSTRAINT: "UNENFORCED_CONSTRAINT",
    REASON_INVALID_INPUT: "INVALID_INPUT",
    REASON_EVALUATION_ERROR: "EVALUATION_ERROR",
}


class PayloadTooLargeError(ValueError):
    """Raised when a streamed request body exceeds the configured byte cap."""


class MalformedJsonError(ValueError):
    """Raised when a request body fails strict UTF-8, JSON, or depth checks."""


class _DuplicateJsonKeyError(ValueError):
    """Internal sentinel raised on duplicate JSON object keys."""


class _InvalidJsonConstantError(ValueError):
    """Internal sentinel raised on NaN, Infinity, or -Infinity constants."""


def reason_code_for_decision(reason: str) -> str:
    """Map a static evaluator reason string to a static audit reason code."""
    return _DECISION_REASON_CODES.get(reason, "EVALUATION_ERROR")


def is_valid_host_header(
    raw_headers: Sequence[tuple[bytes, bytes]],
    *,
    allowed_hosts: Sequence[str] = DEFAULT_ALLOWED_HOSTS,
) -> bool:
    """Allow only a single Host header matching the configured allow-list."""
    host_values = [value for name, value in raw_headers if name.lower() == b"host"]
    if len(host_values) != 1:
        return False

    try:
        raw_host = host_values[0].decode("ascii")
    except UnicodeDecodeError:
        return False

    if not raw_host or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_host):
        return False

    if raw_host.startswith("["):
        close_idx = raw_host.find("]")
        if close_idx < 2:
            return False
        inner = raw_host[1:close_idx]
        if "%" in inner:
            return False
        try:
            ipaddress.IPv6Address(inner)
        except ValueError:
            return False
        host_part = raw_host[: close_idx + 1].lower()
        rest = raw_host[close_idx + 1 :]
        if rest:
            if not rest.startswith(":"):
                return False
            port_part = rest[1:]
            if not port_part.isdigit() or not (1 <= int(port_part) <= 65535):
                return False
    else:
        if "]" in raw_host:
            return False
        if ":" in raw_host:
            host_part, _, port_part = raw_host.partition(":")
            if ":" in port_part or not port_part.isdigit():
                return False
            if not (1 <= int(port_part) <= 65535):
                return False
        else:
            host_part = raw_host
        host_part = host_part.lower()

    if host_part in DISALLOWED_HOST_VALUES:
        return False

    return host_part in {host.lower() for host in allowed_hosts}


def is_valid_json_content_type(content_type: str | None) -> bool:
    """Require application/json with no parameter other than optional charset=utf-8."""
    if not content_type:
        return False

    parts = content_type.split(";")
    media_type = parts[0].strip().lower()
    if media_type != "application/json":
        return False

    for param in parts[1:]:
        key, sep, value = param.partition("=")
        if not sep or key.strip().lower() != "charset":
            return False
        charset = value.strip().strip('"').lower()
        if charset != "utf-8":
            return False

    return True


async def read_body_limited(request: Request, max_bytes: int) -> bytes:
    """Stream the request body and abort immediately once max_bytes is exceeded."""
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise PayloadTooLargeError("Request body exceeds maximum allowed size.")
        chunks.append(chunk)
    return b"".join(chunks)


def _check_json_nesting_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise MalformedJsonError("JSON nesting depth exceeds maximum allowed.")
        elif ch in "}]" and depth > 0:
            depth -= 1


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKeyError("Duplicate JSON key rejected.")
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> object:
    raise _InvalidJsonConstantError("Non-standard JSON constant rejected.")


def parse_strict_json_object(
    raw_bytes: bytes,
    *,
    max_depth: int = MAX_JSON_DEPTH,
) -> dict[str, object]:
    """Decode UTF-8 and strictly parse a bounded-depth JSON object."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise MalformedJsonError("Request body must be valid UTF-8.") from None

    _check_json_nesting_depth(text, max_depth)

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (_DuplicateJsonKeyError, _InvalidJsonConstantError, json.JSONDecodeError):
        raise MalformedJsonError("Request body contains invalid JSON.") from None

    if not isinstance(parsed, dict):
        raise MalformedJsonError("Request body must be a JSON object.")

    return parsed


def _sanitize_audit_identifier(raw_obj: dict[str, object], field: str, is_tool: bool) -> str:
    if field not in raw_obj:
        return SENTINEL_UNKNOWN
    value = raw_obj[field]
    if not isinstance(value, str) or not (1 <= len(value) <= MAX_AUDIT_FIELD_LENGTH):
        return SENTINEL_INVALID
    pattern = _CONCRETE_TOOL_RE if is_tool else _AGENT_ID_RE
    return value if pattern.match(value) else SENTINEL_INVALID


def extract_safe_audit_fields(raw_obj: object) -> tuple[str, str]:
    """Extract validated agent_id and tool or return static sentinel strings."""
    if not isinstance(raw_obj, dict):
        return SENTINEL_UNKNOWN, SENTINEL_UNKNOWN
    agent_id = _sanitize_audit_identifier(raw_obj, "agent_id", is_tool=False)
    tool = _sanitize_audit_identifier(raw_obj, "tool", is_tool=True)
    return agent_id, tool
