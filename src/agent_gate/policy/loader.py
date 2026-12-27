"""Safe YAML policy loader with strict size and error-message guards."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import yaml
from pydantic import ValidationError

from agent_gate.policy.schema import (
    DUPLICATE_RULE_ID_MESSAGE,
    INVALID_RULE_ID_MESSAGE,
    INVALID_TOOL_NAME_MESSAGE,
    Policy,
    PolicyRule,
    RateLimit,
)

MAX_POLICY_BYTES = 64 * 1024  # 64 KiB

_KNOWN_FIELDS: frozenset[str] = frozenset(
    (*Policy.model_fields, *PolicyRule.model_fields, *RateLimit.model_fields)
)
_SAFE_VALUE_ERRORS: tuple[str, ...] = (
    DUPLICATE_RULE_ID_MESSAGE,
    INVALID_RULE_ID_MESSAGE,
    INVALID_TOOL_NAME_MESSAGE,
)


class PolicyLoadError(ValueError):
    """Raised when a policy file cannot be safely loaded or validated.

    Error messages intentionally exclude file contents, raw YAML snippets,
    and untrusted key names so secrets are never leaked in logs or responses.
    """


def _validate_max_bytes(max_bytes: int) -> None:
    if isinstance(max_bytes, bool) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer.")


def _format_safe_loc(loc_parts: tuple[int | str, ...]) -> str:
    safe_parts: list[str] = []
    for part in loc_parts:
        if isinstance(part, int) or part in _KNOWN_FIELDS:
            safe_parts.append(str(part))
        else:
            safe_parts.append("<key>")
    return ".".join(safe_parts)


def _extract_safe_value_error(message: str) -> str | None:
    for allowed in _SAFE_VALUE_ERRORS:
        if allowed in message:
            return allowed
    return None


def _format_validation_error(exc: ValidationError) -> str:
    details: list[str] = []
    for err in exc.errors(include_url=False, include_input=False):
        err_type = err["type"]
        loc_parts = err["loc"]
        if err_type == "extra_forbidden":
            parent = _format_safe_loc(loc_parts[:-1])
            location = f" at {parent}" if parent else ""
            details.append(f"unknown field{location}")
            continue

        location = _format_safe_loc(loc_parts)
        reason = err_type
        if err_type == "value_error":
            safe_msg = _extract_safe_value_error(err["msg"])
            if safe_msg is not None:
                reason = safe_msg

        if location:
            details.append(f"{location} ({reason})")
        else:
            details.append(reason)

    return "Invalid policy schema: " + "; ".join(details) + "."


def load_policy_text(raw_text: str, *, max_bytes: int = MAX_POLICY_BYTES) -> Policy:
    """Parse and validate a YAML policy document from text using ``yaml.safe_load``."""
    _validate_max_bytes(max_bytes)

    if len(raw_text.encode("utf-8")) > max_bytes:
        raise PolicyLoadError(f"Policy file exceeds maximum size of {max_bytes} bytes.")

    if not raw_text.strip():
        raise PolicyLoadError("Policy file is empty.")

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError:
        raise PolicyLoadError("Policy file contains malformed YAML.") from None

    if data is None:
        raise PolicyLoadError("Policy file is empty.")

    if not isinstance(data, dict):
        raise PolicyLoadError("Policy document must be a YAML mapping.")

    try:
        return Policy.model_validate(data)
    except ValidationError as exc:
        raise PolicyLoadError(_format_validation_error(exc)) from None


def load_policy(path: str | Path, *, max_bytes: int = MAX_POLICY_BYTES) -> Policy:
    """Safely read, size-check, parse, and validate a YAML policy file."""
    _validate_max_bytes(max_bytes)
    policy_path = Path(path)

    try:
        with policy_path.open("rb") as handle:
            file_stat = os.fstat(handle.fileno())
            if not stat.S_ISREG(file_stat.st_mode):
                raise PolicyLoadError("Policy path is not a regular file.")
            if file_stat.st_size > max_bytes:
                raise PolicyLoadError(f"Policy file exceeds maximum size of {max_bytes} bytes.")
            raw_bytes = handle.read(max_bytes + 1)
    except PolicyLoadError:
        raise
    except FileNotFoundError:
        raise PolicyLoadError("Policy file was not found.") from None
    except IsADirectoryError:
        raise PolicyLoadError("Policy path is not a regular file.") from None
    except OSError:
        if policy_path.is_dir():
            raise PolicyLoadError("Policy path is not a regular file.") from None
        raise PolicyLoadError("Unable to read policy file.") from None

    if len(raw_bytes) > max_bytes:
        raise PolicyLoadError(f"Policy file exceeds maximum size of {max_bytes} bytes.")

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyLoadError("Policy file is not valid UTF-8.") from None

    return load_policy_text(raw_text, max_bytes=max_bytes)
