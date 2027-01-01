"""Offline, sandboxed demo tools for agent-gate (no network, no shell)."""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

DEFAULT_MAX_READ_BYTES = 16 * 1024
MAX_READ_BYTES_LIMIT = 64 * 1024

_READ_FILE_ALLOWED_KEYS = frozenset({"path", "max_bytes"})
_SEND_EMAIL_ALLOWED_KEYS = frozenset({"to", "subject", "body"})
_HTTP_GET_ALLOWED_KEYS = frozenset({"url", "method"})

_KNOWN_TOOLS = frozenset({"read_file", "send_email", "http_get"})


class ToolExecutionError(RuntimeError):
    """Raised when a tool call fails validation or sandbox checks."""


@dataclass(frozen=True, slots=True)
class EmailMessage:
    """In-memory email record appended by the mock send_email tool."""

    to: str
    subject: str
    body: str


@dataclass(frozen=True, slots=True)
class CannedHttpResponse:
    """Static response returned by the offline http_get tool."""

    url: str
    status_code: int
    body: str


def _validate_keys(
    tool: str,
    arguments: Mapping[str, object],
    *,
    required: frozenset[str],
    allowed: frozenset[str],
) -> None:
    if not isinstance(arguments, Mapping):
        raise ToolExecutionError(f"{tool}: arguments must be a mapping.")
    for key in arguments:
        if not isinstance(key, str) or key not in allowed:
            raise ToolExecutionError(f"{tool}: unexpected argument key.")
    for key in required:
        if key not in arguments:
            raise ToolExecutionError(f"{tool}: missing required argument.")


def _require_str(tool: str, arguments: Mapping[str, object], key: str) -> str:
    value = arguments[key]
    if not isinstance(value, str):
        raise ToolExecutionError(f"{tool}: argument must be a string.")
    return value


def _validate_relative_path(raw_path: str) -> PurePosixPath:
    if not raw_path or "\x00" in raw_path or "\\" in raw_path or ":" in raw_path:
        raise ToolExecutionError("read_file: invalid path format.")
    if raw_path.startswith("/") or os.path.isabs(raw_path):
        raise ToolExecutionError("read_file: absolute paths are not allowed.")
    parsed = PurePosixPath(raw_path)
    if any(part == ".." for part in parsed.parts):
        raise ToolExecutionError("read_file: path traversal is not allowed.")
    return parsed


def _read_regular_file_capped(path: Path, max_bytes: int) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY

    try:
        fd = os.open(str(path), flags)
    except OSError:
        raise ToolExecutionError("read_file: unable to open file.") from None

    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ToolExecutionError("read_file: target must be a regular file.")
        if file_stat.st_size > max_bytes:
            raise ToolExecutionError("read_file: file exceeds maximum read size.")

        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(8192, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ToolExecutionError("read_file: file exceeds maximum read size.")
        return b"".join(chunks)
    finally:
        os.close(fd)


class DemoTools:
    """Collection of three offline tools bound to a local sandbox root.

    - ``read_file``: strictly confined to ``sandbox_root`` with real-path
      resolution, traversal rejection, symlink-escape rejection, and size cap.
    - ``send_email``: appends to an in-memory ``outbox``; zero network I/O.
    - ``http_get``: returns canned responses only; zero network I/O.
    """

    def __init__(
        self,
        sandbox_root: Path,
        *,
        base_dir: Path | None = None,
        canned_responses: Mapping[str, str] | None = None,
        max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
    ) -> None:
        if isinstance(max_read_bytes, bool) or max_read_bytes < 1:
            raise ValueError("max_read_bytes must be a positive integer.")
        if max_read_bytes > MAX_READ_BYTES_LIMIT:
            raise ValueError(f"max_read_bytes must not exceed {MAX_READ_BYTES_LIMIT}.")
        resolved_sandbox = sandbox_root.resolve(strict=True)
        if not resolved_sandbox.is_dir():
            raise ValueError("sandbox_root must be an existing directory.")
        resolved_base = resolved_sandbox if base_dir is None else base_dir.resolve(strict=True)
        if not resolved_base.is_dir():
            raise ValueError("base_dir must be an existing directory.")

        self._sandbox_root = resolved_sandbox
        self._base_dir = resolved_base
        self._max_read_bytes = max_read_bytes
        self._canned_responses: dict[str, str] = (
            dict(canned_responses) if canned_responses is not None else {}
        )
        self._outbox: list[EmailMessage] = []

    @property
    def sandbox_root(self) -> Path:
        """Return the resolved sandbox root directory."""
        return self._sandbox_root

    @property
    def outbox(self) -> tuple[EmailMessage, ...]:
        """Return an immutable snapshot of emails sent to the in-memory outbox."""
        return tuple(self._outbox)

    def read_file(self, arguments: Mapping[str, object]) -> str:
        """Read a UTF-8 regular file strictly inside ``sandbox_root``."""
        _validate_keys(
            "read_file",
            arguments,
            required=frozenset({"path"}),
            allowed=_READ_FILE_ALLOWED_KEYS,
        )
        raw_path = _require_str("read_file", arguments, "path")
        parsed_rel = _validate_relative_path(raw_path)

        max_bytes = self._max_read_bytes
        if "max_bytes" in arguments:
            raw_limit = arguments["max_bytes"]
            if isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
                raise ToolExecutionError("read_file: max_bytes must be an integer.")
            if raw_limit < 1 or raw_limit > MAX_READ_BYTES_LIMIT:
                raise ToolExecutionError("read_file: max_bytes out of allowed range.")
            max_bytes = min(raw_limit, self._max_read_bytes)

        candidate = self._base_dir.joinpath(*parsed_rel.parts)
        try:
            resolved_target = candidate.resolve(strict=True)
        except OSError:
            raise ToolExecutionError("read_file: file not found or inaccessible.") from None

        if not resolved_target.is_relative_to(self._sandbox_root):
            raise ToolExecutionError("read_file: path escapes sandbox root.")

        data = _read_regular_file_capped(resolved_target, max_bytes)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            raise ToolExecutionError("read_file: file is not valid UTF-8.") from None

    def send_email(self, arguments: Mapping[str, object]) -> EmailMessage:
        """Append an email message to the in-memory outbox without network I/O."""
        _validate_keys(
            "send_email",
            arguments,
            required=frozenset({"to", "subject", "body"}),
            allowed=_SEND_EMAIL_ALLOWED_KEYS,
        )
        to = _require_str("send_email", arguments, "to")
        subject = _require_str("send_email", arguments, "subject")
        body = _require_str("send_email", arguments, "body")
        if not to or not subject:
            raise ToolExecutionError("send_email: to and subject must be non-empty.")

        message = EmailMessage(to=to, subject=subject, body=body)
        self._outbox.append(message)
        return message

    def http_get(self, arguments: Mapping[str, object]) -> CannedHttpResponse:
        """Return a canned HTTP response without performing any network I/O."""
        _validate_keys(
            "http_get",
            arguments,
            required=frozenset({"url"}),
            allowed=_HTTP_GET_ALLOWED_KEYS,
        )
        url = _require_str("http_get", arguments, "url")
        if not url:
            raise ToolExecutionError("http_get: url must be non-empty.")
        if "method" in arguments:
            method = _require_str("http_get", arguments, "method")
            if method != "GET":
                raise ToolExecutionError("http_get: only GET method is allowed.")

        if url in self._canned_responses:
            return CannedHttpResponse(url=url, status_code=200, body=self._canned_responses[url])
        return CannedHttpResponse(url=url, status_code=404, body="Not found in canned responses.")

    def execute(self, tool: str, arguments: Mapping[str, object]) -> object:
        """Dispatch a tool call by name to the corresponding method."""
        if not isinstance(tool, str) or tool not in _KNOWN_TOOLS:
            raise ToolExecutionError("Unknown tool requested.")
        if tool == "read_file":
            return self.read_file(arguments)
        if tool == "send_email":
            return self.send_email(arguments)
        return self.http_get(arguments)
