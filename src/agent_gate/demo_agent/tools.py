"""Offline, sandboxed demo tools for agent-gate (no network, no shell)."""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MAX_READ_BYTES = 16 * 1024
MAX_READ_BYTES_LIMIT = 64 * 1024

DEFAULT_MAX_OUTBOX_SIZE = 100
MAX_EMAIL_TO_LEN = 254
MAX_EMAIL_SUBJECT_LEN = 256
MAX_EMAIL_BODY_LEN = 16 * 1024
MAX_URL_LEN = 2048

READ_FILE_ACCESS_DENIED = "read_file: path denied or inaccessible."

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


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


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
        if type(key) is not str or key not in allowed:
            raise ToolExecutionError(f"{tool}: unexpected argument key.")
    for key in required:
        if key not in arguments:
            raise ToolExecutionError(f"{tool}: missing required argument.")


def _require_str(tool: str, arguments: Mapping[str, object], key: str) -> str:
    value = arguments[key]
    if type(value) is not str:
        raise ToolExecutionError(f"{tool}: argument must be a string.")
    return value


def _parse_contained_parts(raw_path: str, sandbox_prefix: tuple[str, ...]) -> tuple[str, ...]:
    if (
        not raw_path
        or raw_path != raw_path.strip()
        or _has_control_chars(raw_path)
        or "\\" in raw_path
        or ":" in raw_path
    ):
        raise ToolExecutionError("read_file: invalid path format.")
    if raw_path.startswith("/") or os.path.isabs(raw_path):
        raise ToolExecutionError("read_file: absolute paths are not allowed.")
    if raw_path.endswith("/") or "//" in raw_path:
        raise ToolExecutionError("read_file: invalid path format.")

    segments = tuple(raw_path.split("/"))
    if any(seg == ".." for seg in segments):
        raise ToolExecutionError("read_file: path traversal is not allowed.")
    if any(seg in ("", ".") or seg.endswith(".") or seg.endswith(" ") for seg in segments):
        raise ToolExecutionError("read_file: invalid path format.")

    prefix_len = len(sandbox_prefix)
    if segments[:prefix_len] != sandbox_prefix or len(segments) <= prefix_len:
        raise ToolExecutionError(READ_FILE_ACCESS_DENIED)

    return segments[prefix_len:]


def _open_posix_no_symlinks(sandbox_root: Path, rel_parts: tuple[str, ...]) -> int:
    o_directory = int(getattr(os, "O_DIRECTORY", 0))
    o_nofollow = int(getattr(os, "O_NOFOLLOW", 0))
    o_nonblock = int(getattr(os, "O_NONBLOCK", 0))
    dir_flags = os.O_RDONLY | o_directory | o_nofollow | o_nonblock
    file_flags = os.O_RDONLY | o_nofollow | o_nonblock

    try:
        cur_fd = os.open(str(sandbox_root), dir_flags)
    except OSError:
        raise ToolExecutionError(READ_FILE_ACCESS_DENIED) from None

    try:
        for comp in rel_parts[:-1]:
            next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        return os.open(rel_parts[-1], file_flags, dir_fd=cur_fd)
    except OSError:
        raise ToolExecutionError(READ_FILE_ACCESS_DENIED) from None
    finally:
        os.close(cur_fd)


def _is_windows_link_or_junction(path: Path) -> bool:
    try:
        lst = os.lstat(path)
    except OSError:
        raise ToolExecutionError(READ_FILE_ACCESS_DENIED) from None
    if stat.S_ISLNK(lst.st_mode):
        return True
    if int(getattr(lst, "st_reparse_tag", 0)) != 0:
        return True
    return path.is_symlink() or path.is_junction()


def _open_windows_no_symlinks(sandbox_root: Path, rel_parts: tuple[str, ...]) -> int:
    if _is_windows_link_or_junction(sandbox_root):
        raise ToolExecutionError(READ_FILE_ACCESS_DENIED)
    cur = sandbox_root
    for comp in rel_parts:
        cur = cur / comp
        if _is_windows_link_or_junction(cur):
            raise ToolExecutionError(READ_FILE_ACCESS_DENIED)

    try:
        resolved = cur.resolve(strict=True)
    except OSError:
        raise ToolExecutionError(READ_FILE_ACCESS_DENIED) from None

    if not resolved.is_relative_to(sandbox_root):
        raise ToolExecutionError(READ_FILE_ACCESS_DENIED)

    flags = os.O_RDONLY | int(getattr(os, "O_BINARY", 0))
    try:
        return os.open(str(cur), flags)
    except OSError:
        raise ToolExecutionError(READ_FILE_ACCESS_DENIED) from None


def _open_confined_fd(sandbox_root: Path, rel_parts: tuple[str, ...]) -> int:
    if (
        os.name != "nt"
        and hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_NONBLOCK")
        and hasattr(os, "O_DIRECTORY")
    ):
        return _open_posix_no_symlinks(sandbox_root, rel_parts)
    return _open_windows_no_symlinks(sandbox_root, rel_parts)


def _read_regular_fd_capped(fd: int, max_bytes: int) -> bytes:
    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ToolExecutionError(READ_FILE_ACCESS_DENIED)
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
    except OSError:
        raise ToolExecutionError(READ_FILE_ACCESS_DENIED) from None
    finally:
        os.close(fd)


class DemoTools:
    """Collection of three offline tools bound to a local sandbox root.

    - ``read_file``: strictly confined to ``sandbox_root``, rejecting every
      symlink/junction under the sandbox and capping read size.
    - ``send_email``: appends bounded messages to a capped in-memory ``outbox``;
      zero network I/O.
    - ``http_get``: returns canned responses only; zero network I/O.
    """

    def __init__(
        self,
        sandbox_root: Path,
        *,
        base_dir: Path | None = None,
        canned_responses: Mapping[str, str] | None = None,
        max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
        max_outbox_size: int = DEFAULT_MAX_OUTBOX_SIZE,
    ) -> None:
        if type(max_read_bytes) is not int or max_read_bytes < 1:
            raise ValueError("max_read_bytes must be a positive integer.")
        if max_read_bytes > MAX_READ_BYTES_LIMIT:
            raise ValueError(f"max_read_bytes must not exceed {MAX_READ_BYTES_LIMIT}.")
        if type(max_outbox_size) is not int or max_outbox_size < 1:
            raise ValueError("max_outbox_size must be a positive integer.")

        resolved_sandbox = sandbox_root.resolve(strict=True)
        if not resolved_sandbox.is_dir():
            raise ValueError("sandbox_root must be an existing directory.")
        resolved_base = resolved_sandbox if base_dir is None else base_dir.resolve(strict=True)
        if not resolved_base.is_dir():
            raise ValueError("base_dir must be an existing directory.")
        if not resolved_sandbox.is_relative_to(resolved_base):
            raise ValueError("sandbox_root must be inside base_dir.")

        validated_canned: dict[str, str] = {}
        if canned_responses is not None:
            for key, value in canned_responses.items():
                if type(key) is not str or type(value) is not str:
                    raise ValueError("canned_responses keys and values must be strings.")
                validated_canned[key] = value

        self._sandbox_root = resolved_sandbox
        self._sandbox_prefix: tuple[str, ...] = resolved_sandbox.relative_to(resolved_base).parts
        self._max_read_bytes = max_read_bytes
        self._max_outbox_size = max_outbox_size
        self._canned_responses = validated_canned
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

        max_bytes = self._max_read_bytes
        if "max_bytes" in arguments:
            raw_limit = arguments["max_bytes"]
            if type(raw_limit) is not int:
                raise ToolExecutionError("read_file: max_bytes must be an integer.")
            if raw_limit < 1 or raw_limit > MAX_READ_BYTES_LIMIT:
                raise ToolExecutionError("read_file: max_bytes out of allowed range.")
            max_bytes = min(raw_limit, self._max_read_bytes)

        rel_parts = _parse_contained_parts(raw_path, self._sandbox_prefix)
        fd = _open_confined_fd(self._sandbox_root, rel_parts)
        data = _read_regular_fd_capped(fd, max_bytes)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            raise ToolExecutionError("read_file: file is not valid UTF-8.") from None

    def send_email(self, arguments: Mapping[str, object]) -> EmailMessage:
        """Append a bounded email message to the in-memory outbox without network I/O."""
        _validate_keys(
            "send_email",
            arguments,
            required=frozenset({"to", "subject", "body"}),
            allowed=_SEND_EMAIL_ALLOWED_KEYS,
        )
        to = _require_str("send_email", arguments, "to")
        subject = _require_str("send_email", arguments, "subject")
        body = _require_str("send_email", arguments, "body")

        if not to.strip() or not subject.strip():
            raise ToolExecutionError("send_email: to and subject must be non-empty.")
        if _has_control_chars(to) or _has_control_chars(subject):
            raise ToolExecutionError("send_email: control characters are not allowed.")
        if any(ch.isspace() for ch in to):
            raise ToolExecutionError("send_email: to must not contain whitespace.")
        if len(to) > MAX_EMAIL_TO_LEN:
            raise ToolExecutionError("send_email: to exceeds maximum length.")
        if len(subject) > MAX_EMAIL_SUBJECT_LEN:
            raise ToolExecutionError("send_email: subject exceeds maximum length.")
        if len(body) > MAX_EMAIL_BODY_LEN:
            raise ToolExecutionError("send_email: body exceeds maximum length.")
        if len(self._outbox) >= self._max_outbox_size:
            raise ToolExecutionError("send_email: outbox capacity exceeded.")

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
        if not url or any(ch.isspace() for ch in url) or _has_control_chars(url):
            raise ToolExecutionError("http_get: invalid url.")
        if len(url) > MAX_URL_LEN:
            raise ToolExecutionError("http_get: url exceeds maximum length.")
        if "method" in arguments:
            method = _require_str("http_get", arguments, "method")
            if method != "GET":
                raise ToolExecutionError("http_get: only GET method is allowed.")

        if url in self._canned_responses:
            return CannedHttpResponse(url=url, status_code=200, body=self._canned_responses[url])
        return CannedHttpResponse(url=url, status_code=404, body="Not found in canned responses.")

    def execute(self, tool: str, arguments: Mapping[str, object]) -> object:
        """Dispatch a tool call by name to the corresponding method."""
        if type(tool) is not str or tool not in _KNOWN_TOOLS:
            raise ToolExecutionError("Unknown tool requested.")
        if tool == "read_file":
            return self.read_file(arguments)
        if tool == "send_email":
            return self.send_email(arguments)
        return self.http_get(arguments)
