"""Pure, zero-I/O lexical matchers for agent-gate policy constraints.

Path matching is purely lexical (no filesystem calls such as ``os.path.realpath``
or ``Path.resolve``) so Windows and Linux produce identical decisions. Because
the filesystem is never inspected, symlinks inside an allowed directory cannot
be detected here; this limitation is documented in ``docs/DECISIONS.md``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_OR_HEX_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$")
_EMAIL_LOCAL_RE = re.compile(
    r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$"
)


@dataclass(frozen=True, slots=True)
class ToolArgSchema:
    """Explicit argument-key schema for a known tool."""

    path_keys: frozenset[str] = frozenset()
    url_keys: frozenset[str] = frozenset()
    host_keys: frozenset[str] = frozenset()
    recipient_keys: frozenset[str] = frozenset()
    other_keys: frozenset[str] = frozenset()

    @property
    def known_keys(self) -> frozenset[str]:
        """Return all argument keys explicitly recognized for this tool."""
        return (
            self.path_keys | self.url_keys | self.host_keys | self.recipient_keys | self.other_keys
        )


TOOL_ARG_SCHEMAS: dict[str, ToolArgSchema] = {
    "read_file": ToolArgSchema(
        path_keys=frozenset({"path", "paths"}),
        other_keys=frozenset({"encoding", "offset", "limit", "max_bytes"}),
    ),
    "http_get": ToolArgSchema(
        url_keys=frozenset({"url", "urls"}),
        host_keys=frozenset({"domain", "domains", "host", "hosts"}),
        other_keys=frozenset({"method", "headers", "params", "timeout"}),
    ),
    "send_email": ToolArgSchema(
        recipient_keys=frozenset({"to", "cc", "bcc"}),
        other_keys=frozenset({"subject", "body"}),
    ),
}


def _extract_str_items(value: object) -> list[str] | None:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        if not value:
            return None
        items: list[str] = []
        for item in value:
            if not isinstance(item, str):
                return None
            items.append(item)
        return items
    return None


def _has_unsafe_raw_chars(value: str) -> bool:
    if not value or not value.isascii():
        return True
    return any(ch == "\\" or ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_canonical_path(value: str) -> bool:
    if not value or value != value.strip():
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return False
    if "\\" in value or ":" in value or "%" in value:
        return False
    if "//" in value:
        return False
    if value == "/":
        return True
    if value.endswith("/"):
        return False
    segments = value.removeprefix("/").split("/")
    for seg in segments:
        if seg in ("", ".", ".."):
            return False
        if seg.endswith(".") or seg.endswith(" "):
            return False
    return True


def _parse_policy_path(pattern: str) -> str | None:
    candidate = pattern[2:] if pattern.startswith("./") and len(pattern) > 2 else pattern
    return candidate if _is_canonical_path(candidate) else None


def _path_matches_root(req_path: str, allowed_root: str) -> bool:
    if req_path.startswith("/") != allowed_root.startswith("/"):
        return False
    if allowed_root == "/":
        return True
    return req_path == allowed_root or req_path.startswith(f"{allowed_root}/")


def _is_valid_dns_hostname(host: str) -> bool:
    if not host or len(host) > 253 or host.startswith(".") or host.endswith("."):
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    if any(_DNS_LABEL_RE.match(label) is None for label in labels):
        return False
    if labels[-1].isdigit():
        return False
    return not all(_NUMERIC_OR_HEX_LABEL_RE.match(label) is not None for label in labels)


def _parse_url_hostname(value: str) -> str | None:
    if _has_unsafe_raw_chars(value) or "://" not in value:
        return None
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    netloc = parsed.netloc
    if not netloc or "@" in netloc:
        return None
    if ":" in netloc:
        host_part, _, port_part = netloc.partition(":")
        if not port_part.isdigit():
            return None
        port = int(port_part)
        if port < 1 or port > 65535:
            return None
        host = host_part.lower()
    else:
        host = netloc.lower()
    return host if _is_valid_dns_hostname(host) else None


def _parse_bare_hostname(value: str) -> str | None:
    if _has_unsafe_raw_chars(value):
        return None
    host = value.lower()
    return host if _is_valid_dns_hostname(host) else None


def _domain_matches_pattern(host: str, pattern: str) -> bool:
    if _has_unsafe_raw_chars(pattern):
        return False
    norm = pattern.lower()
    if norm.startswith("*."):
        base = norm[2:]
        if not _is_valid_dns_hostname(base):
            return False
        return host.endswith(f".{base}")
    if not _is_valid_dns_hostname(norm):
        return False
    return host == norm


def _parse_recipient(value: str) -> tuple[str, str] | None:
    if _has_unsafe_raw_chars(value):
        return None
    local, sep, domain = value.partition("@")
    if not sep or "@" in domain:
        return None
    if not local or len(local) > 64 or _EMAIL_LOCAL_RE.match(local) is None:
        return None
    norm_domain = domain.lower()
    if not _is_valid_dns_hostname(norm_domain):
        return None
    return (local.lower(), norm_domain)


def _recipient_matches_pattern(recipient: tuple[str, str], pattern: str) -> bool:
    if _has_unsafe_raw_chars(pattern):
        return False
    if pattern.startswith("@"):
        allowed_domain = pattern[1:].lower()
        if not _is_valid_dns_hostname(allowed_domain):
            return False
        return recipient[1] == allowed_domain
    parsed_pattern = _parse_recipient(pattern)
    if parsed_pattern is None:
        return False
    return recipient == parsed_pattern


def check_forbidden_args(
    arguments: Mapping[str, object],
    forbidden_args: Sequence[str],
) -> bool:
    """Return True when no forbidden argument key is present (case/whitespace folded)."""
    forbidden = {key.strip().casefold() for key in forbidden_args}
    return not any(arg_key.strip().casefold() in forbidden for arg_key in arguments)


def check_allowed_args(
    arguments: Mapping[str, object],
    allowed_args: Mapping[str, Sequence[str]],
) -> bool:
    """Return True when every constrained argument is present and has an allowed str value."""
    for arg_name, allowed_values in allowed_args.items():
        if not allowed_values or arg_name not in arguments:
            return False
        raw_value = arguments[arg_name]
        if not isinstance(raw_value, str) or raw_value not in allowed_values:
            return False
    return True


def check_allowed_paths(
    arguments: Mapping[str, object],
    path_keys: frozenset[str],
    allowed_paths: Sequence[str],
) -> bool:
    """Return True when at least one path arg is present and all items match allowed roots."""
    present_keys = [key for key in path_keys if key in arguments]
    if not present_keys:
        return False
    roots = [root for pat in allowed_paths if (root := _parse_policy_path(pat)) is not None]
    if not roots:
        return False
    for key in present_keys:
        items = _extract_str_items(arguments[key])
        if items is None:
            return False
        for item in items:
            if not _is_canonical_path(item):
                return False
            if not any(_path_matches_root(item, root) for root in roots):
                return False
    return True


def check_allowed_domains(
    arguments: Mapping[str, object],
    url_keys: frozenset[str],
    host_keys: frozenset[str],
    allowed_domains: Sequence[str],
) -> bool:
    """Return True when at least one URL/host arg is present and all hostnames match."""
    present_urls = [key for key in url_keys if key in arguments]
    present_hosts = [key for key in host_keys if key in arguments]
    if not present_urls and not present_hosts:
        return False
    for key in present_urls:
        items = _extract_str_items(arguments[key])
        if items is None:
            return False
        for item in items:
            host = _parse_url_hostname(item)
            if host is None or not any(
                _domain_matches_pattern(host, pattern) for pattern in allowed_domains
            ):
                return False
    for key in present_hosts:
        items = _extract_str_items(arguments[key])
        if items is None:
            return False
        for item in items:
            host = _parse_bare_hostname(item)
            if host is None or not any(
                _domain_matches_pattern(host, pattern) for pattern in allowed_domains
            ):
                return False
    return True


def check_allowed_recipients(
    arguments: Mapping[str, object],
    recipient_keys: frozenset[str],
    allowed_recipients: Sequence[str],
) -> bool:
    """Return True when at least one recipient arg is present and all addresses match."""
    present_keys = [key for key in recipient_keys if key in arguments]
    if not present_keys:
        return False
    for key in present_keys:
        items = _extract_str_items(arguments[key])
        if items is None:
            return False
        for item in items:
            recipient = _parse_recipient(item)
            if recipient is None or not any(
                _recipient_matches_pattern(recipient, pattern) for pattern in allowed_recipients
            ):
                return False
    return True
