"""Tests for the policy Pydantic schema and safe YAML loader."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from agent_gate.policy import (
    MAX_POLICY_BYTES,
    Policy,
    PolicyLoadError,
    PolicyRule,
    RateLimit,
    load_policy,
    load_policy_text,
)
from agent_gate.policy.loader import _StrictSafeLoader

SENTINEL_VALUE = "FAKE_TOKEN_NOT_REAL_DO_NOT_LEAK"
EXAMPLE_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "example.yaml"


def _write(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def test_load_example_policy() -> None:
    policy = load_policy(EXAMPLE_POLICY_PATH)

    assert policy.version == 1
    assert policy.default_action == "deny"
    assert policy.require_approval_for_writes is True
    assert policy.denies_all is False
    assert [rule.id for rule in policy.rules] == [
        "read-sandbox-files",
        "http-get-example-domain",
        "email-requires-approval",
    ]
    assert policy.rules[0].rate_limit == RateLimit(max_calls=30, window_seconds=60)
    assert policy.rules[2].action == "needs_approval"
    assert policy.rules[2].is_write is True


@pytest.mark.parametrize(
    "raw_yaml",
    [
        "{}\n",
        "default_action: deny\n",
        "default_action: deny\nrules: []\n",
    ],
)
def test_policy_with_no_rules_loads_as_deny_everything(raw_yaml: str) -> None:
    policy = load_policy_text(raw_yaml)

    assert policy.default_action == "deny"
    assert policy.rules == []
    assert policy.denies_all is True


@pytest.mark.parametrize("bad_default", ["allow", "needs_approval", "permit"])
def test_default_action_cannot_be_weakened(bad_default: str) -> None:
    with pytest.raises(PolicyLoadError, match="default_action"):
        load_policy_text(f"default_action: {bad_default}\nrules: []\n")


def test_policy_models_are_frozen() -> None:
    policy = load_policy_text("default_action: deny\nrules: []\n")

    with pytest.raises(ValidationError):
        policy.__setattr__("version", 2)


def test_malformed_yaml_is_rejected_without_leaking_contents(tmp_path: Path) -> None:
    policy_file = _write(tmp_path / "bad.yaml", f"rules: [{SENTINEL_VALUE}: : invalid\n")

    with pytest.raises(PolicyLoadError, match="malformed YAML") as exc_info:
        load_policy(policy_file)

    assert SENTINEL_VALUE not in str(exc_info.value)
    assert exc_info.value.__cause__ is None


@pytest.mark.parametrize(
    "raw_yaml",
    [
        "",
        "   \n\t\n",
        "# comment only\n",
        "---\n",
    ],
)
def test_empty_file_is_rejected(tmp_path: Path, raw_yaml: str) -> None:
    policy_file = _write(tmp_path / "empty.yaml", raw_yaml)

    with pytest.raises(PolicyLoadError, match="empty"):
        load_policy(policy_file)


def test_missing_file_is_rejected(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.yaml"

    with pytest.raises(PolicyLoadError, match="not found"):
        load_policy(missing)


def test_directory_path_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(PolicyLoadError, match="regular file"):
        load_policy(tmp_path)


def test_non_utf8_file_is_rejected(tmp_path: Path) -> None:
    policy_file = tmp_path / "binary.yaml"
    policy_file.write_bytes(b"\xff\xfe\x00\x01")

    with pytest.raises(PolicyLoadError, match="UTF-8"):
        load_policy(policy_file)


def test_large_file_exceeding_default_limit_is_rejected(tmp_path: Path) -> None:
    oversized = "default_action: deny\nrules: []\n# " + ("a" * (MAX_POLICY_BYTES + 1))
    policy_file = _write(tmp_path / "huge.yaml", oversized)

    with pytest.raises(PolicyLoadError, match="exceeds maximum size"):
        load_policy(policy_file)


def test_large_text_exceeding_limit_is_rejected() -> None:
    oversized = "default_action: deny\nrules: []\n# " + ("a" * (MAX_POLICY_BYTES + 1))

    with pytest.raises(PolicyLoadError, match="exceeds maximum size"):
        load_policy_text(oversized)


def test_file_at_exact_size_limit_loads(tmp_path: Path) -> None:
    base = "default_action: deny\nrules: []\n"
    policy_file = _write(tmp_path / "exact.yaml", base)
    exact_size = policy_file.stat().st_size

    policy = load_policy(policy_file, max_bytes=exact_size)
    assert policy.denies_all is True

    with pytest.raises(PolicyLoadError, match="exceeds maximum size"):
        load_policy(policy_file, max_bytes=exact_size - 1)


@pytest.mark.parametrize("bad_limit", [0, -10, True])
def test_invalid_max_bytes_raises_value_error(bad_limit: int) -> None:
    with pytest.raises(ValueError, match="max_bytes"):
        load_policy_text("{}", max_bytes=bad_limit)


@pytest.mark.parametrize(
    "raw_yaml",
    [
        "- id: r1\n  tool: read_file\n  action: allow\n",
        "just-a-string\n",
        "42\n",
    ],
)
def test_non_mapping_root_is_rejected(raw_yaml: str) -> None:
    with pytest.raises(PolicyLoadError, match="YAML mapping"):
        load_policy_text(raw_yaml)


@pytest.mark.parametrize(
    ("raw_yaml", "expected_fragment"),
    [
        (f"default_action: deny\n{SENTINEL_VALUE}: true\n", "unknown field"),
        (f"default_action: deny\nextra_key: {SENTINEL_VALUE}\n", "unknown field"),
        (
            "rules:\n  - id: r1\n    tool: read_file\n    acton: allow\n",
            "unknown field at rules.0",
        ),
        (
            "rules:\n  - id: r1\n    tool: read_file\n    action: allow\n"
            "    rate_limit:\n      max_calls: 5\n      window_seconds: 60\n"
            f"      {SENTINEL_VALUE}: 99\n",
            "unknown field at rules.0.rate_limit",
        ),
    ],
)
def test_unknown_keys_are_forbidden_and_not_leaked(
    raw_yaml: str,
    expected_fragment: str,
) -> None:
    with pytest.raises(PolicyLoadError) as exc_info:
        load_policy_text(raw_yaml)

    msg = str(exc_info.value)
    assert expected_fragment in msg
    assert SENTINEL_VALUE not in msg


@pytest.mark.parametrize(
    ("raw_yaml", "expected_loc"),
    [
        ("version: '1'\n", "version"),
        ("version: true\n", "version"),
        ("version: 0\n", "version"),
        ("require_approval_for_writes: 'yes'\n", "require_approval_for_writes"),
        ("rules: null\n", "rules"),
        ("rules: 'not-a-list'\n", "rules"),
        (
            "rules:\n  - id: r1\n    tool: read_file\n    action: allow\n    is_write: 'yes'\n",
            "rules.0.is_write",
        ),
        (
            "rules:\n  - id: r1\n    tool: read_file\n    action: allow\n"
            "    allowed_domains: example.com\n",
            "rules.0.allowed_domains",
        ),
        (
            "rules:\n  - id: r1\n    tool: read_file\n    action: allow\n"
            "    allowed_domains: [123]\n",
            "rules.0.allowed_domains.0",
        ),
        (
            "rules:\n  - id: r1\n    tool: read_file\n    action: allow\n"
            "    rate_limit:\n      max_calls: true\n      window_seconds: 60\n",
            "rules.0.rate_limit.max_calls",
        ),
        (
            "rules:\n  - id: r1\n    tool: read_file\n    action: allow\n"
            "    rate_limit:\n      max_calls: 1\n      window_seconds: '60'\n",
            "rules.0.rate_limit.window_seconds",
        ),
        (
            "rules:\n  - id: r1\n    tool: read_file\n    action: allow\n"
            "    sensitivity_labels: [top_secret]\n",
            "rules.0.sensitivity_labels.0",
        ),
        (
            "rules:\n  - id: r1\n    tool: read_file\n    action: allow\n"
            f"    allowed_args:\n      {SENTINEL_VALUE}: 'not-a-list'\n",
            "rules.0.allowed_args.<key>",
        ),
    ],
)
def test_wrong_types_are_rejected_without_leaking_values(
    raw_yaml: str,
    expected_loc: str,
) -> None:
    with pytest.raises(PolicyLoadError) as exc_info:
        load_policy_text(raw_yaml)

    msg = str(exc_info.value)
    assert expected_loc in msg
    assert SENTINEL_VALUE not in msg


def test_duplicate_rule_ids_are_rejected_without_leaking_id() -> None:
    raw_yaml = (
        "default_action: deny\n"
        "rules:\n"
        f"  - id: {SENTINEL_VALUE}\n"
        "    tool: read_file\n"
        "    action: allow\n"
        f"  - id: {SENTINEL_VALUE}\n"
        "    tool: http_get\n"
        "    action: deny\n"
    )

    with pytest.raises(PolicyLoadError, match=r"Duplicate rule id\.") as exc_info:
        load_policy_text(raw_yaml)

    assert SENTINEL_VALUE not in str(exc_info.value)

    with pytest.raises(ValidationError, match=r"Duplicate rule id\."):
        Policy(
            rules=[
                PolicyRule(id="dup", tool="read_file", action="allow"),
                PolicyRule(id="dup", tool="http_get", action="deny"),
            ]
        )


@pytest.mark.parametrize(
    ("field_name", "bad_value", "expected_msg"),
    [
        ("id", f" {SENTINEL_VALUE}", r"Invalid rule id format\."),
        ("id", f"bad/{SENTINEL_VALUE}", r"Invalid rule id format\."),
        ("tool", f" {SENTINEL_VALUE}", r"Invalid tool name format\."),
        ("tool", f"bad/{SENTINEL_VALUE}", r"Invalid tool name format\."),
    ],
)
def test_invalid_rule_id_or_tool_rejected_without_leaking_value(
    field_name: str,
    bad_value: str,
    expected_msg: str,
) -> None:
    rule_id = bad_value if field_name == "id" else "r1"
    tool = bad_value if field_name == "tool" else "read_file"
    raw_yaml = f'rules:\n  - id: "{rule_id}"\n    tool: "{tool}"\n    action: allow\n'

    with pytest.raises(PolicyLoadError, match=expected_msg) as exc_info:
        load_policy_text(raw_yaml)

    assert SENTINEL_VALUE not in str(exc_info.value)


def test_unsafe_yaml_tags_are_rejected_by_strict_safe_loader() -> None:
    assert issubclass(_StrictSafeLoader, yaml.SafeLoader)
    payload = '!!python/object/apply:os.system ["echo unsafe"]\n'

    with pytest.raises(PolicyLoadError, match="malformed YAML") as exc_info:
        load_policy_text(payload)

    assert exc_info.value.__cause__ is None


@pytest.mark.parametrize(
    "raw_yaml",
    [
        ("default_action: deny\ndefault_action: deny\n"),
        (
            "rules:\n"
            "  - id: r1\n"
            "    tool: read_file\n"
            "    action: allow\n"
            "    allowed_paths:\n"
            "      - ./sandbox\n"
            "    allowed_paths:\n"
            "      - /\n"
        ),
        (
            "rules:\n"
            "  - id: r1\n"
            "    tool: http_get\n"
            "    action: allow\n"
            "    allowed_args:\n"
            "      method: [GET]\n"
            "      method: [POST]\n"
        ),
        (
            "rules:\n"
            "  - id: r1\n"
            "    tool: read_file\n"
            "    action: allow\n"
            f'    "{SENTINEL_VALUE}": 1\n'
            f"    {SENTINEL_VALUE}: 2\n"
        ),
    ],
)
def test_duplicate_yaml_keys_are_rejected_without_leaking(raw_yaml: str) -> None:
    with pytest.raises(PolicyLoadError, match="duplicate YAML keys") as exc_info:
        load_policy_text(raw_yaml)

    assert SENTINEL_VALUE not in str(exc_info.value)
    assert exc_info.value.__cause__ is None


@pytest.mark.parametrize(
    "raw_yaml",
    [
        (
            "defaults: &base\n"
            "  action: allow\n"
            "rules:\n"
            "  - <<: *base\n"
            "    id: r1\n"
            "    tool: read_file\n"
        ),
        (f"rules:\n  - id: &{SENTINEL_VALUE} r1\n    tool: read_file\n    action: allow\n"),
        (
            "rules:\n"
            "  - id: r1\n"
            "    tool: read_file\n"
            "    action: allow\n"
            "    allowed_paths: &paths\n"
            "      - ./sandbox\n"
        ),
        (f"rules: *{SENTINEL_VALUE}\n"),
        ("a: &a [lol, lol]\nb: &b [*a, *a]\nc: &c [*b, *b]\n"),
    ],
)
def test_yaml_anchors_and_aliases_are_rejected_without_leaking(raw_yaml: str) -> None:
    with pytest.raises(PolicyLoadError, match="anchors or aliases") as exc_info:
        load_policy_text(raw_yaml)

    assert SENTINEL_VALUE not in str(exc_info.value)
    assert exc_info.value.__cause__ is None


def test_unhashable_yaml_mapping_key_is_rejected() -> None:
    raw_yaml = "[1, 2]: value\n"

    with pytest.raises(PolicyLoadError, match="malformed YAML") as exc_info:
        load_policy_text(raw_yaml)

    assert exc_info.value.__cause__ is None


def test_yaml_merge_key_without_alias_is_rejected() -> None:
    raw_yaml = "rules:\n  - <<: {action: allow}\n    id: r1\n    tool: read_file\n"

    with pytest.raises(PolicyLoadError, match="malformed YAML") as exc_info:
        load_policy_text(raw_yaml)

    assert exc_info.value.__cause__ is None


@pytest.mark.parametrize(
    "constraint_yaml",
    [
        f"    allowed_args:\n      mode: [{SENTINEL_VALUE}]\n",
        f"    forbidden_args: [{SENTINEL_VALUE}]\n",
        f"    allowed_paths: [/{SENTINEL_VALUE}]\n",
        "    allowed_domains: [example.com]\n",
        "    allowed_recipients: ['@example.com']\n",
        "    sensitivity_labels: [public]\n",
        "    rate_limit:\n      max_calls: 5\n      window_seconds: 60\n",
    ],
)
def test_deny_rule_with_constraints_is_rejected_without_leaking(constraint_yaml: str) -> None:
    raw_yaml = "rules:\n  - id: deny-c\n    tool: read_file\n    action: deny\n" + constraint_yaml

    with pytest.raises(PolicyLoadError, match=r"Deny rules must not define constraints\.") as exc:
        load_policy_text(raw_yaml)

    assert SENTINEL_VALUE not in str(exc.value)
    assert exc.value.__cause__ is None
