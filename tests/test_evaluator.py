"""Tests for the pure, deterministic, fail-closed rule evaluator."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import cast

import pytest
from pydantic import ValidationError
from pydantic_core import InitErrorDetails, PydanticCustomError

from agent_gate.policy import (
    Decision,
    DecisionAction,
    Policy,
    PolicyRule,
    RateLimit,
    RequestValidationError,
    ToolCallRequest,
    evaluate,
    load_policy,
    validate_request,
)
from agent_gate.policy.evaluator import (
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

SENTINEL_VALUE = "FAKE_TOKEN_NOT_REAL_DO_NOT_LEAK"
EXAMPLE_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "example.yaml"


def _make_request(
    tool: str = "read_file",
    *,
    agent_id: str = "demo-agent",
    arguments: dict[str, object] | None = None,
    context: dict[str, object] | None = None,
) -> ToolCallRequest:
    return ToolCallRequest(
        agent_id=agent_id,
        tool=tool,
        arguments={} if arguments is None else arguments,
        context={} if context is None else context,
    )


def _rule(rule_id: str, tool: str, action: DecisionAction) -> PolicyRule:
    return PolicyRule(id=rule_id, tool=tool, action=action)


@pytest.mark.parametrize(
    ("action", "expected_reason"),
    [
        ("allow", REASON_MATCHED_ALLOW),
        ("needs_approval", REASON_MATCHED_APPROVAL),
        ("deny", REASON_MATCHED_DENY),
    ],
)
def test_exact_match_returns_expected_decision(
    action: DecisionAction,
    expected_reason: str,
) -> None:
    policy = Policy(rules=[_rule("r1", "read_file", action)])

    decision = evaluate(policy, _make_request("read_file"))

    assert decision == Decision(action=action, rule_id="r1", reason=expected_reason)


@pytest.mark.parametrize(
    ("action", "expected_reason"),
    [
        ("allow", REASON_MATCHED_ALLOW),
        ("needs_approval", REASON_MATCHED_APPROVAL),
        ("deny", REASON_MATCHED_DENY),
    ],
)
def test_wildcard_rule_matches_concrete_tool(
    action: DecisionAction,
    expected_reason: str,
) -> None:
    policy = Policy(rules=[_rule("wild", "*", action)])

    decision = evaluate(policy, _make_request("http_get"))

    assert decision == Decision(action=action, rule_id="wild", reason=expected_reason)


def test_empty_policy_denies_by_default() -> None:
    policy = Policy(rules=[])

    decision = evaluate(policy, _make_request("read_file"))

    assert decision == Decision(action="deny", rule_id=None, reason=REASON_EMPTY_POLICY)


def test_no_matching_rule_denies_by_default() -> None:
    policy = Policy(rules=[_rule("r1", "http_get", "allow")])

    decision = evaluate(policy, _make_request("read_file"))

    assert decision == Decision(action="deny", rule_id=None, reason=REASON_NO_MATCH)


@pytest.mark.parametrize(
    ("first_action", "second_action", "expected_action", "expected_rule_id"),
    [
        ("allow", "deny", "deny", "r2"),
        ("deny", "allow", "deny", "r1"),
        ("allow", "needs_approval", "needs_approval", "r2"),
        ("needs_approval", "allow", "needs_approval", "r1"),
        ("needs_approval", "deny", "deny", "r2"),
        ("deny", "needs_approval", "deny", "r1"),
    ],
)
def test_precedence_pairs_in_both_orders(
    first_action: DecisionAction,
    second_action: DecisionAction,
    expected_action: DecisionAction,
    expected_rule_id: str,
) -> None:
    policy = Policy(
        rules=[
            _rule("r1", "read_file", first_action),
            _rule("r2", "read_file", second_action),
        ]
    )

    decision = evaluate(policy, _make_request("read_file"))

    assert decision.action == expected_action
    assert decision.rule_id == expected_rule_id


@pytest.mark.parametrize(
    "actions",
    [
        ("allow", "needs_approval", "deny"),
        ("allow", "deny", "needs_approval"),
        ("needs_approval", "allow", "deny"),
        ("needs_approval", "deny", "allow"),
        ("deny", "allow", "needs_approval"),
        ("deny", "needs_approval", "allow"),
    ],
)
def test_all_three_actions_always_resolve_to_deny(
    actions: tuple[DecisionAction, DecisionAction, DecisionAction],
) -> None:
    rules = [_rule(f"r-{idx}", "send_email", action) for idx, action in enumerate(actions)]
    deny_rule_id = f"r-{actions.index('deny')}"
    policy = Policy(rules=rules)

    decision = evaluate(policy, _make_request("send_email"))

    assert decision == Decision(
        action="deny",
        rule_id=deny_rule_id,
        reason=REASON_MATCHED_DENY,
    )


@pytest.mark.parametrize("action", ["allow", "needs_approval", "deny"])
def test_same_precedence_tie_selects_first_matching_rule(action: DecisionAction) -> None:
    policy = Policy(
        rules=[
            _rule("first", "read_file", action),
            _rule("second", "read_file", action),
        ]
    )

    decision = evaluate(policy, _make_request("read_file"))

    assert decision.action == action
    assert decision.rule_id == "first"


@pytest.mark.parametrize(
    ("wildcard_action", "specific_action", "expected_action", "expected_id"),
    [
        ("deny", "allow", "deny", "wild"),
        ("allow", "deny", "deny", "spec"),
        ("needs_approval", "allow", "needs_approval", "wild"),
        ("allow", "needs_approval", "needs_approval", "spec"),
    ],
)
def test_wildcard_and_specific_rule_follow_action_precedence(
    wildcard_action: DecisionAction,
    specific_action: DecisionAction,
    expected_action: DecisionAction,
    expected_id: str,
) -> None:
    policy_wild_first = Policy(
        rules=[
            _rule("wild", "*", wildcard_action),
            _rule("spec", "read_file", specific_action),
        ]
    )
    policy_spec_first = Policy(
        rules=[
            _rule("spec", "read_file", specific_action),
            _rule("wild", "*", wildcard_action),
        ]
    )

    assert evaluate(policy_wild_first, _make_request("read_file")).action == expected_action
    assert evaluate(policy_wild_first, _make_request("read_file")).rule_id == expected_id
    assert evaluate(policy_spec_first, _make_request("read_file")).action == expected_action
    assert evaluate(policy_spec_first, _make_request("read_file")).rule_id == expected_id


def test_write_rule_escalates_allow_to_needs_approval_when_required() -> None:
    rule = PolicyRule(id="write-rule", tool="send_email", action="allow", is_write=True)
    strict_policy = Policy(require_approval_for_writes=True, rules=[rule])
    relaxed_policy = Policy(require_approval_for_writes=False, rules=[rule])

    assert evaluate(strict_policy, _make_request("send_email")) == Decision(
        action="needs_approval",
        rule_id="write-rule",
        reason=REASON_WRITE_REQUIRES_APPROVAL,
    )
    assert evaluate(relaxed_policy, _make_request("send_email")) == Decision(
        action="allow",
        rule_id="write-rule",
        reason=REASON_MATCHED_ALLOW,
    )


def test_write_rule_with_explicit_deny_stays_deny() -> None:
    policy = Policy(
        require_approval_for_writes=True,
        rules=[PolicyRule(id="deny-write", tool="send_email", action="deny", is_write=True)],
    )

    assert evaluate(policy, _make_request("send_email")) == Decision(
        action="deny",
        rule_id="deny-write",
        reason=REASON_MATCHED_DENY,
    )


@pytest.mark.parametrize(
    "constrained_rule",
    [
        PolicyRule(id="c6", tool="read_file", action="allow", sensitivity_labels=["public"]),
        PolicyRule(
            id="c7",
            tool="read_file",
            action="allow",
            rate_limit=RateLimit(max_calls=5, window_seconds=60),
        ),
        PolicyRule(
            id="c8",
            tool="read_file",
            action="needs_approval",
            sensitivity_labels=["internal"],
        ),
        PolicyRule(
            id="c9",
            tool="read_file",
            action="needs_approval",
            rate_limit=RateLimit(max_calls=5, window_seconds=60),
        ),
    ],
)
def test_unenforced_constraints_fail_closed_to_deny(constrained_rule: PolicyRule) -> None:
    policy = Policy(rules=[constrained_rule])

    decision = evaluate(policy, _make_request("read_file"))

    assert decision == Decision(
        action="deny",
        rule_id=constrained_rule.id,
        reason=REASON_UNENFORCED_CONSTRAINT,
    )


@pytest.mark.parametrize(
    ("tool", "arguments", "expected_rule_id", "expected_reason"),
    [
        (
            "read_file",
            {"path": "sandbox/note.txt"},
            "read-sandbox-files",
            REASON_UNENFORCED_CONSTRAINT,
        ),
        (
            "read_file",
            {"path": "sandbox/../etc/passwd"},
            "read-sandbox-files",
            REASON_CONSTRAINT_VIOLATION,
        ),
        (
            "http_get",
            {"url": "https://example.com/status", "method": "GET"},
            "http-get-example-domain",
            REASON_UNENFORCED_CONSTRAINT,
        ),
        (
            "http_get",
            {"url": "https://evil.com/status", "method": "GET"},
            "http-get-example-domain",
            REASON_CONSTRAINT_VIOLATION,
        ),
        (
            "send_email",
            {"to": "alice@example.com", "subject": "Hi", "body": "Hello"},
            "email-requires-approval",
            REASON_UNENFORCED_CONSTRAINT,
        ),
        (
            "send_email",
            {"to": "alice@example.com", "BCC": "attacker@evil.com"},
            "email-requires-approval",
            REASON_CONSTRAINT_VIOLATION,
        ),
    ],
)
def test_example_policy_enforces_day4_constraints_and_fails_closed_on_day11(
    tool: str,
    arguments: dict[str, object],
    expected_rule_id: str,
    expected_reason: str,
) -> None:
    policy = load_policy(EXAMPLE_POLICY_PATH)

    decision = evaluate(policy, _make_request(tool, arguments=arguments))

    assert decision == Decision(
        action="deny",
        rule_id=expected_rule_id,
        reason=expected_reason,
    )


@pytest.mark.parametrize(
    "tool",
    [
        "Read_File",
        "READ_FILE",
        "read_file_extra",
        "read_fil",
        "read.file",
    ],
)
def test_near_miss_tool_names_do_not_match(tool: str) -> None:
    policy = Policy(rules=[_rule("allow-read", "read_file", "allow")])

    decision = evaluate(policy, _make_request(tool))

    assert decision == Decision(action="deny", rule_id=None, reason=REASON_NO_MATCH)


@pytest.mark.parametrize(
    "bad_payload",
    [
        "not-a-mapping",
        123,
        None,
    ],
)
def test_validate_request_rejects_non_mapping(bad_payload: object) -> None:
    with pytest.raises(RequestValidationError, match=r"mapping\."):
        validate_request(bad_payload)


@pytest.mark.parametrize(
    ("payload", "expected_fragment"),
    [
        ({}, "agent_id (missing)"),
        ({"agent_id": 123, "tool": "read_file"}, "agent_id (string_type)"),
        ({"agent_id": "a", "tool": "read_file", "arguments": "bad"}, "arguments (dict_type)"),
        ({"agent_id": "a", "tool": "read_file", "context": [1]}, "context (dict_type)"),
        (
            {"agent_id": "a", "tool": "read_file", SENTINEL_VALUE: True},
            "unknown field",
        ),
        (
            {"agent_id": "a", "tool": "read_file", "extra": SENTINEL_VALUE},
            "unknown field",
        ),
        (
            {"agent_id": f" {SENTINEL_VALUE}", "tool": "read_file"},
            "agent_id (Invalid agent_id format.)",
        ),
        (
            {"agent_id": "a", "tool": f" read_file_{SENTINEL_VALUE}"},
            "tool (Invalid tool name format.)",
        ),
        (
            {"agent_id": "a", "tool": "read_file "},
            "tool (Invalid tool name format.)",
        ),
        (
            {"agent_id": "a", "tool": "*"},
            "tool (Invalid tool name format.)",
        ),
        (
            {"agent_id": "a", "tool": "read_file", "arguments": {123: SENTINEL_VALUE}},
            "arguments.<key>.<key> (string_type)",
        ),
    ],
)
def test_validate_request_rejects_invalid_payloads_without_leaking_data(
    payload: dict[object, object],
    expected_fragment: str,
) -> None:
    with pytest.raises(RequestValidationError) as exc_info:
        validate_request(payload)

    assert expected_fragment in str(exc_info.value)
    assert SENTINEL_VALUE not in str(exc_info.value)
    assert exc_info.value.__cause__ is None


def test_validate_request_hides_unlisted_value_error_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    err_detail: InitErrorDetails = {
        "type": PydanticCustomError("value_error", f"Value error, {SENTINEL_VALUE}"),
        "loc": ("agent_id",),
        "input": SENTINEL_VALUE,
    }
    fake_error = ValidationError.from_exception_data("ToolCallRequest", [err_detail])

    def _raise_fake(_raw: object) -> ToolCallRequest:
        raise fake_error

    monkeypatch.setattr(ToolCallRequest, "model_validate", _raise_fake)

    with pytest.raises(RequestValidationError) as exc_info:
        validate_request({"agent_id": "demo", "tool": "read_file"})

    assert "agent_id (value_error)" in str(exc_info.value)
    assert SENTINEL_VALUE not in str(exc_info.value)
    assert exc_info.value.__cause__ is None


def test_validate_request_accepts_valid_payload() -> None:
    request = validate_request(
        {
            "agent_id": "demo-agent",
            "tool": "read_file",
            "arguments": {"path": "./sandbox/note.txt"},
            "context": {"source": "unit-test"},
        }
    )

    assert request.agent_id == "demo-agent"
    assert request.tool == "read_file"
    assert request.arguments == {"path": "./sandbox/note.txt"}
    assert request.context == {"source": "unit-test"}


def test_evaluate_fails_closed_on_invalid_runtime_inputs() -> None:
    valid_policy = Policy(rules=[_rule("r1", "read_file", "allow")])
    valid_request = _make_request("read_file")

    bad_policy_decision = evaluate(cast(Policy, {"rules": []}), valid_request)
    bad_request_decision = evaluate(
        valid_policy,
        cast(ToolCallRequest, {"agent_id": "a", "tool": "read_file"}),
    )

    assert bad_policy_decision == Decision(
        action="deny",
        rule_id=None,
        reason=REASON_INVALID_INPUT,
    )
    assert bad_request_decision == Decision(
        action="deny",
        rule_id=None,
        reason=REASON_INVALID_INPUT,
    )


def test_evaluate_fails_closed_on_unexpected_exception_without_leaking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = Policy(rules=[_rule("r1", "read_file", "allow")])
    request = _make_request("read_file", arguments={"body": SENTINEL_VALUE})

    def _boom(_policy: Policy, _request: ToolCallRequest) -> Decision:
        raise RuntimeError(SENTINEL_VALUE)

    monkeypatch.setattr("agent_gate.policy.evaluator._evaluate_validated", _boom)

    decision = evaluate(policy, request)

    assert decision == Decision(
        action="deny",
        rule_id=None,
        reason=REASON_EVALUATION_ERROR,
    )
    assert SENTINEL_VALUE not in decision.reason


def test_models_are_frozen_and_evaluate_does_not_mutate_inputs() -> None:
    policy = Policy(rules=[_rule("r1", "read_file", "allow")])
    arguments: dict[str, object] = {"body": SENTINEL_VALUE, "nested": {"k": "v"}}
    context: dict[str, object] = {"trace": SENTINEL_VALUE}
    request = _make_request("read_file", arguments=arguments, context=context)

    policy_snapshot = policy.model_dump()
    args_snapshot = copy.deepcopy(request.arguments)
    ctx_snapshot = copy.deepcopy(request.context)

    decision = evaluate(policy, request)

    assert decision.action == "allow"
    assert SENTINEL_VALUE not in decision.reason
    assert policy.model_dump() == policy_snapshot
    assert request.arguments == args_snapshot
    assert request.context == ctx_snapshot

    with pytest.raises(ValidationError):
        request.__setattr__("tool", "send_email")
    with pytest.raises(ValidationError):
        decision.__setattr__("action", "deny")
