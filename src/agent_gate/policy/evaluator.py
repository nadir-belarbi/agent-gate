"""Pure, deterministic, fail-closed rule evaluator for agent-gate policies."""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from agent_gate.policy.matchers import (
    TOOL_ARG_SCHEMAS,
    check_allowed_args,
    check_allowed_domains,
    check_allowed_paths,
    check_allowed_recipients,
    check_forbidden_args,
)
from agent_gate.policy.schema import DecisionAction, Policy, PolicyRule

_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_CONCRETE_TOOL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")

INVALID_AGENT_ID_MESSAGE = "Invalid agent_id format."
INVALID_TOOL_NAME_MESSAGE = "Invalid tool name format."

REASON_EMPTY_POLICY = "Denied by default: policy defines no rules."
REASON_NO_MATCH = "Denied by default: no matching rule."
REASON_INVALID_INPUT = "Denied: invalid policy or request input."
REASON_EVALUATION_ERROR = "Denied: unexpected evaluation error."
REASON_CONSTRAINT_VIOLATION = "Denied: request violated matching policy rule constraints."
REASON_UNENFORCED_CONSTRAINT = "Denied: matching rule defines constraints not yet enforced."
REASON_MATCHED_DENY = "Denied by matching policy rule."
REASON_MATCHED_APPROVAL = "Approval required by matching policy rule."
REASON_WRITE_REQUIRES_APPROVAL = "Approval required: write action under policy."
REASON_MATCHED_ALLOW = "Allowed by matching policy rule."

_ACTION_PRECEDENCE: dict[DecisionAction, int] = {
    "allow": 1,
    "needs_approval": 2,
    "deny": 3,
}
_SAFE_VALUE_ERRORS: frozenset[str] = frozenset(
    {
        INVALID_AGENT_ID_MESSAGE,
        INVALID_TOOL_NAME_MESSAGE,
    }
)


class RequestValidationError(ValueError):
    """Raised when an untrusted tool-call request fails strict validation.

    Error messages intentionally exclude request values and untrusted key names
    so sensitive arguments are never leaked in logs or responses.
    """


class ToolCallRequest(BaseModel):
    """Validated request describing a single proposed agent tool call."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    agent_id: str = Field(min_length=1, max_length=128)
    tool: str = Field(min_length=1, max_length=128)
    arguments: dict[str, object] = Field(default_factory=dict)
    context: dict[str, object] = Field(default_factory=dict)

    @field_validator("agent_id")
    @classmethod
    def _validate_agent_id(cls, value: str) -> str:
        if not _AGENT_ID_RE.match(value):
            raise ValueError(INVALID_AGENT_ID_MESSAGE)
        return value

    @field_validator("tool")
    @classmethod
    def _validate_tool(cls, value: str) -> str:
        if not _CONCRETE_TOOL_RE.match(value):
            raise ValueError(INVALID_TOOL_NAME_MESSAGE)
        return value


class Decision(BaseModel):
    """Deterministic firewall decision returned for a tool-call request."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    action: DecisionAction
    rule_id: str | None = None
    reason: str = Field(min_length=1, max_length=256)


_KNOWN_REQUEST_FIELDS: frozenset[str] = frozenset(ToolCallRequest.model_fields)


def _format_safe_loc(loc_parts: tuple[int | str, ...]) -> str:
    safe_parts = [part if part in _KNOWN_REQUEST_FIELDS else "<key>" for part in loc_parts]
    return ".".join(safe_parts)


def _format_validation_error(exc: ValidationError) -> str:
    details: list[str] = []
    for err in exc.errors(include_url=False, include_input=False):
        err_type = err["type"]
        if err_type == "extra_forbidden":
            details.append("unknown field")
            continue

        reason = err_type
        if err_type == "value_error":
            candidate = err["msg"].removeprefix("Value error, ")
            if candidate in _SAFE_VALUE_ERRORS:
                reason = candidate

        location = _format_safe_loc(err["loc"])
        details.append(f"{location} ({reason})")

    return "Invalid tool call request: " + "; ".join(details) + "."


def validate_request(raw: object) -> ToolCallRequest:
    """Strictly validate an untrusted request mapping without leaking values."""
    if not isinstance(raw, dict):
        raise RequestValidationError("Request payload must be a mapping.")

    try:
        return ToolCallRequest.model_validate(raw)
    except ValidationError as exc:
        raise RequestValidationError(_format_validation_error(exc)) from None


def _has_unenforced_constraints(rule: PolicyRule) -> bool:
    return bool(rule.sensitivity_labels or rule.rate_limit is not None)


def _check_rule_constraints(rule: PolicyRule, request: ToolCallRequest) -> bool:
    if rule.forbidden_args and not check_forbidden_args(request.arguments, rule.forbidden_args):
        return False
    if rule.allowed_args and not check_allowed_args(request.arguments, rule.allowed_args):
        return False
    if rule.allowed_paths or rule.allowed_domains or rule.allowed_recipients:
        if rule.tool == "*":
            return False
        schema = TOOL_ARG_SCHEMAS.get(request.tool)
        if schema is None:
            return False
        known_keys = schema.known_keys | frozenset(rule.allowed_args)
        if any(key not in known_keys for key in request.arguments):
            return False
        if rule.allowed_paths and not check_allowed_paths(
            request.arguments,
            schema.path_keys,
            rule.allowed_paths,
        ):
            return False
        if rule.allowed_domains and not check_allowed_domains(
            request.arguments,
            schema.url_keys,
            schema.host_keys,
            rule.allowed_domains,
        ):
            return False
        if rule.allowed_recipients and not check_allowed_recipients(
            request.arguments,
            schema.recipient_keys,
            rule.allowed_recipients,
        ):
            return False
    return True


def _effective_decision(policy: Policy, rule: PolicyRule, request: ToolCallRequest) -> Decision:
    if rule.action == "deny":
        return Decision(action="deny", rule_id=rule.id, reason=REASON_MATCHED_DENY)
    if not _check_rule_constraints(rule, request):
        return Decision(action="deny", rule_id=rule.id, reason=REASON_CONSTRAINT_VIOLATION)
    if _has_unenforced_constraints(rule):
        return Decision(action="deny", rule_id=rule.id, reason=REASON_UNENFORCED_CONSTRAINT)
    if rule.action == "needs_approval":
        return Decision(action="needs_approval", rule_id=rule.id, reason=REASON_MATCHED_APPROVAL)
    if policy.require_approval_for_writes and rule.is_write:
        return Decision(
            action="needs_approval",
            rule_id=rule.id,
            reason=REASON_WRITE_REQUIRES_APPROVAL,
        )
    return Decision(action="allow", rule_id=rule.id, reason=REASON_MATCHED_ALLOW)


def _evaluate_validated(policy: Policy, request: ToolCallRequest) -> Decision:
    if policy.denies_all:
        return Decision(action="deny", rule_id=None, reason=REASON_EMPTY_POLICY)

    best: Decision | None = None
    best_rank = 0
    for rule in policy.rules:
        if rule.tool != request.tool and rule.tool != "*":
            continue
        candidate = _effective_decision(policy, rule, request)
        rank = _ACTION_PRECEDENCE[candidate.action]
        if rank > best_rank:
            best = candidate
            best_rank = rank

    if best is None:
        return Decision(action="deny", rule_id=None, reason=REASON_NO_MATCH)
    return best


def evaluate(policy: Policy, request: ToolCallRequest) -> Decision:
    """Evaluate a tool-call request against a policy with fail-closed default deny."""
    if not isinstance(policy, Policy) or not isinstance(request, ToolCallRequest):
        return Decision(action="deny", rule_id=None, reason=REASON_INVALID_INPUT)

    try:
        return _evaluate_validated(policy, request)
    except Exception:
        return Decision(action="deny", rule_id=None, reason=REASON_EVALUATION_ERROR)
