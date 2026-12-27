"""Pydantic v2 schema models for agent-gate YAML policies."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_TOOL_NAME_RE = re.compile(r"^(\*|[A-Za-z0-9][A-Za-z0-9_.-]*)$")

DecisionAction = Literal["allow", "deny", "needs_approval"]
SensitivityLabel = Literal["public", "internal", "confidential", "restricted"]

INVALID_RULE_ID_MESSAGE = "Invalid rule id format."
INVALID_TOOL_NAME_MESSAGE = "Invalid tool name format."
DUPLICATE_RULE_ID_MESSAGE = "Duplicate rule id."


class RateLimit(BaseModel):
    """Maximum number of matching calls allowed within a time window."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    max_calls: int = Field(ge=1)
    window_seconds: int = Field(ge=1)


class PolicyRule(BaseModel):
    """Single declarative policy rule evaluated against a tool call."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    id: str = Field(min_length=1, max_length=128)
    tool: str = Field(min_length=1, max_length=128)
    action: DecisionAction
    description: str = Field(default="", max_length=500)
    is_write: bool = False
    allowed_args: dict[str, list[str]] = Field(default_factory=dict)
    forbidden_args: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    allowed_recipients: list[str] = Field(default_factory=list)
    sensitivity_labels: list[SensitivityLabel] = Field(default_factory=list)
    rate_limit: RateLimit | None = None

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not _RULE_ID_RE.match(value):
            raise ValueError(INVALID_RULE_ID_MESSAGE)
        return value

    @field_validator("tool")
    @classmethod
    def _validate_tool(cls, value: str) -> str:
        if not _TOOL_NAME_RE.match(value):
            raise ValueError(INVALID_TOOL_NAME_MESSAGE)
        return value


class Policy(BaseModel):
    """Root policy document loaded from YAML.

    Default action is always ``deny``. A policy with no rules denies every call.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    version: int = Field(default=1, ge=1)
    default_action: Literal["deny"] = "deny"
    require_approval_for_writes: bool = True
    rules: list[PolicyRule] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_unique_rule_ids(self) -> Policy:
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(DUPLICATE_RULE_ID_MESSAGE)
            seen.add(rule.id)
        return self

    @property
    def denies_all(self) -> bool:
        """Return True when no rules are defined and every call is denied."""
        return len(self.rules) == 0
