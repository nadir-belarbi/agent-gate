"""FastAPI application factory for agent-gate."""

from __future__ import annotations

import hashlib
import logging
import os
import stat
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from agent_gate import __version__
from agent_gate.audit import AuditEntry, AuditLogger, AuditWriteError
from agent_gate.config import Mode, Settings, load_settings
from agent_gate.policy import (
    MAX_POLICY_BYTES,
    DecisionAction,
    Policy,
    PolicyLoadError,
    evaluate,
    load_policy_text,
    validate_request,
)
from agent_gate.policy import RequestValidationError as PolicyRequestValidationError
from agent_gate.request_parser import (
    REASON_CODE_AUDIT_UNAVAILABLE,
    REASON_CODE_INTERNAL_ERROR,
    REASON_CODE_INVALID_CONTENT_TYPE,
    REASON_CODE_INVALID_HOST,
    REASON_CODE_INVALID_JSON,
    REASON_CODE_PAYLOAD_TOO_LARGE,
    REASON_CODE_VALIDATION_ERROR,
    SENTINEL_UNKNOWN,
    MalformedJsonError,
    PayloadTooLargeError,
    extract_safe_audit_fields,
    is_valid_host_header,
    is_valid_json_content_type,
    parse_strict_json_object,
    read_body_limited,
    reason_code_for_decision,
)

logger = logging.getLogger("agent_gate")

REASON_INVALID_HOST = "Denied: invalid Host header."
REASON_INVALID_CONTENT_TYPE = "Denied: Content-Type must be application/json."
REASON_PAYLOAD_TOO_LARGE = "Denied: request body exceeds maximum size."
REASON_INVALID_JSON = "Denied: malformed or unsafe JSON body."
REASON_VALIDATION_FAILED = "Denied: invalid tool call request."
REASON_INTERNAL_ERROR = "Denied: unexpected internal error."
REASON_AUDIT_UNAVAILABLE = "Denied: audit log unavailable."


class HealthResponse(BaseModel):
    """Response payload for the service health endpoint."""

    status: Literal["ok"]
    service: str
    version: str
    mode: Mode


class EvaluateResponse(BaseModel):
    """Response payload for POST /evaluate and its fail-closed error responses."""

    decision_id: str
    action: DecisionAction
    rule_id: str | None
    reason: str


def _utc_timestamp() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _new_decision_id() -> str:
    return str(uuid.uuid4())


def _load_policy_with_hash(path: Path) -> tuple[Policy, str]:
    """Read raw policy bytes once, hash them with SHA-256, and validate strictly."""
    try:
        with path.open("rb") as handle:
            file_stat = os.fstat(handle.fileno())
            if not stat.S_ISREG(file_stat.st_mode):
                raise PolicyLoadError("Policy path is not a regular file.")
            if file_stat.st_size > MAX_POLICY_BYTES:
                raise PolicyLoadError(
                    f"Policy file exceeds maximum size of {MAX_POLICY_BYTES} bytes."
                )
            raw_bytes = handle.read(MAX_POLICY_BYTES + 1)
    except PolicyLoadError:
        raise
    except FileNotFoundError:
        raise PolicyLoadError("Policy file was not found.") from None
    except OSError:
        if path.is_dir():
            raise PolicyLoadError("Policy path is not a regular file.") from None
        raise PolicyLoadError("Unable to read policy file.") from None

    if len(raw_bytes) > MAX_POLICY_BYTES:
        raise PolicyLoadError(f"Policy file exceeds maximum size of {MAX_POLICY_BYTES} bytes.")

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyLoadError("Policy file is not valid UTF-8.") from None

    policy = load_policy_text(raw_text, max_bytes=MAX_POLICY_BYTES)
    policy_hash = hashlib.sha256(raw_bytes).hexdigest()

    if path.name == "demo.yaml":
        logger.warning("Loaded demo-only policy file; do not use in production.")

    return policy, policy_hash


def _deny_json(
    *,
    status_code: int,
    decision_id: str,
    reason: str,
    rule_id: str | None = None,
) -> JSONResponse:
    payload = EvaluateResponse(
        decision_id=decision_id,
        action="deny",
        rule_id=rule_id,
        reason=reason,
    )
    return JSONResponse(status_code=status_code, content=payload.model_dump())


async def _commit_and_respond(
    *,
    audit_logger: AuditLogger,
    policy_hash: str,
    agent_id: str,
    tool: str,
    action: DecisionAction,
    rule_id: str | None,
    reason_code: str,
    reason: str,
    status_code: int,
) -> JSONResponse:
    decision_id = _new_decision_id()
    entry = AuditEntry(
        id=decision_id,
        timestamp_utc=_utc_timestamp(),
        agent_id=agent_id,
        tool=tool,
        action=action,
        rule_id=rule_id,
        reason_code=reason_code,
        policy_hash=policy_hash,
    )
    try:
        await audit_logger.record_async(entry)
    except AuditWriteError:
        logger.error(
            "audit_write_failed decision_id=%s status_code=503 reason_code=%s",
            decision_id,
            REASON_CODE_AUDIT_UNAVAILABLE,
        )
        return _deny_json(
            status_code=503,
            decision_id=decision_id,
            reason=REASON_AUDIT_UNAVAILABLE,
        )

    logger.info(
        "decision_recorded decision_id=%s status_code=%d action=%s rule_id=%s reason_code=%s",
        decision_id,
        status_code,
        action,
        rule_id if rule_id is not None else "none",
        reason_code,
    )
    payload = EvaluateResponse(
        decision_id=decision_id,
        action=action,
        rule_id=rule_id,
        reason=reason,
    )
    return JSONResponse(status_code=status_code, content=payload.model_dump())


def _get_runtime_state(service: FastAPI) -> tuple[Policy, str, AuditLogger] | None:
    policy: Policy | None = getattr(service.state, "policy", None)
    policy_hash: str | None = getattr(service.state, "policy_hash", None)
    audit_logger: AuditLogger | None = getattr(service.state, "audit_logger", None)
    if policy is None or policy_hash is None or audit_logger is None:
        return None
    return policy, policy_hash, audit_logger


def _is_evaluate_post(request: Request) -> bool:
    return request.url.path == "/evaluate" and request.method == "POST"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved = settings if settings is not None else load_settings()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        policy, policy_hash = _load_policy_with_hash(resolved.policy_path)
        audit_logger = AuditLogger(
            resolved.audit_db_path,
            busy_timeout_ms=resolved.db_busy_timeout_ms,
        )
        audit_logger.initialize()
        app_instance.state.policy = policy
        app_instance.state.policy_hash = policy_hash
        app_instance.state.audit_logger = audit_logger
        yield

    service = FastAPI(
        title="agent-gate",
        description="Policy firewall that sits between an LLM agent and its tools.",
        version=__version__,
        lifespan=lifespan,
    )

    @service.middleware("http")
    async def validate_host_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        raw_headers: list[tuple[bytes, bytes]] = request.scope.get("headers", [])
        if not is_valid_host_header(raw_headers):
            state = _get_runtime_state(service)
            if _is_evaluate_post(request) and state is not None:
                _, policy_hash, audit_logger = state
                return await _commit_and_respond(
                    audit_logger=audit_logger,
                    policy_hash=policy_hash,
                    agent_id=SENTINEL_UNKNOWN,
                    tool=SENTINEL_UNKNOWN,
                    action="deny",
                    rule_id=None,
                    reason_code=REASON_CODE_INVALID_HOST,
                    reason=REASON_INVALID_HOST,
                    status_code=400,
                )
            return JSONResponse(status_code=400, content={"detail": "Invalid Host header."})
        return await call_next(request)

    @service.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        _exc: RequestValidationError,
    ) -> JSONResponse:
        if _is_evaluate_post(request):
            state = _get_runtime_state(service)
            if state is not None:
                _, policy_hash, audit_logger = state
                return await _commit_and_respond(
                    audit_logger=audit_logger,
                    policy_hash=policy_hash,
                    agent_id=SENTINEL_UNKNOWN,
                    tool=SENTINEL_UNKNOWN,
                    action="deny",
                    rule_id=None,
                    reason_code=REASON_CODE_VALIDATION_ERROR,
                    reason=REASON_VALIDATION_FAILED,
                    status_code=422,
                )
        return _deny_json(
            status_code=422,
            decision_id=_new_decision_id(),
            reason=REASON_VALIDATION_FAILED,
        )

    @service.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        _request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        return _deny_json(
            status_code=exc.status_code,
            decision_id=_new_decision_id(),
            reason="Denied: request could not be processed.",
        )

    @service.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        logger.error("unhandled_error exception_type=%s", type(exc).__name__)
        if _is_evaluate_post(request):
            state = _get_runtime_state(service)
            if state is not None:
                _, policy_hash, audit_logger = state
                return await _commit_and_respond(
                    audit_logger=audit_logger,
                    policy_hash=policy_hash,
                    agent_id=SENTINEL_UNKNOWN,
                    tool=SENTINEL_UNKNOWN,
                    action="deny",
                    rule_id=None,
                    reason_code=REASON_CODE_INTERNAL_ERROR,
                    reason=REASON_INTERNAL_ERROR,
                    status_code=500,
                )
        return _deny_json(
            status_code=500,
            decision_id=_new_decision_id(),
            reason=REASON_INTERNAL_ERROR,
        )

    @service.get("/health", response_model=HealthResponse, tags=["system"])
    def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service="agent-gate",
            version=__version__,
            mode=resolved.mode,
        )

    @service.post(
        "/evaluate",
        response_model=EvaluateResponse,
        tags=["policy"],
    )
    async def evaluate_endpoint(request: Request) -> JSONResponse:
        state = _get_runtime_state(service)
        if state is None:
            return _deny_json(
                status_code=503,
                decision_id=_new_decision_id(),
                reason=REASON_AUDIT_UNAVAILABLE,
            )

        policy, policy_hash, audit_logger = state

        if not is_valid_json_content_type(request.headers.get("content-type")):
            return await _commit_and_respond(
                audit_logger=audit_logger,
                policy_hash=policy_hash,
                agent_id=SENTINEL_UNKNOWN,
                tool=SENTINEL_UNKNOWN,
                action="deny",
                rule_id=None,
                reason_code=REASON_CODE_INVALID_CONTENT_TYPE,
                reason=REASON_INVALID_CONTENT_TYPE,
                status_code=415,
            )

        try:
            raw_body = await read_body_limited(request, resolved.max_body_bytes)
        except PayloadTooLargeError:
            return await _commit_and_respond(
                audit_logger=audit_logger,
                policy_hash=policy_hash,
                agent_id=SENTINEL_UNKNOWN,
                tool=SENTINEL_UNKNOWN,
                action="deny",
                rule_id=None,
                reason_code=REASON_CODE_PAYLOAD_TOO_LARGE,
                reason=REASON_PAYLOAD_TOO_LARGE,
                status_code=413,
            )

        try:
            raw_obj = parse_strict_json_object(raw_body)
        except MalformedJsonError:
            return await _commit_and_respond(
                audit_logger=audit_logger,
                policy_hash=policy_hash,
                agent_id=SENTINEL_UNKNOWN,
                tool=SENTINEL_UNKNOWN,
                action="deny",
                rule_id=None,
                reason_code=REASON_CODE_INVALID_JSON,
                reason=REASON_INVALID_JSON,
                status_code=400,
            )

        try:
            tool_request = validate_request(raw_obj)
        except PolicyRequestValidationError:
            safe_agent, safe_tool = extract_safe_audit_fields(raw_obj)
            return await _commit_and_respond(
                audit_logger=audit_logger,
                policy_hash=policy_hash,
                agent_id=safe_agent,
                tool=safe_tool,
                action="deny",
                rule_id=None,
                reason_code=REASON_CODE_VALIDATION_ERROR,
                reason=REASON_VALIDATION_FAILED,
                status_code=422,
            )

        decision = evaluate(policy, tool_request)
        return await _commit_and_respond(
            audit_logger=audit_logger,
            policy_hash=policy_hash,
            agent_id=tool_request.agent_id,
            tool=tool_request.tool,
            action=decision.action,
            rule_id=decision.rule_id,
            reason_code=reason_code_for_decision(decision.reason),
            reason=decision.reason,
            status_code=200,
        )

    return service


app = create_app()
