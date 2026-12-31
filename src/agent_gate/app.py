"""FastAPI application factory for agent-gate."""

from __future__ import annotations

import functools
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Literal

import anyio
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from agent_gate import __version__
from agent_gate.audit import AuditWriteError
from agent_gate.config import Mode, Settings, load_settings
from agent_gate.gate import GateDecision, GateService, load_policy_with_hash
from agent_gate.policy import DecisionAction, validate_request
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
)

logger = logging.getLogger("agent_gate")

_load_policy_with_hash = load_policy_with_hash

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


def _new_decision_id() -> str:
    return str(uuid.uuid4())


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


async def _run_gate_call(
    fn: Callable[[], GateDecision],
    *,
    status_code: int,
) -> JSONResponse:
    try:
        decision = await anyio.to_thread.run_sync(fn)
    except AuditWriteError:
        decision_id = _new_decision_id()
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
        decision.decision_id,
        status_code,
        decision.action,
        decision.rule_id if decision.rule_id is not None else "none",
        decision.reason_code,
    )
    payload = EvaluateResponse(
        decision_id=decision.decision_id,
        action=decision.action,
        rule_id=decision.rule_id,
        reason=decision.reason,
    )
    return JSONResponse(status_code=status_code, content=payload.model_dump())


async def _reject_and_respond(
    *,
    gate: GateService,
    agent_id: str,
    tool: str,
    reason_code: str,
    reason: str,
    status_code: int,
) -> JSONResponse:
    return await _run_gate_call(
        functools.partial(
            gate.record_rejected,
            agent_id=agent_id,
            tool=tool,
            reason_code=reason_code,
            reason=reason,
        ),
        status_code=status_code,
    )


def _get_gate(service: FastAPI) -> GateService | None:
    gate: GateService | None = getattr(service.state, "gate", None)
    return gate


def _is_evaluate_post(request: Request) -> bool:
    return request.url.path == "/evaluate" and request.method == "POST"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved = settings if settings is not None else load_settings()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        gate = GateService.from_paths(
            resolved.policy_path,
            resolved.audit_db_path,
            busy_timeout_ms=resolved.db_busy_timeout_ms,
        )
        app_instance.state.gate = gate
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
        if not is_valid_host_header(raw_headers, allowed_hosts=resolved.allowed_hosts):
            gate = _get_gate(service)
            if _is_evaluate_post(request) and gate is not None:
                return await _reject_and_respond(
                    gate=gate,
                    agent_id=SENTINEL_UNKNOWN,
                    tool=SENTINEL_UNKNOWN,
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
            gate = _get_gate(service)
            if gate is not None:
                return await _reject_and_respond(
                    gate=gate,
                    agent_id=SENTINEL_UNKNOWN,
                    tool=SENTINEL_UNKNOWN,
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
            gate = _get_gate(service)
            if gate is not None:
                return await _reject_and_respond(
                    gate=gate,
                    agent_id=SENTINEL_UNKNOWN,
                    tool=SENTINEL_UNKNOWN,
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
        gate = _get_gate(service)
        if gate is None:
            return _deny_json(
                status_code=503,
                decision_id=_new_decision_id(),
                reason=REASON_AUDIT_UNAVAILABLE,
            )

        if not is_valid_json_content_type(request.headers.get("content-type")):
            return await _reject_and_respond(
                gate=gate,
                agent_id=SENTINEL_UNKNOWN,
                tool=SENTINEL_UNKNOWN,
                reason_code=REASON_CODE_INVALID_CONTENT_TYPE,
                reason=REASON_INVALID_CONTENT_TYPE,
                status_code=415,
            )

        try:
            raw_body = await read_body_limited(request, resolved.max_body_bytes)
        except PayloadTooLargeError:
            return await _reject_and_respond(
                gate=gate,
                agent_id=SENTINEL_UNKNOWN,
                tool=SENTINEL_UNKNOWN,
                reason_code=REASON_CODE_PAYLOAD_TOO_LARGE,
                reason=REASON_PAYLOAD_TOO_LARGE,
                status_code=413,
            )

        try:
            raw_obj = parse_strict_json_object(raw_body)
        except MalformedJsonError:
            return await _reject_and_respond(
                gate=gate,
                agent_id=SENTINEL_UNKNOWN,
                tool=SENTINEL_UNKNOWN,
                reason_code=REASON_CODE_INVALID_JSON,
                reason=REASON_INVALID_JSON,
                status_code=400,
            )

        try:
            tool_request = validate_request(raw_obj)
        except PolicyRequestValidationError:
            safe_agent, safe_tool = extract_safe_audit_fields(raw_obj)
            return await _reject_and_respond(
                gate=gate,
                agent_id=safe_agent,
                tool=safe_tool,
                reason_code=REASON_CODE_VALIDATION_ERROR,
                reason=REASON_VALIDATION_FAILED,
                status_code=422,
            )

        return await _run_gate_call(
            functools.partial(gate.evaluate, tool_request),
            status_code=200,
        )

    return service


app = create_app()
