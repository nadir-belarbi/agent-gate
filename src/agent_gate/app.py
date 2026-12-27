"""FastAPI application factory for agent-gate."""

from __future__ import annotations

from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel

from agent_gate import __version__
from agent_gate.config import Mode, Settings, load_settings


class HealthResponse(BaseModel):
    """Response payload for the service health endpoint."""

    status: Literal["ok"]
    service: str
    version: str
    mode: Mode


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved = settings if settings is not None else load_settings()
    service = FastAPI(
        title="agent-gate",
        description="Policy firewall that sits between an LLM agent and its tools.",
        version=__version__,
    )

    @service.get("/health", response_model=HealthResponse, tags=["system"])
    def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service="agent-gate",
            version=__version__,
            mode=resolved.mode,
        )

    return service


app = create_app()
