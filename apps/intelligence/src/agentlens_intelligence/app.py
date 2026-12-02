"""FastAPI application for the AgentLens G0 deterministic investigation fixture."""

from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agentlens_intelligence.auth import get_settings, require_internal_bearer
from agentlens_intelligence.config import Settings
from agentlens_intelligence.coordinator import CoordinatorRequest, CoordinatorResponse, run_investigation
from agentlens_intelligence.qualification import QualificationReport, qualify_provider
from agentlens_intelligence.schemas import (
    FIXTURE_LABEL,
    InvestigationFixtureRequest,
    InvestigationFixtureResponse,
    build_deterministic_fixture_response,
)


class MaxBodySizeMiddleware:
    """ASGI middleware enforcing an upper bound on HTTP request body size before deserialization."""

    def __init__(self, app: ASGIApp, max_body_bytes: int) -> None:
        self._app = app
        self._max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        raw_length = dict(scope.get("headers", ())).get(b"content-length")
        if raw_length is not None:
            try:
                content_length = int(raw_length.decode("ascii"))
            except ValueError:
                content_length = -1
            if content_length < 0:
                await JSONResponse({"detail": "Invalid Content-Length header"}, status.HTTP_400_BAD_REQUEST)(
                    scope, receive, send
                )
                return
            if content_length > self._max_body_bytes:
                await JSONResponse({"detail": "Request body exceeds size limit"}, status.HTTP_413_CONTENT_TOO_LARGE)(
                    scope, receive, send
                )
                return

        buffered = bytearray()
        disconnected = False
        while True:
            message = await receive()
            msg_type = message["type"]
            if msg_type == "http.disconnect":
                disconnected = True
                break
            if msg_type != "http.request":
                continue
            chunk = message.get("body", b"")
            if len(buffered) + len(chunk) > self._max_body_bytes:
                await JSONResponse({"detail": "Request body exceeds size limit"}, status.HTTP_413_CONTENT_TOO_LARGE)(
                    scope, receive, send
                )
                return
            buffered.extend(chunk)
            if not message.get("more_body", False):
                break

        sent_body = False
        body_bytes = bytes(buffered)

        async def replay_receive() -> Message:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                if disconnected:
                    return {"type": "http.disconnect"}
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return await receive()

        await self._app(scope, replay_receive, send)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create the G0 FastAPI fixture application."""
    resolved = settings if settings is not None else Settings.from_env()

    application = FastAPI(
        title="AgentLens Intelligence G0 Fixture",
        version="0.1.0-g0-fixture",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    application.state.settings = resolved
    application.add_middleware(MaxBodySizeMiddleware, max_body_bytes=resolved.max_body_bytes)

    @application.exception_handler(RequestValidationError)
    async def safe_validation_error_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # Strip 'input' and 'ctx' so rejected values (e.g. unknown secret fields) are never echoed.
        safe_errors = [
            {"loc": list(err.get("loc", ())), "msg": err.get("msg", "Invalid input"), "type": err.get("type", "value_error")}
            for err in exc.errors()
        ]
        return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, content={"detail": safe_errors})

    @application.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "agentlens-intelligence",
            "fixture": True,
            "fixture_label": FIXTURE_LABEL,
        }

    @application.post(
        "/internal/v1/investigations",
        response_model=InvestigationFixtureResponse,
        dependencies=[Depends(require_internal_bearer)],
    )
    async def run_investigation_fixture(
        payload: InvestigationFixtureRequest,
    ) -> InvestigationFixtureResponse:
        return build_deterministic_fixture_response(payload)

    @application.post(
        "/internal/v1/coordinator/investigations",
        response_model=CoordinatorResponse,
        dependencies=[Depends(require_internal_bearer)],
    )
    async def run_live_coordinator(
        payload: CoordinatorRequest,
        cfg: Settings = Depends(get_settings),
    ) -> CoordinatorResponse:
        if not cfg.internal_bearer_secret:
            raise HTTPException(status_code=503, detail="Gateway credential unavailable")
        effective_payload = payload
        if payload.mode != "deterministic" and payload.provider_config is None and cfg.default_provider_config is not None:
            effective_payload = payload.model_copy(update={"provider_config": cfg.default_provider_config})
        return await run_investigation(
            effective_payload,
            gateway_url=cfg.gateway_url,
            gateway_secret=cfg.internal_bearer_secret,
            specialist_url=cfg.specialist_url,
            specialist_secret=cfg.specialist_bearer_secret,
        )

    @application.post(
        "/internal/v1/providers/qualify",
        response_model=QualificationReport,
        dependencies=[Depends(require_internal_bearer)],
    )
    async def run_provider_qualification(
        cfg: Settings = Depends(get_settings),
    ) -> QualificationReport:
        if cfg.default_provider_config is None:
            raise HTTPException(status_code=503, detail="No live LLM provider configured")
        rep = await qualify_provider(cfg.default_provider_config)
        if not rep.qualified:
            raise HTTPException(status_code=503, detail=rep.model_dump(mode="json"))
        return rep

    return application


app = create_app()
