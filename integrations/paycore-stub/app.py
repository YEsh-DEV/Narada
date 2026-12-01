"""Synthetic PayCore settlement service stub for deterministic local/Compose demos."""

from dataclasses import dataclass
import os
import time

from fastapi import FastAPI, Response
from fastapi.responses import JSONResponse


@dataclass
class DemoState:
    fail_mode: bool = os.environ.get("PAYCORE_FAIL_MODE", "false").lower() == "true"
    requests_total: int = 0
    errors_total: int = 0


def create_paycore_stub() -> FastAPI:
    app = FastAPI(title="PayCore Synthetic Demo Stub", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)
    state = DemoState()

    @app.get("/healthz")
    async def healthz() -> Response:
        if state.fail_mode:
            return JSONResponse(status_code=503, content={"status": "DOWN", "reason": "database connection refused"})
        return JSONResponse(status_code=200, content={"status": "UP", "service": "paycore-settlement"})

    @app.post("/settle")
    async def settle() -> Response:
        state.requests_total += 1
        if state.fail_mode:
            state.errors_total += 1
            return JSONResponse(status_code=500, content={"error": "synthetic db host unreachable"})
        return JSONResponse(status_code=200, content={"status": "SETTLED", "synthetic": True})

    @app.post("/admin/toggle-fault")
    async def toggle_fault(fail: bool = True) -> dict[str, bool]:
        state.fail_mode = fail
        return {"fail_mode": state.fail_mode}

    @app.get("/metrics")
    async def metrics() -> Response:
        up = 0 if state.fail_mode else 1
        body = (
            f'up{{service="paycore-settlement"}} {up}\n'
            f'http_server_requests_seconds_count{{service="paycore-settlement",status="500"}} {state.errors_total}\n'
            f'http_server_requests_seconds_count{{service="paycore-settlement",status="200"}} {state.requests_total - state.errors_total}\n'
            f"# generated_at {int(time.time())}\n"
        )
        return Response(content=body, media_type="text/plain; version=0.0.4")

    return app


app = create_paycore_stub()
