"""Synthetic PayCore settlement service stub emitting Prometheus metrics and structured Loki logs."""

from dataclasses import dataclass, field
import json
import os
import time
import urllib.request

from fastapi import FastAPI, Response
from fastapi.responses import JSONResponse

BUCKETS = [0.05, 0.2, 0.5, 1.0]


@dataclass
class DemoState:
    fail_mode: bool = os.environ.get("PAYCORE_FAIL_MODE", "false").lower() == "true"
    loki_url: str = os.environ.get("LOKI_URL", "").strip().rstrip("/")
    requests_total: int = 0
    errors_total: int = 0
    bucket_counts: dict[float, int] = field(default_factory=lambda: {b: 0 for b in BUCKETS})


def _push_loki(loki_url: str, level: str, message: str) -> None:
    if not loki_url:
        return
    ts_ns = str(time.time_ns())
    payload = json.dumps({
        "streams": [
            {
                "stream": {"service": "paycore-settlement", "level": level, "env": "staging"},
                "values": [[ts_ns, message]],
            }
        ]
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{loki_url}/loki/api/v1/push",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=1.0):
            pass
    except Exception:
        pass


def create_paycore_stub() -> FastAPI:
    app = FastAPI(title="PayCore Synthetic Demo Stub", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)
    state = DemoState()

    @app.get("/healthz")
    async def healthz() -> Response:
        if state.fail_mode:
            _push_loki(state.loki_url, "error", "ERROR healthcheck failed: database connection refused on db_host=wrong-db-host")
            return JSONResponse(status_code=503, content={"status": "DOWN", "reason": "database connection refused"})
        return JSONResponse(status_code=200, content={"status": "UP", "service": "paycore-settlement"})

    @app.post("/settle")
    async def settle() -> Response:
        started = time.monotonic()
        state.requests_total += 1
        if state.fail_mode:
            state.errors_total += 1
            elapsed = time.monotonic() - started + 0.6
            for b in BUCKETS:
                if elapsed <= b:
                    state.bucket_counts[b] += 1
            _push_loki(state.loki_url, "error", "ERROR settlement failed HTTP 500: Connection refused to wrong-db-host:5432")
            return JSONResponse(status_code=500, content={"error": "synthetic db host unreachable"})
        elapsed = time.monotonic() - started + 0.02
        for b in BUCKETS:
            if elapsed <= b:
                state.bucket_counts[b] += 1
        _push_loki(state.loki_url, "info", "INFO settlement completed successfully synthetic=true")
        return JSONResponse(status_code=200, content={"status": "SETTLED", "synthetic": True})

    @app.post("/admin/toggle-fault")
    async def toggle_fault(fail: bool = True) -> dict[str, bool]:
        state.fail_mode = fail
        _push_loki(state.loki_url, "warn", f"WARN paycore fault mode set to fail={state.fail_mode}")
        return {"fail_mode": state.fail_mode}

    @app.get("/metrics")
    async def metrics() -> Response:
        up = 0 if state.fail_mode else 1
        lines = [
            f'up{{service="paycore-settlement"}} {up}',
            f'http_server_requests_seconds_count{{service="paycore-settlement",status="500"}} {state.errors_total}',
            f'http_server_requests_seconds_count{{service="paycore-settlement",status="200"}} {state.requests_total - state.errors_total}',
        ]
        for b in BUCKETS:
            lines.append(f'http_server_requests_seconds_bucket{{service="paycore-settlement",le="{b}"}} {state.bucket_counts[b]}')
        lines.append(f'http_server_requests_seconds_bucket{{service="paycore-settlement",le="+Inf"}} {state.requests_total}')
        lines.append(f"# generated_at {int(time.time())}")
        return Response(content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")

    return app


app = create_paycore_stub()
