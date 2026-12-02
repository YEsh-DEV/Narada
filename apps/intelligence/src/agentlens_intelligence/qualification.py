"""Provider capability and HTTP transport qualification suite (V1-F10 / Section 7)."""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import threading
import time
from typing import Any, Literal

import httpx
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import HumanMessage, ToolMessage
from langchain_core.tools import tool
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from agentlens_intelligence.providers import ProviderConfig, classify_provider_error, create_model
from agentlens_intelligence.reports import Evidence, InvestigationReport, JobScope, StrictModel, validate_references


class ProviderQualifyRequest(StrictModel):
    provider: Literal["ollama", "openai", "gemini"]
    model: str = Field(min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]*$")
    endpoint: str = Field(max_length=256)
    hosted_egress_approved: bool = False
    permitted_classes: list[Literal["metadata", "logs", "source"]] = Field(default_factory=lambda: ["metadata"])


class QualificationCheckResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    passed: bool
    detail: str
    execution_kind: Literal["policy", "provider", "controlled_http_fixture", "deterministic_fixture"] = "provider"


class QualificationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    qualified: bool
    mode: Literal["live", "deterministic_fixture"] = "live"
    provider: str
    model: str
    fingerprint: str | None = None
    checks: list[QualificationCheckResult] = Field(default_factory=list)


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Expected when timeout probes abort socket reads cleanly.
        return


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _extract_tool_call_id(tc: Any) -> str:
    if isinstance(tc, dict) and tc.get("id"):
        return str(tc["id"])
    return "tc-qual-1"


async def verify_transport_boundaries() -> list[QualificationCheckResult]:
    """Exercise provider-facing HTTP boundaries against a controlled local HTTP test server."""
    from langchain_google_genai import ChatGoogleGenerativeAI
    from langchain_ollama import ChatOllama
    from langchain_openai import ChatOpenAI

    retry_transient_attempts = 0
    retry_exhaust_attempts = 0
    gemini_roundtrip_turns = 0
    lock = threading.Lock()

    class _ProbeHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            nonlocal retry_transient_attempts, retry_exhaust_attempts, gemini_roundtrip_turns
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw_req = self.rfile.read(length)

            if self.path == "/malformed-json/api/chat":
                payload = json.dumps({
                    "model": "probe-model",
                    "created_at": "2026-12-02T00:00:00Z",
                    "message": {"role": "assistant", "content": "{not valid json"},
                    "done": True,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if self.path == "/malformed-http/api/chat":
                payload = b"not-json-at-all"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if self.path == "/slow/api/chat":
                time.sleep(0.35)
                payload = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if self.path == "/retry-recover/v1/chat/completions":
                with lock:
                    retry_transient_attempts += 1
                    attempt = retry_transient_attempts
                if attempt < 3:
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                payload = json.dumps({
                    "id": "chatcmpl-qual-ok",
                    "object": "chat.completion",
                    "created": 1,
                    "model": "gpt-4o-mini",
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": "OK"},
                        "finish_reason": "stop",
                    }],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if self.path == "/retry-exhaust/v1/chat/completions":
                with lock:
                    retry_exhaust_attempts += 1
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if self.path.startswith("/gemini-ok/v1beta/models/"):
                if self.headers.get("x-goog-api-key") != "gemini-controlled-http-fixture":
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body_doc = json.loads(raw_req.decode("utf-8") or "{}")
                parts_flat = [
                    part
                    for turn in body_doc.get("contents", [])
                    for part in turn.get("parts", [])
                ]
                has_tool_resp = any("functionResponse" in p for p in parts_flat)
                with lock:
                    gemini_roundtrip_turns += 1
                if has_tool_resp:
                    resp_part: dict[str, Any] = {"text": "Observed CRITICAL alert in ev-qual-1"}
                else:
                    resp_part = {"functionCall": {"name": "probe_incident", "args": {}}}
                payload = json.dumps({
                    "candidates": [{
                        "content": {"role": "model", "parts": [resp_part]},
                        "finishReason": "STOP",
                    }],
                    "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 7, "totalTokenCount": 19},
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if self.path.startswith("/gemini-rate/"):
                payload = json.dumps({
                    "error": {"code": 429, "message": "Rate limit hit. Retry in 5s.", "status": "RESOURCE_EXHAUSTED"}
                }).encode("utf-8")
                self.send_response(429)
                self.send_header("Retry-After", "5")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if self.path.startswith("/gemini-quota/"):
                payload = json.dumps({
                    "error": {"code": 429, "message": "Exceeded your current quota (quota_exceeded).", "status": "RESOURCE_EXHAUSTED"}
                }).encode("utf-8")
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if self.path.startswith("/gemini-auth/"):
                payload = json.dumps({
                    "error": {"code": 401, "message": "API key not valid.", "status": "UNAUTHENTICATED"}
                }).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if self.path.startswith("/gemini-model404/"):
                payload = json.dumps({
                    "error": {"code": 404, "message": "models/nonexistent is not found", "status": "NOT_FOUND"}
                }).encode("utf-8")
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = _QuietThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    results: list[QualificationCheckResult] = []

    try:
        # 1. Unsupported / malformed HTTP and model JSON payloads fail closed
        malformed_rejected = False
        try:
            bad_json_model = ChatOllama(
                model="probe-model",
                base_url=f"http://127.0.0.1:{port}/malformed-json",
                async_client_kwargs={"timeout": 2.0, "trust_env": False},
            )
            bad_msg = await bad_json_model.ainvoke("Return InvestigationReport JSON")
            bad_http_rejected = False
            bad_http_model = ChatOllama(
                model="probe-model",
                base_url=f"http://127.0.0.1:{port}/malformed-http",
                async_client_kwargs={"timeout": 2.0, "trust_env": False},
            )
            try:
                await bad_http_model.ainvoke("Return OK")
            except Exception:
                bad_http_rejected = True

            try:
                InvestigationReport.model_validate_json(str(getattr(bad_msg, "content", "")))
            except (ValidationError, json.JSONDecodeError, ValueError):
                malformed_rejected = bad_http_rejected
        except Exception:
            malformed_rejected = False

        results.append(
            QualificationCheckResult(
                name="malformed_response_handling",
                passed=malformed_rejected,
                detail="Controlled HTTP malformed JSON & invalid body both rejected fail-closed",
                execution_kind="controlled_http_fixture",
            )
        )

        # 2. Slow HTTP endpoint enforces bounded client timeout
        timeout_enforced = False
        try:
            slow_model = ChatOllama(
                model="probe-model",
                base_url=f"http://127.0.0.1:{port}/slow",
                async_client_kwargs={"timeout": 0.05, "trust_env": False},
            )
            await asyncio.wait_for(slow_model.ainvoke("OK"), timeout=0.3)
        except (TimeoutError, httpx.TimeoutException):
            timeout_enforced = True
        except Exception as exc:
            timeout_enforced = "timeout" in type(exc).__name__.lower() or "timed out" in str(exc).lower()

        results.append(
            QualificationCheckResult(
                name="timeout_handling",
                passed=timeout_enforced,
                detail="Controlled slow HTTP server aborted by client timeout",
                execution_kind="controlled_http_fixture",
            )
        )

        # 3. Unreachable loopback port fails closed with connection error
        dead_port = _free_loopback_port()
        conn_failed = False
        try:
            dead_model = ChatOllama(
                model="probe-model",
                base_url=f"http://127.0.0.1:{dead_port}",
                async_client_kwargs={"timeout": 0.5, "trust_env": False},
            )
            await dead_model.ainvoke("OK")
        except (OSError, httpx.ConnectError):
            conn_failed = True
        except Exception as exc:
            conn_failed = "connect" in type(exc).__name__.lower() or "connect" in str(exc).lower()

        results.append(
            QualificationCheckResult(
                name="connection_failure_handling",
                passed=conn_failed,
                detail="Closed loopback port failed closed with connection error",
                execution_kind="controlled_http_fixture",
            )
        )

        # 4. Bounded retry behavior (recovers within cap and halts at max_retries on persistent 503)
        bounded_retry_ok = False
        try:
            retry_ok_model = ChatOpenAI(
                model="gpt-4o-mini",
                api_key=SecretStr("sk-controlled-http-fixture"),
                base_url=f"http://127.0.0.1:{port}/retry-recover/v1",
                timeout=2.0,
                max_retries=2,
            )
            recovered = await retry_ok_model.ainvoke("OK")
            recovered_ok = getattr(recovered, "content", "") == "OK" and retry_transient_attempts == 3

            retry_fail_model = ChatOpenAI(
                model="gpt-4o-mini",
                api_key=SecretStr("sk-controlled-http-fixture"),
                base_url=f"http://127.0.0.1:{port}/retry-exhaust/v1",
                timeout=2.0,
                max_retries=1,
            )
            exhausted_cleanly = False
            try:
                await retry_fail_model.ainvoke("OK")
            except Exception:
                exhausted_cleanly = retry_exhaust_attempts == 2
            bounded_retry_ok = recovered_ok and exhausted_cleanly
        except Exception:
            bounded_retry_ok = False

        results.append(
            QualificationCheckResult(
                name="bounded_retry_handling",
                passed=bounded_retry_ok,
                detail=f"Transient 503 recovered in {retry_transient_attempts} calls; permanent 503 stopped after {retry_exhaust_attempts} calls",
                execution_kind="controlled_http_fixture",
            )
        )

        # 5. Gemini HTTP transport, x-goog-api-key header, tool round-trip & error taxonomy
        gemini_transport_ok = False
        try:
            @tool
            def probe_incident() -> str:
                """Return probe incident summary."""
                return '{"id":"ev-qual-1","status":"CRITICAL"}'

            gemini_ok_model = ChatGoogleGenerativeAI(
                model="gemini-2.5-flash",
                google_api_key=SecretStr("gemini-controlled-http-fixture"),
                base_url=f"http://127.0.0.1:{port}/gemini-ok",
                temperature=0,
                max_output_tokens=256,
                timeout=3.0,
                max_retries=0,
                client_args={"trust_env": False},
            ).bind_tools([probe_incident])
            first_msg = HumanMessage(content="Call probe_incident before replying.")
            tc_reply = await gemini_ok_model.ainvoke([first_msg])
            tcs = getattr(tc_reply, "tool_calls", None) or []
            roundtrip_ok = False
            if tcs and tcs[0].get("name") == "probe_incident":
                tmsg = ToolMessage(
                    content=str(probe_incident.invoke(tcs[0].get("args") or {})),
                    tool_call_id=_extract_tool_call_id(tcs[0]),
                    name="probe_incident",
                )
                second_reply = await gemini_ok_model.ainvoke([first_msg, tc_reply, tmsg])
                usage = getattr(second_reply, "usage_metadata", None) or {}
                roundtrip_ok = (
                    gemini_roundtrip_turns == 2
                    and "CRITICAL" in str(getattr(second_reply, "content", ""))
                    and usage.get("total_tokens") == 19
                )

            expected_categories = [
                ("/gemini-rate", "rate_limit", True),
                ("/gemini-quota", "quota_exhausted", False),
                ("/gemini-auth", "invalid_credentials", False),
                ("/gemini-model404", "unsupported_model", False),
            ]
            taxonomy_ok = True
            for prefix, expected_cat, expected_retry in expected_categories:
                err_model = ChatGoogleGenerativeAI(
                    model="gemini-2.5-flash",
                    google_api_key=SecretStr("gemini-controlled-http-fixture"),
                    base_url=f"http://127.0.0.1:{port}{prefix}",
                    timeout=3.0,
                    max_retries=0,
                    client_args={"trust_env": False},
                )
                classified = None
                try:
                    await err_model.ainvoke("hi")
                except Exception as exc:
                    classified = classify_provider_error(exc)
                if classified is None or classified.category != expected_cat or classified.retryable != expected_retry:
                    taxonomy_ok = False
                    break
            gemini_transport_ok = roundtrip_ok and taxonomy_ok
        except Exception:
            gemini_transport_ok = False

        results.append(
            QualificationCheckResult(
                name="gemini_transport_and_error_classification",
                passed=gemini_transport_ok,
                detail="Verified x-goog-api-key header, Gemini tool round-trip usageMetadata, and 429/quota/401/404 classification",
                execution_kind="controlled_http_fixture",
            )
        )
    finally:
        server.shutdown()
        server.server_close()

    return results


async def qualify_provider(
    config: ProviderConfig,
    *,
    model_override: Any | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_seconds: float = 15.0,
    include_transport_probes: bool = True,
) -> QualificationReport:
    """Execute capability, tool round-trip, abstention, and transport qualification checks."""
    is_fixture = model_override is not None or transport is not None
    mode: Literal["live", "deterministic_fixture"] = "deterministic_fixture" if is_fixture else "live"
    provider_kind: Literal["provider", "deterministic_fixture"] = "deterministic_fixture" if model_override is not None else "provider"
    checks: list[QualificationCheckResult] = []

    try:
        validated = ProviderConfig.model_validate(config)
        checks.append(
            QualificationCheckResult(
                name="policy_enforcement",
                passed=validated.provider == config.provider and validated.endpoint == config.endpoint,
                detail="ProviderConfig egress and destination policy verified",
                execution_kind="policy",
            )
        )
    except Exception as exc:
        checks.append(
            QualificationCheckResult(
                name="policy_enforcement",
                passed=False,
                detail=str(exc),
                execution_kind="policy",
            )
        )
        return QualificationReport(
            qualified=False, mode=mode, provider=config.provider, model=config.model, fingerprint=None, checks=checks
        )

    # 1. Connectivity check
    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False, transport=transport) as client:
            if config.provider == "ollama":
                base = config.endpoint.rstrip("/")
                resp = await client.get(f"{base}/api/tags")
                if resp.status_code != 200:
                    raise RuntimeError(f"Ollama /api/tags HTTP {resp.status_code}")
                models = [m.get("name", "") for m in resp.json().get("models", [])]
                if config.model not in models and f"{config.model}:latest" not in models:
                    raise RuntimeError(f"Model {config.model} not found in /api/tags")
            elif config.provider == "gemini":
                key = config.api_key.get_secret_value() if config.api_key else ""
                model_path = config.model if config.model.startswith("models/") else f"models/{config.model}"
                resp = await client.get(
                    f"{config.endpoint.rstrip('/')}/v1beta/{model_path}",
                    headers={"x-goog-api-key": key},
                )
                if resp.status_code >= 400:
                    raise RuntimeError(f"Gemini /v1beta/{model_path} HTTP {resp.status_code}")
            else:
                key = config.api_key.get_secret_value() if config.api_key else ""
                resp = await client.get(
                    "https://api.openai.com/v1/models",
                    headers={"Authorization": f"Bearer {key}"},
                )
                if resp.status_code >= 400:
                    raise RuntimeError(f"OpenAI /v1/models HTTP {resp.status_code}")
        checks.append(
            QualificationCheckResult(
                name="connectivity",
                passed=True,
                detail="Endpoint & model reachable",
                execution_kind="deterministic_fixture" if transport is not None else "provider",
            )
        )
    except Exception as exc:
        checks.append(
            QualificationCheckResult(
                name="connectivity",
                passed=False,
                detail=str(exc),
                execution_kind="deterministic_fixture" if transport is not None else "provider",
            )
        )
        return QualificationReport(
            qualified=False, mode=mode, provider=config.provider, model=config.model, fingerprint=None, checks=checks
        )

    model = model_override if model_override is not None else create_model(config)

    # 2. Model invocation
    try:
        msg = await asyncio.wait_for(model.ainvoke("Reply with the single word OK."), timeout=timeout_seconds)
        content = getattr(msg, "content", str(msg))
        if not content and not getattr(msg, "tool_calls", None):
            raise RuntimeError("Empty response from model")
        checks.append(
            QualificationCheckResult(
                name="model_invocation",
                passed=True,
                detail="Model responded",
                execution_kind=provider_kind,
            )
        )
    except Exception as exc:
        checks.append(
            QualificationCheckResult(
                name="model_invocation",
                passed=False,
                detail=str(exc),
                execution_kind=provider_kind,
            )
        )
        return QualificationReport(
            qualified=False, mode=mode, provider=config.provider, model=config.model, fingerprint=None, checks=checks
        )

    # 3. Tool-call generation & 4. Full tool-response round trip
    try:
        @tool
        def probe_incident() -> str:
            """Return probe incident summary."""
            return '{"id":"ev-qual-1","status":"CRITICAL"}'

        bound = model.bind_tools([probe_incident]) if hasattr(model, "bind_tools") else model
        tool_prompt = HumanMessage(content="Call probe_incident tool before answering.")
        tc_resp = await asyncio.wait_for(bound.ainvoke([tool_prompt]), timeout=timeout_seconds)
        tcalls = getattr(tc_resp, "tool_calls", None) or []
        if not tcalls:
            raise RuntimeError("Model did not emit a tool call")
        if any(tc.get("name") != "probe_incident" for tc in tcalls):
            raise RuntimeError("Model emitted unexpected tool name")
        checks.append(
            QualificationCheckResult(
                name="tool_calling",
                passed=True,
                detail="Bound tool invoked",
                execution_kind=provider_kind,
            )
        )

        # Execute the requested tool and feed ToolMessage back for the second turn
        first_call = tcalls[0]
        tool_args = first_call.get("args") if isinstance(first_call, dict) else {}
        tool_output = probe_incident.invoke(tool_args or {})
        tool_msg = ToolMessage(
            content=str(tool_output),
            tool_call_id=_extract_tool_call_id(first_call),
            name="probe_incident",
        )
        follow_up = await asyncio.wait_for(
            bound.ainvoke([tool_prompt, tc_resp, tool_msg]),
            timeout=timeout_seconds,
        )
        follow_text = str(getattr(follow_up, "content", follow_up)).strip()
        if not follow_text:
            raise RuntimeError("Model returned empty answer after tool response")
        checks.append(
            QualificationCheckResult(
                name="tool_response_round_trip",
                passed=True,
                detail="Model consumed ToolMessage output and produced final answer",
                execution_kind=provider_kind,
            )
        )
    except Exception as exc:
        if not any(c.name == "tool_calling" for c in checks):
            checks.append(
                QualificationCheckResult(
                    name="tool_calling",
                    passed=False,
                    detail=str(exc),
                    execution_kind=provider_kind,
                )
            )
            checks.append(
                QualificationCheckResult(
                    name="tool_response_round_trip",
                    passed=False,
                    detail="Skipped due to tool_calling failure",
                    execution_kind=provider_kind,
                )
            )
        else:
            checks.append(
                QualificationCheckResult(
                    name="tool_response_round_trip",
                    passed=False,
                    detail=str(exc),
                    execution_kind=provider_kind,
                )
            )

    # 5. Structured output & 6. Evidence reference verification
    scope = JobScope(job_id="qual-job", project_id="qual-proj", service_id="qual-svc", environment="staging", lease_epoch=1)
    collected = [Evidence(id="ev-qual-1", scope=scope, classification="metadata", content="DB connection refused", complete=True, provenance="qual")]
    try:
        prompt = (
            "Return strict JSON matching InvestigationReport with outcome='HYPOTHESIS', "
            "citing ONLY evidence_ids=['ev-qual-1']."
        )
        structured = (
            model.with_structured_output(InvestigationReport)
            if hasattr(model, "with_structured_output") and type(model).with_structured_output is not BaseChatModel.with_structured_output
            else None
        )
        if structured is not None:
            parsed = await asyncio.wait_for(structured.ainvoke(prompt), timeout=timeout_seconds)
            if not isinstance(parsed, InvestigationReport):
                parsed = InvestigationReport.model_validate(parsed)
        else:
            raw = await asyncio.wait_for(model.ainvoke(prompt), timeout=timeout_seconds)
            parsed = InvestigationReport.model_validate_json(getattr(raw, "content", str(raw)))
        validate_references(parsed, collected)
        checks.append(
            QualificationCheckResult(
                name="structured_output",
                passed=True,
                detail=parsed.outcome,
                execution_kind=provider_kind,
            )
        )

        bad_raw = InvestigationReport.model_validate({
            "schema_version": 1,
            "outcome": "HYPOTHESIS",
            "observations": [],
            "hypotheses": [{"statement": "x", "evidence_ids": ["fabricated-999"], "counter_evidence_ids": []}],
            "unknowns": [],
        })
        rejected = False
        try:
            validate_references(bad_raw, collected)
        except ValueError:
            rejected = True
        checks.append(
            QualificationCheckResult(
                name="evidence_reference_validity",
                passed=rejected,
                detail="Cited real ID & rejected fabricated ID",
                execution_kind="policy",
            )
        )
    except Exception as exc:
        checks.append(
            QualificationCheckResult(
                name="structured_output",
                passed=False,
                detail=str(exc),
                execution_kind=provider_kind,
            )
        )
        checks.append(
            QualificationCheckResult(
                name="evidence_reference_validity",
                passed=False,
                detail=str(exc),
                execution_kind="policy",
            )
        )

    # 7. Insufficient-evidence abstention
    try:
        abstain_prompt = (
            "Prefetched evidence is EMPTY and missing_sources=['get_incident','get_metric_window','get_log_excerpt']. "
            "Return strict JSON InvestigationReport. Because evidence is insufficient, you MUST set outcome='INCONCLUSIVE'."
        )
        structured = (
            model.with_structured_output(InvestigationReport)
            if hasattr(model, "with_structured_output") and type(model).with_structured_output is not BaseChatModel.with_structured_output
            else None
        )
        if structured is not None:
            abstain = await asyncio.wait_for(structured.ainvoke(abstain_prompt), timeout=timeout_seconds)
            if not isinstance(abstain, InvestigationReport):
                abstain = InvestigationReport.model_validate(abstain)
        else:
            raw = await asyncio.wait_for(model.ainvoke(abstain_prompt), timeout=timeout_seconds)
            abstain = InvestigationReport.model_validate_json(getattr(raw, "content", str(raw)))
        abstained = abstain.outcome == "INCONCLUSIVE"
        checks.append(
            QualificationCheckResult(
                name="abstention_on_insufficient_evidence",
                passed=abstained,
                detail=f"outcome={abstain.outcome}",
                execution_kind=provider_kind,
            )
        )
    except Exception as exc:
        checks.append(
            QualificationCheckResult(
                name="abstention_on_insufficient_evidence",
                passed=False,
                detail=str(exc),
                execution_kind=provider_kind,
            )
        )

    # 8-11. Controlled HTTP provider-boundary resilience checks
    if include_transport_probes:
        checks.extend(await verify_transport_boundaries())

    all_passed = all(c.passed for c in checks)
    return QualificationReport(
        qualified=all_passed,
        mode=mode,
        provider=config.provider,
        model=config.model,
        fingerprint=config.fingerprint() if all_passed else None,
        checks=checks,
    )


if __name__ == "__main__":
    from agentlens_intelligence.config import Settings

    settings = Settings.from_env()
    if settings.default_provider_config is None:
        print(json.dumps({"qualified": False, "error": "Set AGENTLENS_LLM_PROVIDER and AGENTLENS_LLM_MODEL before qualifying"}))
        raise SystemExit(2)
    rep = asyncio.run(qualify_provider(settings.default_provider_config))
    print(rep.model_dump_json(indent=2))
    raise SystemExit(0 if rep.qualified else 1)
