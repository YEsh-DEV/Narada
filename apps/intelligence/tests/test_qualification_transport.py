"""Controlled HTTP server & provider-boundary tests for model qualification."""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import threading
import time
from typing import Any

from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage
from langchain_openai import ChatOpenAI
import httpx
import pytest
from pydantic import SecretStr, ValidationError

from agentlens_intelligence.providers import ProviderConfig
from agentlens_intelligence.qualification import qualify_provider, verify_transport_boundaries


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_controlled_http_ollama_server_full_tool_roundtrip_and_structured_qualification() -> None:
    """Exercises real ChatOllama wire HTTP calls without model_override or httpx.MockTransport."""
    observed_requests: list[dict[str, Any]] = []
    valid_hyp = json.dumps({
        "schema_version": 1,
        "outcome": "HYPOTHESIS",
        "observations": [{"statement": "DB connection refused", "evidence_ids": ["ev-qual-1"], "counter_evidence_ids": []}],
        "hypotheses": [{"statement": "DB host wrong", "evidence_ids": ["ev-qual-1"], "counter_evidence_ids": []}],
        "unknowns": [],
    })
    abstain_rep = json.dumps({
        "schema_version": 1,
        "outcome": "INCONCLUSIVE",
        "observations": [],
        "hypotheses": [],
        "unknowns": ["No telemetry samples available"],
    })

    class _FakeOllamaServerHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/tags":
                payload = json.dumps({"models": [{"name": "qwen2.5:7b-instruct"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            observed_requests.append(body)

            if self.path != "/api/chat":
                self.send_response(404)
                self.end_headers()
                return

            messages = body.get("messages") or []
            has_tool_message = any(m.get("role") == "tool" for m in messages)
            has_tools = bool(body.get("tools"))
            last_content = str(messages[-1].get("content", "")) if messages else ""

            if has_tool_message:
                # Turn 2 of tool round-trip: verify tool output reached provider over HTTP
                assert any("ev-qual-1" in str(m.get("content", "")) for m in messages if m.get("role") == "tool")
                msg_payload: dict[str, Any] = {
                    "role": "assistant",
                    "content": "Observed ev-qual-1 with status CRITICAL.",
                }
            elif has_tools and "probe_incident" in last_content:
                msg_payload = {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_http_1",
                            "function": {"name": "probe_incident", "arguments": {}},
                        }
                    ],
                }
            elif "MUST set outcome='INCONCLUSIVE'" in last_content:
                msg_payload = {"role": "assistant", "content": abstain_rep}
            elif "InvestigationReport" in last_content:
                msg_payload = {"role": "assistant", "content": valid_hyp}
            else:
                msg_payload = {"role": "assistant", "content": "OK"}

            resp = json.dumps({
                "model": "qwen2.5:7b-instruct",
                "created_at": "2026-12-02T00:00:00Z",
                "message": msg_payload,
                "done": True,
                "done_reason": "stop",
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeOllamaServerHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        cfg = ProviderConfig(
            provider="ollama",
            model="qwen2.5:7b-instruct",
            endpoint=f"http://127.0.0.1:{port}",
        )
        # Uses real HTTP sockets with no model_override or transport mock
        report = asyncio.run(qualify_provider(cfg, include_transport_probes=True))
    finally:
        server.shutdown()
        server.server_close()

    assert report.qualified is True
    assert report.mode == "live"
    assert report.fingerprint == cfg.fingerprint()
    assert all(c.passed for c in report.checks), report.checks
    # Confirm multi-turn tool-response round trip sent a real HTTP message with role='tool'
    assert any(
        any(m.get("role") == "tool" and "CRITICAL" in str(m.get("content", "")) for m in (req.get("messages") or []))
        for req in observed_requests
    )
    by_name = {c.name: c for c in report.checks}
    assert by_name["model_invocation"].execution_kind == "provider"
    assert by_name["tool_response_round_trip"].execution_kind == "provider"
    assert by_name["malformed_response_handling"].execution_kind == "controlled_http_fixture"
    assert by_name["bounded_retry_handling"].execution_kind == "controlled_http_fixture"


def test_tool_response_round_trip_fails_if_model_returns_empty_after_tool_message() -> None:
    cfg = ProviderConfig(provider="ollama", model="qwen2.5:7b-instruct", endpoint="http://127.0.0.1:11434")
    tags_transport = httpx.MockTransport(lambda _r: httpx.Response(200, json={"models": [{"name": "qwen2.5:7b-instruct"}]}))
    valid_hyp = json.dumps({
        "schema_version": 1,
        "outcome": "HYPOTHESIS",
        "observations": [{"statement": "DB down", "evidence_ids": ["ev-qual-1"], "counter_evidence_ids": []}],
        "hypotheses": [{"statement": "DB failure", "evidence_ids": ["ev-qual-1"], "counter_evidence_ids": []}],
        "unknowns": [],
    })
    abstain_rep = json.dumps({
        "schema_version": 1,
        "outcome": "INCONCLUSIVE",
        "observations": [],
        "hypotheses": [],
        "unknowns": ["Insufficient"],
    })

    class _EmptyFollowupModel(GenericFakeChatModel):
        def bind_tools(self, tools, **kwargs):
            return self

    model = _EmptyFollowupModel(messages=iter([
        AIMessage(content="OK"),
        AIMessage(content="", tool_calls=[{"name": "probe_incident", "args": {}, "id": "tc_1"}]),
        AIMessage(content="   "),
        AIMessage(content=valid_hyp),
        AIMessage(content=abstain_rep),
    ]))
    rep = asyncio.run(
        qualify_provider(cfg, model_override=model, transport=tags_transport, include_transport_probes=False)
    )
    assert rep.qualified is False
    assert rep.mode == "deterministic_fixture"
    by_name = {c.name: c for c in rep.checks}
    assert by_name["tool_calling"].passed is True
    assert by_name["tool_response_round_trip"].passed is False


def test_connectivity_connection_failure_and_http_error_fail_closed() -> None:
    dead_port = _free_port()
    cfg = ProviderConfig(provider="ollama", model="qwen2.5:7b-instruct", endpoint=f"http://127.0.0.1:{dead_port}")
    rep = asyncio.run(qualify_provider(cfg, include_transport_probes=False))
    assert rep.qualified is False
    assert rep.fingerprint is None
    assert rep.checks[-1].name == "connectivity"
    assert rep.checks[-1].passed is False


def test_transport_boundary_probes_verify_timeout_connection_malformed_and_retries() -> None:
    checks = asyncio.run(verify_transport_boundaries())
    assert {c.name for c in checks} == {
        "malformed_response_handling",
        "timeout_handling",
        "connection_failure_handling",
        "bounded_retry_handling",
    }
    assert all(c.passed and c.execution_kind == "controlled_http_fixture" for c in checks), checks


def test_openai_client_timeout_and_retry_against_controlled_http_server() -> None:
    class _SlowServer(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            _ = self.rfile.read(int(self.headers.get("Content-Length", "0") or "0"))
            time.sleep(0.3)
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowServer)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        client = ChatOpenAI(
            model="gpt-4o-mini",
            api_key=SecretStr("sk-test-timeout-only"),
            base_url=f"http://127.0.0.1:{port}/v1",
            timeout=0.05,
            max_retries=0,
        )
        with pytest.raises(Exception):
            asyncio.run(client.ainvoke("hi"))
    finally:
        server.shutdown()
        server.server_close()


def test_provider_config_egress_and_destination_policy_enforcement() -> None:
    # Hosted OpenAI disabled until egress approved and key provided
    with pytest.raises(ValidationError):
        ProviderConfig(
            provider="openai",
            model="gpt-4o-mini",
            endpoint="https://api.openai.com/v1",
            hosted_egress_approved=False,
            api_key=SecretStr("sk-123456"),
        )
    # Disallowed hosted domain blocked
    with pytest.raises(ValidationError):
        ProviderConfig(
            provider="openai",
            model="gpt-4o-mini",
            endpoint="https://evil.example.com/v1",
            hosted_egress_approved=True,
            api_key=SecretStr("sk-123456"),
        )
    # Public IP blocked for local Ollama
    with pytest.raises(ValidationError):
        ProviderConfig(
            provider="ollama",
            model="qwen2.5:7b-instruct",
            endpoint="http://8.8.8.8:11434",
        )
