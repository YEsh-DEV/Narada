"""Bounded MCP evidence server and Java Evidence Gateway client."""

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import json
import time
from typing import Any, AsyncIterator

import httpx
from mcp import ClientSession
from mcp.server.mcpserver import MCPServer
from mcp.shared.memory import create_client_server_memory_streams

from agentlens_intelligence.reports import Evidence, JobScope, validate_evidence


@dataclass
class ExecutionBudget:
    max_tool_calls: int = 8
    max_evidence_bytes: int = 24_000
    deadline_seconds: float = 20.0
    started_at: float = field(default_factory=time.monotonic)
    calls_made: int = 0
    collected: list[Evidence] = field(default_factory=list)

    def check_remaining(self) -> None:
        if time.monotonic() - self.started_at > self.deadline_seconds:
            raise TimeoutError("Investigation deadline exceeded")
        if self.calls_made >= self.max_tool_calls:
            raise RuntimeError("Tool call budget exhausted")


class EvidenceGatewayClient:
    """Calls Java /internal/v1/evidence/query; Java owns authorization, redaction, and audit."""

    def __init__(
        self,
        gateway_url: str,
        bearer_secret: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._url = gateway_url
        self._secret = bearer_secret
        self._transport = transport

    async def query(
        self,
        scope: JobScope,
        budget: ExecutionBudget,
        tool: str,
        args: dict[str, Any] | None = None,
        caller_classes: list[str] | None = None,
    ) -> Evidence:
        budget.check_remaining()
        budget.calls_made += 1

        payload: dict[str, Any] = {
            "projectId": scope.project_id,
            "jobId": scope.job_id,
            "leaseEpoch": scope.lease_epoch,
            "tool": tool,
            "args": args or {},
        }
        if caller_classes is not None:
            payload["callerClasses"] = caller_classes

        async with httpx.AsyncClient(timeout=5.0, trust_env=False, transport=self._transport) as client:
            resp = await client.post(
                self._url,
                json=payload,
                headers={"Authorization": f"Bearer {self._secret}"},
            )
        if resp.status_code != 200:
            raise PermissionError(f"Evidence gateway denied or failed ({resp.status_code}) for {tool}")

        raw = resp.json()
        ev = Evidence(
            id=str(raw["id"]),
            scope=scope,
            classification=raw["classification"],
            content=str(raw.get("content", ""))[:4096],
            complete=bool(raw.get("complete", True)),
            provenance=str(raw.get("provenance", tool)),
        )
        candidate = [*budget.collected, ev]
        validate_evidence(scope, candidate)
        budget.collected = candidate
        return ev


def build_mcp_server(
    gateway: EvidenceGatewayClient,
    scope: JobScope,
    budget: ExecutionBudget,
) -> MCPServer:
    """Register the 6 read-only AgentLens evidence tools on a real MCPServer instance."""
    mcp = MCPServer("agentlens-evidence")

    async def _call(tool_name: str, args: dict[str, Any] | None = None) -> str:
        ev = await gateway.query(scope, budget, tool_name, args=args)
        return json.dumps(ev.model_dump(mode="json"))

    @mcp.tool()
    async def get_incident() -> str:
        """Fetch scoped incident metadata for this job."""
        return await _call("get_incident")

    @mcp.tool()
    async def get_metric_window(template: str = "error_rate") -> str:
        """Query parameterized Prometheus window ('up', 'error_rate', 'latency_p95')."""
        return await _call("get_metric_window", {"template": template})

    @mcp.tool()
    async def get_log_excerpt(limit: int = 20) -> str:
        """Fetch redacted bounded Loki log excerpt."""
        return await _call("get_log_excerpt", {"limit": max(1, min(limit, 50))})

    @mcp.tool()
    async def get_deployment() -> str:
        """Fetch recorded immutable deployment revision and provenance."""
        return await _call("get_deployment")

    @mcp.tool()
    async def read_revision_file(path: str) -> str:
        """Read a single allowlisted file from the deployed pinned commit SHA."""
        return await _call("read_revision_file", {"path": path})

    @mcp.tool()
    async def get_agent_run() -> str:
        """Fetch bounded metadata-only agent run summary."""
        return await _call("get_agent_run")

    return mcp


@asynccontextmanager
async def open_mcp_client_session(mcp: MCPServer) -> AsyncIterator[ClientSession]:
    """Connect a real MCP ClientSession over in-memory JSON-RPC streams to the MCPServer."""
    async with create_client_server_memory_streams() as ((c_read, c_write), (s_read, s_write)):
        server_task = asyncio.create_task(
            mcp._lowlevel_server.run(
                s_read,
                s_write,
                mcp._lowlevel_server.create_initialization_options(),
            )
        )
        try:
            async with ClientSession(c_read, c_write) as session:
                await session.initialize()
                yield session
        finally:
            server_task.cancel()
            try:
                await server_task
            except BaseException:
                pass
