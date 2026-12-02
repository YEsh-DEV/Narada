"""Bounded MCP evidence server and Java Evidence Gateway client."""

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import json
import time
from typing import Any, AsyncIterator

import httpx
from langchain_core.tools import StructuredTool
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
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


@asynccontextmanager
async def open_stdio_mcp_session(params: StdioServerParameters) -> AsyncIterator[ClientSession]:
    """Connect a real MCP ClientSession to an independent subprocess MCP server over stdio pipes."""
    async with stdio_client(params) as (c_read, c_write):
        async with ClientSession(c_read, c_write) as session:
            await session.initialize()
            yield session


def build_langchain_mcp_tools(
    session: ClientSession,
    permitted_classes: list[str],
    budget: ExecutionBudget,
    *,
    scope: JobScope,
    specialist_client: Any | None = None,
    multi_agent: bool = False,
) -> list[StructuredTool]:
    """Expose only policy-permitted read-only MCP evidence tools (and A2A specialist) to Deep Agents."""
    allowed = set(permitted_classes)

    async def _invoke(name: str, args: dict[str, Any] | None = None) -> str:
        budget.check_remaining()
        res = await session.call_tool(name, args or {})
        if getattr(res, "is_error", False):
            return json.dumps({"error": f"Tool {name} denied or unavailable"})
        parts = [getattr(c, "text", str(c)) for c in (getattr(res, "content", None) or [])]
        return "\n".join(parts) if parts else "{}"

    async def get_incident_tool() -> str:
        """Fetch scoped incident metadata for this investigation."""
        return await _invoke("get_incident")

    async def get_metric_window_tool(template: str = "error_rate") -> str:
        """Query allowlisted Prometheus window ('up', 'error_rate', or 'latency_p95')."""
        return await _invoke("get_metric_window", {"template": template})

    async def get_deployment_tool() -> str:
        """Fetch immutable deployment commit SHA and provenance."""
        return await _invoke("get_deployment")

    async def get_agent_run_tool() -> str:
        """Fetch bounded metadata-only agent run summary."""
        return await _invoke("get_agent_run")

    tools: list[StructuredTool] = [
        StructuredTool.from_function(coroutine=get_incident_tool, name="get_incident", description="Fetch scoped incident metadata."),
        StructuredTool.from_function(coroutine=get_metric_window_tool, name="get_metric_window", description="Query Prometheus template: up, error_rate, or latency_p95."),
        StructuredTool.from_function(coroutine=get_deployment_tool, name="get_deployment", description="Fetch deployed commit SHA and provenance."),
        StructuredTool.from_function(coroutine=get_agent_run_tool, name="get_agent_run", description="Fetch agent tool-call run summary."),
    ]

    if "logs" in allowed:
        async def get_log_excerpt_tool(limit: int = 20) -> str:
            """Fetch redacted bounded Loki log excerpt."""
            return await _invoke("get_log_excerpt", {"limit": max(1, min(int(limit), 50))})

        tools.append(StructuredTool.from_function(
            coroutine=get_log_excerpt_tool,
            name="get_log_excerpt",
            description="Fetch bounded redacted Loki logs for this service.",
        ))

    if "source" in allowed:
        async def read_revision_file_tool(path: str) -> str:
            """Read an allowlisted file from the pinned deployed commit SHA."""
            return await _invoke("read_revision_file", {"path": path})

        tools.append(StructuredTool.from_function(
            coroutine=read_revision_file_tool,
            name="read_revision_file",
            description="Read a file at the deployed commit SHA.",
        ))

        if multi_agent and specialist_client is not None:
            async def delegate_revision_specialist_tool(path: str, question: str) -> str:
                """Ask the remote A2A specialist to inspect a pinned revision file."""
                budget.check_remaining()
                budget.calls_made += 1
                await specialist_client.fetch_card()
                task = await specialist_client.ask_revision_file(
                    scope.project_id, scope.job_id, scope.lease_epoch, path, question[:256]
                )
                ev_meta = task.get("evidence")
                if isinstance(ev_meta, dict) and ev_meta.get("evidence_id"):
                    ev = Evidence(
                        id=str(ev_meta["evidence_id"]),
                        scope=scope,
                        classification="source",
                        content=str(ev_meta.get("excerpt", ""))[:4096],
                        complete=bool(ev_meta.get("complete", False)),
                        provenance=str(ev_meta.get("provenance", "a2a:specialist")),
                    )
                    candidate = [*budget.collected, ev]
                    validate_evidence(scope, candidate)
                    budget.collected = candidate
                return json.dumps({
                    "task_id": task.get("id"),
                    "status": task.get("status"),
                    "evidence": ev_meta,
                })

            tools.append(StructuredTool.from_function(
                coroutine=delegate_revision_specialist_tool,
                name="delegate_revision_specialist",
                description="Delegate pinned Git file inspection to the remote A2A specialist.",
            ))

    return tools


if __name__ == "__main__":
    import os
    _scope = JobScope(
        job_id=os.environ.get("MCP_JOB_ID", "stdio-job"),
        project_id=os.environ.get("MCP_PROJECT_ID", "stdio-project"),
        service_id=os.environ.get("MCP_SERVICE_ID", "stdio-service"),
        environment=os.environ.get("MCP_ENV", "staging"),
        lease_epoch=int(os.environ.get("MCP_LEASE_EPOCH", "1")),
    )
    _gw = EvidenceGatewayClient(
        os.environ.get("AGENTLENS_EVIDENCE_GATEWAY_URL", "http://127.0.0.1:8080/internal/v1/evidence/query"),
        os.environ.get("AGENTLENS_INTERNAL_BEARER_SECRET", ""),
    )
    _srv = build_mcp_server(_gw, _scope, ExecutionBudget())
    _srv.run(transport="stdio")
