"""Bounded A2A 1.0 HTTP+JSON source specialist; Java owns every task grant."""

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
import hashlib
import json
import os
import time
from typing import Any

import a2a.types as at
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from google.protobuf.json_format import MessageToDict, ParseDict, ParseError
import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError


@dataclass(frozen=True, slots=True)
class SpecialistSettings:
    gateway_url: str = "http://127.0.0.1:8080/internal/v1/specialist-evidence/query"
    public_url: str = "http://specialist:8001"
    max_active: int = 8
    max_retained: int = 128
    retention_seconds: float = 120.0
    deadline_seconds: float = 8.0
    max_body_bytes: int = 16384

    @classmethod
    def from_env(cls) -> "SpecialistSettings":
        return cls(gateway_url=os.environ.get("AGENTLENS_SPECIALIST_GATEWAY_URL", cls().gateway_url),
                   public_url=os.environ.get("AGENTLENS_SPECIALIST_PUBLIC_URL", cls().public_url))


class TaskInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    project_id: str = Field(min_length=1, max_length=128)
    job_id: str = Field(min_length=1, max_length=128)
    lease_epoch: int = Field(ge=1)
    path: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._/-]+$")
    question: str = Field(min_length=1, max_length=512)


@dataclass
class TaskEntry:
    task: at.Task
    owner: str
    created: float
    finished: float | None = None
    execution: asyncio.Task | None = None


def protocol_error(code: int, reason: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=code, content={"error": {"code": code, "message": message,
        "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason, "domain": "a2a-protocol.org"}]}})


def create_specialist_app(settings: SpecialistSettings | None = None,
                          transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    config = settings or SpecialistSettings.from_env()
    if min(config.max_active, config.max_retained, config.retention_seconds, config.deadline_seconds, config.max_body_bytes) <= 0:
        raise ValueError("Specialist limits must be positive")
    tasks: dict[str, TaskEntry] = {}

    def cleanup() -> None:
        now = time.monotonic()
        terminal = sorted(((key, entry) for key, entry in tasks.items() if entry.finished is not None),
                          key=lambda pair: pair[1].finished)
        for index, (key, entry) in enumerate(terminal):
            if now - entry.finished >= config.retention_seconds or index < len(terminal) - config.max_retained:
                del tasks[key]

    @asynccontextmanager
    async def lifespan(_app):
        async def reaper():
            while True:
                await asyncio.sleep(min(10.0, config.retention_seconds))
                cleanup()
        task = asyncio.create_task(reaper())
        yield
        task.cancel()
        running = [e.execution for e in tasks.values() if e.execution and not e.execution.done()]
        for execution in running:
            execution.cancel()
        await asyncio.gather(task, *running, return_exceptions=True)

    app = FastAPI(title="AgentLens A2A Specialist", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    @app.middleware("http")
    async def bounded_body(request: Request, call_next):
        # Count streamed bytes before JSON/protobuf deserialization, including chunked bodies.
        content = bytearray()
        async for chunk in request.stream():
            content.extend(chunk)
            if len(content) > config.max_body_bytes:
                return protocol_error(413, "INVALID_REQUEST", "Request too large")
        request._body = bytes(content)
        return await call_next(request)

    async def gateway_post(url: str, token: str, body: dict) -> dict:
        async with httpx.AsyncClient(timeout=5, trust_env=False, transport=transport) as client:
            async with client.stream("POST", url, headers={"Authorization": f"Bearer {token}"}, json=body) as response:
                if response.status_code != 200:
                    raise HTTPException(403, "Task grant denied")
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw.extend(chunk)
                    if len(raw) > 32768:
                        raise HTTPException(502, "Gateway result too large")
                return json.loads(raw)

    async def authorize(request: Request, task_id: str) -> tuple[str, str]:
        header = request.headers.get("authorization", "")
        if not header.startswith("Bearer ") or not 1 <= len(header[7:]) <= 512:
            raise HTTPException(401, "Task credential required")
        token = header[7:]
        validate_url = config.gateway_url.rsplit("/internal/v1/", 1)[0] + "/internal/v1/specialist-grants/validate"
        await gateway_post(validate_url, token, {"taskId": task_id})
        return token, hashlib.sha256(token.encode()).hexdigest()

    def owned(task_id: str, owner: str) -> TaskEntry:
        cleanup()
        entry = tasks.get(task_id)
        if entry is None or entry.owner != owner:
            raise HTTPException(404, "Task not found")
        return entry

    async def execute(entry: TaskEntry, data: TaskInput, token: str):
        try:
            async with asyncio.timeout(config.deadline_seconds):
                ev = await gateway_post(config.gateway_url, token, {
                    "projectId": data.project_id, "jobId": data.job_id, "leaseEpoch": data.lease_epoch,
                    "taskId": data.task_id, "tool": "read_revision_file", "args": {"path": data.path}})
                metadata = {"evidence_id": ev["id"], "provenance": ev.get("provenance", ""),
                            "complete": bool(ev.get("complete", False)), "excerpt": str(ev.get("content", ""))[:4096]}
                entry.task.artifacts.append(at.Artifact(artifact_id=data.task_id, name="revision-evidence",
                    parts=[at.Part(text=metadata["excerpt"])], metadata={"evidence": metadata}))
                entry.task.status.state = at.TaskState.TASK_STATE_COMPLETED
        except asyncio.CancelledError:
            entry.task.status.state = at.TaskState.TASK_STATE_CANCELED
        except Exception:
            # Never return provider bodies or credentials in protocol errors.
            entry.task.status.state = at.TaskState.TASK_STATE_FAILED
        finally:
            entry.finished = time.monotonic()
            cleanup()

    @app.get("/healthz")
    async def healthz():
        return {"status": "ok", "service": "agentlens-specialist"}

    @app.get("/.well-known/agent-card.json")
    async def card():
        return MessageToDict(at.AgentCard(name="agentlens-revision-specialist", version="0.1.0",
            description="Task-granted pinned source evidence. State is ephemeral across restarts.",
            supported_interfaces=[at.AgentInterface(url=config.public_url, protocol_binding="HTTP+JSON", protocol_version="1.0")],
            capabilities=at.AgentCapabilities(), default_input_modes=["application/json"], default_output_modes=["application/json"],
            skills=[at.AgentSkill(id="revision", name="Pinned revision", description="Read assigned source evidence", tags=["source"])],
            security_schemes={"taskGrant": at.SecurityScheme(http_auth_security_scheme=at.HTTPAuthSecurityScheme(scheme="bearer"))},
            security_requirements=[at.SecurityRequirement(schemes={"taskGrant": at.StringList()})]))

    @app.post("/message:send")
    async def send(request: Request):
        try:
            body = await request.json()
            message = ParseDict(body, at.SendMessageRequest())
            data = TaskInput.model_validate(body.get("metadata", {}))
            if message.message.role != at.Role.ROLE_USER or message.tenant:
                raise ValueError("Unsupported message")
        except (ValueError, ParseError, ValidationError):
            return protocol_error(400, "INVALID_PARAMS", "Invalid scoped task request")
        token, owner = await authorize(request, data.task_id)
        cleanup()
        existing = tasks.get(data.task_id)
        if existing:
            entry = owned(data.task_id, owner)
            return MessageToDict(at.SendMessageResponse(task=entry.task))
        if sum(entry.finished is None for entry in tasks.values()) >= config.max_active:
            return protocol_error(429, "RESOURCE_EXHAUSTED", "Specialist capacity exhausted")
        entry = TaskEntry(at.Task(id=data.task_id, context_id=message.message.context_id or data.job_id,
                          status=at.TaskStatus(state=at.TaskState.TASK_STATE_WORKING)), owner, time.monotonic())
        tasks[data.task_id] = entry
        entry.execution = asyncio.create_task(execute(entry, data, token))
        if not message.configuration.return_immediately:
            await asyncio.shield(entry.execution)
        return MessageToDict(at.SendMessageResponse(task=entry.task))

    @app.get("/tasks/{task_id}")
    async def get_task(task_id: str, request: Request):
        _, owner = await authorize(request, task_id)
        return MessageToDict(owned(task_id, owner).task)

    @app.post("/tasks/{task_id}:cancel")
    async def cancel(task_id: str, request: Request):
        _, owner = await authorize(request, task_id)
        entry = owned(task_id, owner)
        if entry.finished is not None:
            return protocol_error(409, "TASK_NOT_CANCELABLE", "Task is already terminal")
        entry.execution.cancel()
        await entry.execution
        return MessageToDict(entry.task)

    return app


app = create_specialist_app()
