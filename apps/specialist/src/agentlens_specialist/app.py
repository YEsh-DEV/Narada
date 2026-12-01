"""Independent A2A specialist service with narrower source-only evidence scope."""

from dataclasses import dataclass
import os
import secrets
from typing import Annotated, Any
import uuid

import a2a.types as at
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from google.protobuf.json_format import MessageToDict, ParseDict
import httpx
from pydantic import BaseModel, ConfigDict, Field, StrictInt, ValidationError

_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True, slots=True)
class SpecialistSettings:
    bearer_secret: str | None = None
    gateway_url: str = "http://127.0.0.1:8080/internal/v1/evidence/query"
    gateway_secret: str | None = None

    @classmethod
    def from_env(cls) -> "SpecialistSettings":
        secret = os.environ.get("AGENTLENS_SPECIALIST_BEARER_SECRET", "").strip() or None
        gw_url = os.environ.get("AGENTLENS_EVIDENCE_GATEWAY_URL", "http://127.0.0.1:8080/internal/v1/evidence/query").strip()
        gw_secret = os.environ.get("AGENTLENS_INTERNAL_BEARER_SECRET", "").strip() or None
        return cls(bearer_secret=secret, gateway_url=gw_url, gateway_secret=gw_secret)


class SpecialistTaskInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_id: str = Field(min_length=1, max_length=128)
    job_id: str = Field(min_length=1, max_length=128)
    lease_epoch: StrictInt = Field(ge=1, le=2_147_483_647)
    path: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._/-]+$")
    question: str = Field(min_length=1, max_length=512)


def _require_auth(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    request: Request,
) -> None:
    expected: str | None = request.app.state.settings.bearer_secret
    if expected is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Specialist auth unconfigured")
    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials
        or not secrets.compare_digest(credentials.credentials.encode("utf-8"), expected.encode("utf-8"))
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Bearer"},
        )


def create_specialist_app(
    settings: SpecialistSettings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    resolved = settings if settings is not None else SpecialistSettings.from_env()
    app = FastAPI(title="AgentLens A2A Specialist", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = resolved
    app.state.tasks = {}

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "agentlens-specialist"}

    @app.get("/.well-known/agent.json")
    async def agent_card() -> dict[str, Any]:
        card = at.AgentCard(
            name="agentlens-revision-specialist",
            description="Reads pinned deployment revision files via Evidence Gateway with source-only scope.",
            version="0.1.0",
            default_input_modes=["application/json"],
            default_output_modes=["application/json"],
        )
        return MessageToDict(card)

    @app.post("/a2a/v1/tasks/send", dependencies=[Depends(_require_auth)])
    async def send_task(body: dict[str, Any]) -> dict[str, Any]:
        try:
            a2a_req = ParseDict(body, at.SendMessageRequest())
            parsed_input = SpecialistTaskInput(**(body.get("metadata") or {}))
        except (Exception, ValidationError) as exc:
            raise HTTPException(status_code=422, detail="Invalid A2A SendMessageRequest") from exc
        task_id = str(uuid.uuid4())
        ctx_id = a2a_req.message.context_id or str(uuid.uuid4())

        gw_secret = resolved.gateway_secret
        if not gw_secret:
            raise HTTPException(status_code=503, detail="Gateway credential unconfigured")

        # Specialist enforces narrower grant: callerClasses=["source"] only.
        gateway_payload = {
            "projectId": parsed_input.project_id,
            "jobId": parsed_input.job_id,
            "leaseEpoch": parsed_input.lease_epoch,
            "tool": "read_revision_file",
            "args": {"path": parsed_input.path},
            "callerClasses": ["source"],
        }
        async with httpx.AsyncClient(timeout=5.0, trust_env=False, transport=transport) as client:
            resp = await client.post(
                resolved.gateway_url,
                json=gateway_payload,
                headers={"Authorization": f"Bearer {gw_secret}"},
            )

        if resp.status_code != 200:
            task = at.Task(
                id=task_id,
                context_id=ctx_id,
                status=at.TaskStatus(
                    state=at.TaskState.TASK_STATE_FAILED,
                    message=at.Message(
                        role=at.Role.ROLE_AGENT,
                        parts=[at.Part(text=f"Evidence gateway denied or failed ({resp.status_code})")],
                    ),
                ),
            )
            serialized = MessageToDict(task)
            app.state.tasks[task_id] = serialized
            return serialized

        ev = resp.json()
        excerpt = str(ev.get("content", ""))[:1024]
        artifact_text = (
            f"Pinned revision file '{parsed_input.path}' inspected "
            f"(evidence_id={ev.get('id')}, provenance={ev.get('provenance')})."
        )
        task = at.Task(
            id=task_id,
            context_id=ctx_id,
            status=at.TaskStatus(state=at.TaskState.TASK_STATE_COMPLETED),
            artifacts=[
                at.Artifact(
                    artifact_id=str(uuid.uuid4()),
                    name="revision-evidence",
                    description=artifact_text,
                    parts=[at.Part(text=excerpt)],
                )
            ],
        )
        serialized = MessageToDict(task)
        serialized["evidence"] = {
            "evidence_id": ev.get("id"),
            "provenance": ev.get("provenance"),
            "complete": bool(ev.get("complete", False)),
            "excerpt": excerpt,
        }
        app.state.tasks[task_id] = serialized
        return serialized

    @app.get("/a2a/v1/tasks/{task_id}", dependencies=[Depends(_require_auth)])
    async def get_task(task_id: str) -> dict[str, Any]:
        task = app.state.tasks.get(task_id)
        if task is None:
            raise HTTPException(status_code=404, detail="Task not found")
        return task

    @app.post("/a2a/v1/tasks/{task_id}/cancel", dependencies=[Depends(_require_auth)])
    async def cancel_task(task_id: str) -> dict[str, Any]:
        task = app.state.tasks.get(task_id)
        if task is None:
            raise HTTPException(status_code=404, detail="Task not found")
        task["status"] = {"state": "TASK_STATE_CANCELED"}
        return task

    return app


app = create_specialist_app()
