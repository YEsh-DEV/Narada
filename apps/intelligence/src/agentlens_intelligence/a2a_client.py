"""Real A2A protocol client for delegating pinned revision questions to the remote specialist."""

from typing import Any
import uuid

import a2a.types as at
from google.protobuf.json_format import MessageToDict, ParseDict
import httpx


class A2aSpecialistClient:
    """Discovers AgentCard and sends bounded A2A SendMessageRequest tasks over HTTP."""

    def __init__(
        self,
        base_url: str,
        bearer_secret: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._secret = bearer_secret
        self._transport = transport

    async def fetch_card(self) -> at.AgentCard:
        async with httpx.AsyncClient(timeout=4.0, trust_env=False, transport=self._transport) as client:
            resp = await client.get(f"{self._base_url}/.well-known/agent.json")
            resp.raise_for_status()
            return ParseDict(resp.json(), at.AgentCard())

    async def ask_revision_file(
        self,
        project_id: str,
        job_id: str,
        lease_epoch: int,
        path: str,
        question: str,
    ) -> dict[str, Any]:
        req = at.SendMessageRequest(
            message=at.Message(
                message_id=str(uuid.uuid4()),
                role=at.Role.ROLE_USER,
                parts=[at.Part(text=question[:512])],
            ),
        )
        body = MessageToDict(req)
        body["metadata"] = {
            "project_id": project_id,
            "job_id": job_id,
            "lease_epoch": lease_epoch,
            "path": path,
            "question": question[:512],
        }
        async with httpx.AsyncClient(timeout=6.0, trust_env=False, transport=self._transport) as client:
            resp = await client.post(
                f"{self._base_url}/a2a/v1/tasks/send",
                json=body,
                headers={"Authorization": f"Bearer {self._secret}"},
            )
            resp.raise_for_status()
            data = resp.json()
            # Validate returned protobuf Task fields cleanly (ignoring extension 'evidence' payload)
            task_copy = {k: v for k, v in data.items() if k != "evidence"}
            ParseDict(task_copy, at.Task())
            return data

    async def get_task(self, task_id: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=4.0, trust_env=False, transport=self._transport) as client:
            resp = await client.get(
                f"{self._base_url}/a2a/v1/tasks/{task_id}",
                headers={"Authorization": f"Bearer {self._secret}"},
            )
            resp.raise_for_status()
            data = resp.json()
            task_copy = {k: v for k, v in data.items() if k != "evidence"}
            ParseDict(task_copy, at.Task())
            return data

    async def cancel_task(self, task_id: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=4.0, trust_env=False, transport=self._transport) as client:
            resp = await client.post(
                f"{self._base_url}/a2a/v1/tasks/{task_id}/cancel",
                headers={"Authorization": f"Bearer {self._secret}"},
            )
            resp.raise_for_status()
            data = resp.json()
            task_copy = {k: v for k, v in data.items() if k != "evidence"}
            ParseDict(task_copy, at.Task())
            return data
