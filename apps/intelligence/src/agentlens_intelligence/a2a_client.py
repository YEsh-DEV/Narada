"""Official A2A SDK HTTP+JSON transport with Java-issued per-task credentials."""

from typing import Any
import uuid

import a2a.types as at
from a2a.client import A2ACardResolver
from a2a.client.transports.rest import RestTransport
from google.protobuf.json_format import MessageToDict
import httpx


class A2aSpecialistClient:
    def __init__(self, base_url: str, gateway_url: str, gateway_secret: str,
                 transport: httpx.AsyncBaseTransport | None = None,
                 gateway_transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._base_url = base_url.rstrip("/")
        self._grant_url = gateway_url.rsplit("/internal/v1/", 1)[0] + "/internal/v1/specialist-grants"
        self._secret = gateway_secret
        self._transport = transport
        self._gateway_transport = gateway_transport
        self._task_tokens: dict[str, str] = {}

    async def fetch_card(self) -> at.AgentCard:
        async with httpx.AsyncClient(timeout=4, trust_env=False, transport=self._transport) as client:
            card = await A2ACardResolver(client, self._base_url).get_agent_card()
            if not any(i.protocol_binding == "HTTP+JSON" and i.protocol_version == "1.0" for i in card.supported_interfaces):
                raise ValueError("Specialist must advertise A2A 1.0 HTTP+JSON")
            return card

    @staticmethod
    def _result(task: at.Task) -> dict[str, Any]:
        result = MessageToDict(task)
        for artifact in result.get("artifacts", []):
            evidence = artifact.get("metadata", {}).get("evidence")
            if evidence:
                result["evidence"] = evidence
                break
        return result

    async def ask_revision_file(self, project_id: str, job_id: str, lease_epoch: int,
                                path: str, question: str) -> dict[str, Any]:
        if len(self._task_tokens) >= 12:
            raise RuntimeError("Delegation limit reached")
        task_id = str(uuid.uuid4())
        async with httpx.AsyncClient(timeout=5, trust_env=False, transport=self._gateway_transport) as gateway:
            response = await gateway.post(self._grant_url, headers={"Authorization": f"Bearer {self._secret}"},
                json={"projectId": project_id, "jobId": job_id, "leaseEpoch": lease_epoch, "taskId": task_id, "path": path})
            response.raise_for_status()
            token = response.json()["token"]
        self._task_tokens[task_id] = token
        request = at.SendMessageRequest(message=at.Message(message_id=str(uuid.uuid4()), role=at.Role.ROLE_USER,
                    parts=[at.Part(text=question[:512])]),
                    metadata={"task_id": task_id, "project_id": project_id, "job_id": job_id,
                              "lease_epoch": lease_epoch, "path": path, "question": question[:512]})
        async with httpx.AsyncClient(timeout=12, trust_env=False, transport=self._transport,
                                     headers={"Authorization": f"Bearer {token}"}) as client:
            transport = RestTransport(client, at.AgentCard(), self._base_url)
            result = await transport.send_message(request)
            if not result.HasField("task") or result.task.id != task_id:
                raise ValueError("Specialist returned an unrelated task")
            return self._result(result.task)

    async def get_task(self, task_id: str) -> dict[str, Any]:
        return await self._task_operation(task_id, False)

    async def cancel_task(self, task_id: str) -> dict[str, Any]:
        return await self._task_operation(task_id, True)

    async def _task_operation(self, task_id: str, cancel: bool) -> dict[str, Any]:
        token = self._task_tokens[task_id]
        async with httpx.AsyncClient(timeout=6, trust_env=False, transport=self._transport,
                                     headers={"Authorization": f"Bearer {token}"}) as client:
            transport = RestTransport(client, at.AgentCard(), self._base_url)
            result = await transport.cancel_task(at.CancelTaskRequest(id=task_id)) if cancel else await transport.get_task(at.GetTaskRequest(id=task_id))
            return self._result(result)
