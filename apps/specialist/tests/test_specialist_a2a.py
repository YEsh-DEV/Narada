"""Official SDK interoperability and bounded specialist lifecycle tests."""

import asyncio
import json
import uuid

import a2a.types as at
from a2a.client import A2ACardResolver
from a2a.client.transports.rest import RestTransport
import httpx
import pytest

from agentlens_specialist.app import SpecialistSettings, create_specialist_app


def request(task_id, immediate=False):
    return at.SendMessageRequest(message=at.Message(message_id=str(uuid.uuid4()), role=at.Role.ROLE_USER,
        parts=[at.Part(text="Inspect source")]), configuration=at.SendMessageConfiguration(return_immediately=immediate),
        metadata={"task_id": task_id, "project_id": "p", "job_id": "j", "lease_epoch": 1, "path": "config.yaml", "question": "Inspect source"})


def test_official_sdk_discovery_send_get_and_terminal_cancel():
    calls = []
    def gateway(req):
        calls.append(req)
        if req.url.path.endswith('/validate'):
            return httpx.Response(200, json={})
        return httpx.Response(200, json={"id": "ev-1", "content": "db_host: bad", "complete": True, "provenance": "git:sha:config.yaml"})
    app = create_specialist_app(transport=httpx.MockTransport(gateway))
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://specialist", headers={"Authorization": "Bearer grant"}) as client:
            card = await A2ACardResolver(client, "http://specialist").get_agent_card()
            assert card.supported_interfaces[0].protocol_version == "1.0"
            sdk = RestTransport(client, card, "http://specialist")
            tid = str(uuid.uuid4())
            result = await sdk.send_message(request(tid))
            assert result.task.status.state == at.TaskState.TASK_STATE_COMPLETED
            assert result.task.artifacts[0].metadata['evidence']['evidence_id'] == 'ev-1'
            assert (await sdk.get_task(at.GetTaskRequest(id=tid))).id == tid
            with pytest.raises(Exception):
                await sdk.cancel_task(at.CancelTaskRequest(id=tid))
            assert (await sdk.get_task(at.GetTaskRequest(id=tid))).status.state == at.TaskState.TASK_STATE_COMPLETED
            assert (await sdk.send_message(request(tid))).task.id == tid
            # A different valid grant cannot read or cancel this task.
            client.headers['Authorization'] = 'Bearer other-grant'
            assert (await client.get(f'/tasks/{tid}')).status_code == 404
            assert (await client.post(f'/tasks/{tid}:cancel')).status_code == 404
        evidence = [c for c in calls if c.url.path.endswith('/query')]
        assert len(evidence) == 1
        assert evidence[0].headers['Authorization'] == 'Bearer grant'
        assert 'callerClasses' not in json.loads(evidence[0].content)
    asyncio.run(run())


def test_capacity_cancellation_ttl_and_body_limit():
    async def gateway(req):
        if req.url.path.endswith('/validate'):
            return httpx.Response(200, json={})
        await asyncio.sleep(10)
        return httpx.Response(200, json={})
    app = create_specialist_app(SpecialistSettings(max_active=1, max_retained=1, retention_seconds=.02), httpx.MockTransport(gateway))
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://specialist', headers={'Authorization':'Bearer grant'}) as client:
            sdk = RestTransport(client, at.AgentCard(), 'http://specialist')
            tid = str(uuid.uuid4())
            assert (await sdk.send_message(request(tid, True))).task.status.state == at.TaskState.TASK_STATE_WORKING
            with pytest.raises(Exception):
                await sdk.send_message(request(str(uuid.uuid4()), True))
            results = await asyncio.gather(client.post(f'/tasks/{tid}:cancel'), client.post(f'/tasks/{tid}:cancel'))
            assert all(r.status_code in (200, 409) for r in results)
            assert (await sdk.get_task(at.GetTaskRequest(id=tid))).status.state == at.TaskState.TASK_STATE_CANCELED
            await asyncio.sleep(.03)
            assert (await client.get(f'/tasks/{tid}')).status_code == 404
            assert (await client.post('/message:send', content=b'x'*16385)).status_code == 413
            client.headers.clear()
            assert (await client.get(f'/tasks/{tid}')).status_code == 401
    asyncio.run(run())


def test_denied_grant_and_execution_timeout():
    async def gateway(req):
        if req.headers['authorization'] != 'Bearer valid':
            return httpx.Response(403)
        if req.url.path.endswith('/validate'):
            return httpx.Response(200, json={})
        await asyncio.sleep(1)
        return httpx.Response(200, json={})
    app = create_specialist_app(SpecialistSettings(deadline_seconds=.02), httpx.MockTransport(gateway))
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://specialist') as client:
            sdk = RestTransport(client, at.AgentCard(), 'http://specialist')
            client.headers['Authorization'] = 'Bearer invalid'
            with pytest.raises(Exception):
                await sdk.send_message(request(str(uuid.uuid4())))
            client.headers['Authorization'] = 'Bearer valid'
            result = await sdk.send_message(request(str(uuid.uuid4())))
            assert result.task.status.state == at.TaskState.TASK_STATE_FAILED
    asyncio.run(run())
