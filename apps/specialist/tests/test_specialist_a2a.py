"""Contract tests for the independent A2A specialist service."""

import httpx
from fastapi.testclient import TestClient

from agentlens_specialist.app import SpecialistSettings, create_specialist_app

SPEC_SECRET = "specialist-bearer-secret-32chars!"
GW_SECRET = "internal-gateway-secret-32-chars!"


def test_agent_card_and_auth_boundaries() -> None:
    app = create_specialist_app(SpecialistSettings(bearer_secret=SPEC_SECRET, gateway_secret=GW_SECRET))
    client = TestClient(app)

    card = client.get("/.well-known/agent.json")
    assert card.status_code == 200
    assert card.json()["name"] == "agentlens-revision-specialist"

    unauth = client.post("/a2a/v1/tasks/send", json={})
    assert unauth.status_code == 401


def test_a2a_task_calls_gateway_with_narrower_source_scope() -> None:
    captured_payloads: list[dict] = []

    def gateway_handler(request: httpx.Request) -> httpx.Response:
        import json
        captured_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "id": "ev-src-1",
                "provenance": "git:abc123:config.yaml",
                "content": "db_host: paycore-postgres",
                "complete": True,
            },
        )

    app = create_specialist_app(
        SpecialistSettings(bearer_secret=SPEC_SECRET, gateway_secret=GW_SECRET),
        transport=httpx.MockTransport(gateway_handler),
    )
    client = TestClient(app)
    resp = client.post(
        "/a2a/v1/tasks/send",
        headers={"Authorization": f"Bearer {SPEC_SECRET}"},
        json={
            "message": {"messageId": "m-1", "role": "ROLE_USER", "parts": [{"text": "Inspect config.yaml"}]},
            "metadata": {
                "project_id": "proj-1",
                "job_id": "job-1",
                "lease_epoch": 2,
                "path": "config.yaml",
                "question": "Check db_host",
            },
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"]["state"] == "TASK_STATE_COMPLETED"
    assert body["evidence"]["evidence_id"] == "ev-src-1"
    assert captured_payloads[0]["callerClasses"] == ["source"]
    assert captured_payloads[0]["tool"] == "read_revision_file"

    fetched = client.get(f"/a2a/v1/tasks/{body['id']}", headers={"Authorization": f"Bearer {SPEC_SECRET}"})
    assert fetched.status_code == 200

    canceled = client.post(f"/a2a/v1/tasks/{body['id']}/cancel", headers={"Authorization": f"Bearer {SPEC_SECRET}"})
    assert canceled.status_code == 200
    assert canceled.json()["status"]["state"] == "TASK_STATE_CANCELED"


def test_a2a_task_returns_failed_state_when_gateway_denies() -> None:
    app = create_specialist_app(
        SpecialistSettings(bearer_secret=SPEC_SECRET, gateway_secret=GW_SECRET),
        transport=httpx.MockTransport(lambda _req: httpx.Response(403, json={"error": "denied"})),
    )
    client = TestClient(app)
    resp = client.post(
        "/a2a/v1/tasks/send",
        headers={"Authorization": f"Bearer {SPEC_SECRET}"},
        json={
            "message": {"messageId": "m-2", "role": "ROLE_USER", "parts": [{"text": "Inspect secret"}]},
            "metadata": {"project_id": "p", "job_id": "j", "lease_epoch": 1, "path": "config.yaml", "question": "q"},
        },
    )
    assert resp.status_code == 200
    assert resp.json()["status"]["state"] == "TASK_STATE_FAILED"
