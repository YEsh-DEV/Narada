"""Self-contained G0 fixture tests for auth, bounded validation, ASGI limits, and response shape."""

import asyncio

from fastapi.testclient import TestClient

from agentlens_intelligence.app import create_app
from agentlens_intelligence.config import Settings

TEST_SECRET = "g0-local-fixture-secret-32chars!!"


def _make_client(secret: str | None = TEST_SECRET, max_body_bytes: int = 16_384) -> TestClient:
    settings = Settings(internal_bearer_secret=secret, max_body_bytes=max_body_bytes)
    return TestClient(create_app(settings))


def _valid_payload() -> dict[str, object]:
    return {
        "schema_version": 1,
        "job_id": "job-0001",
        "project_id": "proj-paycore",
        "lease_epoch": 3,
        "incident_id": "inc-42",
        "service_id": "settlement-api",
    }


def test_healthz_reports_fixture_mode() -> None:
    client = _make_client(secret=None)
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {
        "status": "ok",
        "service": "agentlens-intelligence",
        "fixture": True,
        "fixture_label": "G0_DETERMINISTIC_STUB_NOT_AI_INVESTIGATION",
    }


def test_auth_fails_closed_when_secret_unconfigured() -> None:
    client = _make_client(secret=None)
    resp = client.post(
        "/internal/v1/investigations",
        json=_valid_payload(),
        headers={"Authorization": f"Bearer {TEST_SECRET}"},
    )
    assert resp.status_code == 503


def test_auth_rejects_missing_and_invalid_bearer_tokens() -> None:
    client = _make_client()

    missing = client.post("/internal/v1/investigations", json=_valid_payload())
    assert missing.status_code == 401

    wrong_scheme = client.post(
        "/internal/v1/investigations",
        json=_valid_payload(),
        headers={"Authorization": f"Basic {TEST_SECRET}"},
    )
    assert wrong_scheme.status_code == 401

    wrong_secret = client.post(
        "/internal/v1/investigations",
        json=_valid_payload(),
        headers={"Authorization": "Bearer wrong-secret-value"},
    )
    assert wrong_secret.status_code == 401
    assert TEST_SECRET not in wrong_secret.text


def test_validation_rejects_invalid_inputs_without_echoing_values() -> None:
    client = _make_client(max_body_bytes=512)
    headers = {"Authorization": f"Bearer {TEST_SECRET}"}

    missing_fields = client.post("/internal/v1/investigations", json={"job_id": "job-1"}, headers=headers)
    assert missing_fields.status_code == 422

    zero_epoch = client.post(
        "/internal/v1/investigations",
        json={"job_id": "job-1", "project_id": "proj-1", "lease_epoch": 0},
        headers=headers,
    )
    assert zero_epoch.status_code == 422

    bool_epoch = client.post(
        "/internal/v1/investigations",
        json={"job_id": "job-1", "project_id": "proj-1", "lease_epoch": True},
        headers=headers,
    )
    assert bool_epoch.status_code == 422

    unknown_canary = "canary-unknown-secret-999"
    extra_field = client.post(
        "/internal/v1/investigations",
        json={
            "job_id": "job-1",
            "project_id": "proj-1",
            "lease_epoch": 1,
            "api_secret": unknown_canary,
        },
        headers=headers,
    )
    assert extra_field.status_code == 422
    assert unknown_canary not in extra_field.text
    assert all("input" not in err for err in extra_field.json()["detail"])

    bad_id_canary = "../canary-bad-id-888"
    bad_id = client.post(
        "/internal/v1/investigations",
        json={"job_id": bad_id_canary, "project_id": "proj-1", "lease_epoch": 1},
        headers=headers,
    )
    assert bad_id.status_code == 422
    assert bad_id_canary not in bad_id.text

    malformed_canary = "canary-json-777"
    malformed = client.post(
        "/internal/v1/investigations",
        content=f'{{"job_id": "{malformed_canary}"'.encode("utf-8"),
        headers={**headers, "Content-Type": "application/json"},
    )
    assert malformed.status_code == 422
    assert malformed_canary not in malformed.text

    oversized = client.post(
        "/internal/v1/investigations",
        json={"job_id": "job-1", "project_id": "proj-1", "lease_epoch": 1, "incident_id": "a" * 600},
        headers=headers,
    )
    assert oversized.status_code == 413


def test_asgi_streamed_body_limit_without_content_length() -> None:
    app = create_app(Settings(internal_bearer_secret=TEST_SECRET, max_body_bytes=256))

    async def invoke_streamed(chunks: list[bytes]) -> list[dict[str, object]]:
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "path": "/internal/v1/investigations",
            "raw_path": b"/internal/v1/investigations",
            "query_string": b"",
            "headers": [
                (b"authorization", f"Bearer {TEST_SECRET}".encode("ascii")),
                (b"content-type", b"application/json"),
            ],
        }
        queue = list(chunks)
        sent_messages: list[dict[str, object]] = []

        async def receive() -> dict[str, object]:
            if queue:
                chunk = queue.pop(0)
                return {"type": "http.request", "body": chunk, "more_body": bool(queue)}
            return {"type": "http.disconnect"}

        async def send(message: dict[str, object]) -> None:
            sent_messages.append(message)

        await app(scope, receive, send)
        return sent_messages

    oversized_events = asyncio.run(
        invoke_streamed(
            [
                b'{"job_id":"job-1","project_id":"proj-1","lease_epoch":1,"incident_id":"',
                b"x" * 200,
                b'"}',
            ]
        )
    )
    starts = [msg for msg in oversized_events if msg["type"] == "http.response.start"]
    assert len(starts) == 1
    assert starts[0]["status"] == 413

    valid_events = asyncio.run(
        invoke_streamed(
            [
                b'{"job_id":"job-1",',
                b'"project_id":"proj-1","lease_epoch":1}',
            ]
        )
    )
    valid_starts = [msg for msg in valid_events if msg["type"] == "http.response.start"]
    assert len(valid_starts) == 1
    assert valid_starts[0]["status"] == 200


def test_max_length_valid_identifiers_do_not_overflow_response() -> None:
    client = _make_client()
    headers = {"Authorization": f"Bearer {TEST_SECRET}"}
    payload = {
        "schema_version": 1,
        "job_id": "j" * 128,
        "project_id": "p" * 128,
        "lease_epoch": 2_147_483_647,
        "incident_id": "i" * 128,
        "service_id": "s" * 128,
    }

    resp = client.post("/internal/v1/investigations", json=payload, headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["job_id"] == "j" * 128
    assert body["project_id"] == "p" * 128
    assert body["lease_epoch"] == 2_147_483_647
    assert body["result"]["summary"] == "G0 deterministic fixture stub executed. Not an AI investigation."


def test_fixture_response_shape_and_determinism() -> None:
    client = _make_client()
    headers = {"Authorization": f"Bearer {TEST_SECRET}"}
    payload = _valid_payload()

    first = client.post("/internal/v1/investigations", json=payload, headers=headers)
    second = client.post("/internal/v1/investigations", json=payload, headers=headers)

    assert first.status_code == 200
    assert second.status_code == 200
    body = first.json()
    assert body == second.json()

    assert body["schema_version"] == 1
    assert body["fixture"] is True
    assert body["fixture_label"] == "G0_DETERMINISTIC_STUB_NOT_AI_INVESTIGATION"
    assert body["status"] == "FIXTURE_COMPLETED"
    assert body["job_id"] == "job-0001"
    assert body["project_id"] == "proj-paycore"
    assert body["lease_epoch"] == 3

    result = body["result"]
    assert result["is_ai_investigation"] is False
    assert result["outcome"] == "INCONCLUSIVE_FIXTURE"
    assert "Not an AI investigation" in result["summary"]
    assert len(result["observations"]) >= 1
    assert len(result["missing_evidence"]) >= 1
    assert len(result["recommendations"]) >= 1
