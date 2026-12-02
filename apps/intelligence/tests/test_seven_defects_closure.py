"""Execution-path acceptance tests covering model binding, AI failures, live AG-UI streaming, and honest scoring."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sys
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient

from agentlens_intelligence.agui import EVENT_ADAPTER
from agentlens_intelligence.app import create_app
from agentlens_intelligence.config import Settings
from agentlens_intelligence.coordinator import (
    CoordinatorRequest,
    UsageMetrics,
    run_investigation,
)
from agentlens_intelligence.providers import compute_policy_fingerprint

BENCHMARKS_DIR = Path(__file__).resolve().parents[3] / "benchmarks"
if str(BENCHMARKS_DIR) not in sys.path:
    sys.path.insert(0, str(BENCHMARKS_DIR))

from scoring import aggregate_metrics, score_scenario_outcome  # noqa: E402


INTERNAL_SECRET = "test-internal-secret-32-chars-ok!!"


def _fake_gateway_handler(request: httpx.Request) -> httpx.Response:
    if request.url.path.endswith("/progress"):
        return httpx.Response(200, json={"seq": 2})
    body = json.loads(request.content.decode("utf-8"))
    tool = body["tool"]
    if tool == "get_incident":
        content = '{"title":"Service paycore outage","severity":"CRITICAL","occurrenceCount":2}'
    elif tool == "get_deployment":
        content = '{"commitSha":"abc1234","repoId":"paycore"}'
    elif tool == "get_agent_run":
        content = '{"runId":"run-1","status":"OK","complete":true,"totalToolCalls":1,"failedToolCalls":0,"durationMs":120}'
    elif tool == "get_metric_window":
        content = '{"ok":true,"value":0.0,"requestRate":5.0}'
    elif tool == "get_log_excerpt":
        # Benign occurrence of the word 'database' WITHOUT any failure signal
        content = '{"ok":true,"lineCount":1,"lines":["INFO database pool warmup complete"],"truncated":false}'
    else:
        content = "db_host: paycore-db-primary\npool_max: 8"
    return httpx.Response(
        200,
        json={
            "id": str(uuid.uuid4()),
            "jobId": body["jobId"],
            "projectId": body["projectId"],
            "leaseEpoch": body["leaseEpoch"],
            "sourceKind": tool,
            "classification": "metadata" if tool not in {"get_log_excerpt", "read_revision_file"} else "source",
            "provenance": f"{tool}:ok",
            "complete": True,
            "content": content,
        },
    )


def test_app_enforces_per_project_policy_fingerprint_and_rejects_unapproved_live() -> None:
    cfg = Settings(
        internal_bearer_secret=INTERNAL_SECRET,
        gateway_url="http://localhost:8080/internal/v1/evidence/query",
    )
    app = create_app(cfg)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {INTERNAL_SECRET}"}

    # Missing provider_policy in live mode -> 403 fail closed
    missing_policy = client.post(
        "/internal/v1/coordinator/investigations",
        headers=headers,
        json={
            "schema_version": 1,
            "job_id": "job-1",
            "project_id": "proj-1",
            "service_id": "svc-1",
            "environment": "staging",
            "lease_epoch": 1,
            "mode": "single_agent",
            "permitted_classes": ["metadata"],
        },
    )
    assert missing_policy.status_code == 403

    # Mismatched qualification fingerprint (e.g. model tampered post-qualification) -> 403
    fp = compute_policy_fingerprint("ollama", "qwen2.5:7b-instruct", "http://127.0.0.1:11434", False, ["metadata"])
    tampered_model = client.post(
        "/internal/v1/coordinator/investigations",
        headers=headers,
        json={
            "schema_version": 1,
            "job_id": "job-2",
            "project_id": "proj-1",
            "service_id": "svc-1",
            "environment": "staging",
            "lease_epoch": 1,
            "mode": "single_agent",
            "permitted_classes": ["metadata"],
            "provider_policy": {
                "provider": "ollama",
                "model": "llama3:8b",
                "endpoint": "http://127.0.0.1:11434",
                "hosted_egress_approved": False,
                "permitted_classes": ["metadata"],
                "qualification_fingerprint": fp,
            },
        },
    )
    assert tampered_model.status_code == 403

    # Unapproved Gemini hosted egress or missing host credential -> rejected cleanly (403/503), never silently succeeds
    gemini_fp = compute_policy_fingerprint(
        "gemini", "gemini-2.5-flash", "https://generativelanguage.googleapis.com", True, ["metadata"]
    )
    gemini_no_key = client.post(
        "/internal/v1/coordinator/investigations",
        headers=headers,
        json={
            "schema_version": 1,
            "job_id": "job-3",
            "project_id": "proj-2",
            "service_id": "svc-1",
            "environment": "staging",
            "lease_epoch": 1,
            "mode": "single_agent",
            "permitted_classes": ["metadata"],
            "provider_policy": {
                "provider": "gemini",
                "model": "gemini-2.5-flash",
                "endpoint": "https://generativelanguage.googleapis.com",
                "hosted_egress_approved": True,
                "permitted_classes": ["metadata"],
                "qualification_fingerprint": gemini_fp,
            },
        },
    )
    assert gemini_no_key.status_code == 503


class _FailingModel:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    async def ainvoke(self, _prompt: str) -> object:
        raise self._exc


class _RawTextModel:
    def __init__(self, content: str) -> None:
        self._content = content

    async def ainvoke(self, _prompt: str) -> object:
        class _Msg:
            def __init__(self, body: str) -> None:
                self.content = body

        return _Msg(self._content)


@pytest.mark.parametrize(
    ("model", "expected_status"),
    [
        (_FailingModel(TimeoutError("read timed out")), "MODEL_TIMEOUT"),
        (_FailingModel(RuntimeError("429 quota_exceeded: exceeded your current quota")), "QUOTA_EXHAUSTED"),
        (_FailingModel(RuntimeError("429 Too Many Requests rate limit retry after 5s")), "RATE_LIMITED"),
        (_FailingModel(RuntimeError("401 invalid_api_key unauthorized")), "INVALID_CREDENTIALS"),
        (_RawTextModel("not json at all"), "INVALID_MODEL_RESPONSE"),
    ],
)
def test_live_ai_failures_abstain_explicitly_without_deterministic_fallback(
    model: object, expected_status: str
) -> None:
    req = CoordinatorRequest(
        job_id="job-fail-1",
        project_id="proj-1",
        service_id="svc-1",
        lease_epoch=1,
        mode="single_agent",
        permitted_classes=["metadata", "logs"],
        allow_deterministic_baseline=True,
    )
    res = asyncio.run(
        run_investigation(
            req,
            gateway_url="http://gateway/internal/v1/evidence/query",
            gateway_secret=INTERNAL_SECRET,
            gateway_transport=httpx.MockTransport(_fake_gateway_handler),
            llm_override=model,
        )
    )
    assert res.ai_status == expected_status
    assert res.is_ai_investigation is True
    assert res.report.outcome == "INCONCLUSIVE"
    assert res.report.hypotheses == []


def test_deterministic_summary_does_not_misclassify_benign_database_string() -> None:
    req = CoordinatorRequest(
        job_id="job-det-1",
        project_id="proj-1",
        service_id="svc-1",
        lease_epoch=1,
        mode="deterministic",
        permitted_classes=["metadata", "logs"],
    )
    res = asyncio.run(
        run_investigation(
            req,
            gateway_url="http://gateway/internal/v1/evidence/query",
            gateway_secret=INTERNAL_SECRET,
            gateway_transport=httpx.MockTransport(_fake_gateway_handler),
        )
    )
    assert res.ai_status == "DETERMINISTIC_FIXTURE"
    assert res.report.outcome == "INCONCLUSIVE"
    assert res.report.hypotheses == []


def test_live_agui_events_stream_before_completion_and_validate_with_sdk() -> None:
    observed_events: list[tuple[str, dict[str, object]]] = []

    def slow_gateway(request: httpx.Request) -> httpx.Response:
        # Assert STEP_STARTED/TOOL_CALL_START already emitted before evidence completion finishes!
        return _fake_gateway_handler(request)

    async def on_progress(event_type: str, payload: dict[str, object]) -> bool:
        observed_events.append((event_type, payload))
        return True

    req = CoordinatorRequest(
        job_id="job-stream-1",
        project_id="proj-1",
        service_id="svc-1",
        lease_epoch=1,
        mode="deterministic",
        permitted_classes=["metadata"],
    )
    res = asyncio.run(
        run_investigation(
            req,
            gateway_url="http://gateway/internal/v1/evidence/query",
            gateway_secret=INTERNAL_SECRET,
            gateway_transport=httpx.MockTransport(slow_gateway),
            progress_callback=on_progress,
        )
    )
    assert res.streamed_live is True
    event_types = [t for t, _ in observed_events]
    assert "TOOL_CALL_START" in event_types
    assert event_types.index("TOOL_CALL_START") < event_types.index("RUN_FINISHED")
    for _, payload in observed_events:
        EVENT_ADAPTER.validate_python(payload)

    # Simulate stale lease 409 abort from Java internal endpoint
    def cancelled_gw(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/progress"):
            return httpx.Response(409, json={"detail": "stale lease"})
        return _fake_gateway_handler(request)

    cancelled = asyncio.run(
        run_investigation(
            req,
            gateway_url="http://gateway/internal/v1/evidence/query",
            gateway_secret=INTERNAL_SECRET,
            gateway_transport=httpx.MockTransport(cancelled_gw),
        )
    )
    assert cancelled.ai_status == "CANCELLED"
    assert cancelled.report.outcome == "INCONCLUSIVE"


def test_evaluation_scoring_includes_failures_in_denominators_and_separates_semantic_support() -> None:
    from agentlens_intelligence.reports import Claim, InvestigationReport

    class _MockRes:
        def __init__(self, ai_status: str, outcome: str, ref_ok: bool, ev_id: str) -> None:
            self.ai_status = ai_status
            self.reference_verified = ref_ok
            self.progress_events: list[dict[str, object]] = []
            self.usage = UsageMetrics(model_calls=1, total_tokens=100)
            self.report = InvestigationReport(
                outcome=outcome,  # type: ignore[arg-type]
                observations=[Claim(statement="database host mismatch observed", evidence_ids=[ev_id])],
                hypotheses=[Claim(statement="bad db_host config", evidence_ids=[ev_id])] if outcome == "HYPOTHESIS" else [],
                unknowns=[] if outcome == "HYPOTHESIS" else ["Insufficient evidence due to provider failure"],
            )

    sc1 = {
        "id": "sc1",
        "split": "heldout",
        "expected_outcome": "HYPOTHESIS",
        "expected_keyword": "db_host",
        "expected_support_sources": ["read_revision_file"],
    }
    sc2 = {
        "id": "sc2",
        "split": "heldout",
        "expected_outcome": "HYPOTHESIS",
        "expected_keyword": "db_host",
        "expected_support_sources": ["read_revision_file"],
    }

    # sc1 has reference_verified=True, BUT cited wrong evidence source ('get_incident' instead of 'read_revision_file')
    s1 = score_scenario_outcome(sc1, _MockRes("COMPLETED", "HYPOTHESIS", True, "ev1"), evidence_sources={"ev1": "get_incident"})
    # sc2 failed due to RATE_LIMITED -> must stay in denominator and NOT be dropped
    s2 = score_scenario_outcome(sc2, _MockRes("RATE_LIMITED", "INCONCLUSIVE", False, "ev2"), evidence_sources={})

    assert s1.reference_verified is True
    assert s1.semantic_supported is False
    agg = aggregate_metrics([s1, s2], evaluation_kind="test", environment_note="synthetic")
    assert agg["total"] == 2
    assert agg["completed"] == 1
    assert agg["failed"] == 1
    assert agg["accuracy"] == 0.5
    assert agg["conditional_completed_accuracy"] == 1.0
    assert agg["semantic_support_rate"] == 0.0
    assert agg["reference_verified_rate"] == 0.5
