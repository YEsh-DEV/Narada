"""20-scenario AgentLens V1 deterministic baseline benchmark (explicitly non-AI fixture)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sys
import time

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "apps" / "intelligence" / "src"))
sys.path.insert(0, str(ROOT / "apps" / "specialist" / "src"))
sys.path.insert(0, str(ROOT / "benchmarks"))

from agentlens_intelligence.coordinator import CoordinatorRequest, run_investigation
from agentlens_specialist.app import SpecialistSettings, create_specialist_app
from scoring import ScenarioScore, aggregate_metrics, score_scenario_outcome

GW_SECRET = "benchmark-gateway-secret-32chars!"


def _make_gateway_transport(scenario: dict, evidence_sources: dict[str, str]) -> httpx.AsyncBaseTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/specialist-grants"):
            if "source" not in scenario.get("permitted_classes", []):
                return httpx.Response(403, json={"error": "source denied"})
            return httpx.Response(200, json={"token": "bench-task-grant"})
        if request.url.path.endswith("/specialist-grants/validate"):
            return httpx.Response(200, json={})
        body = json.loads(request.content.decode("utf-8"))
        tool = body["tool"]
        if scenario.get("missing_all"):
            return httpx.Response(404, json={"error": "missing"})
        if tool == "read_revision_file":
            if "source" not in scenario.get("permitted_classes", []):
                return httpx.Response(403, json={"error": "classification denied"})
            ev_id = f"ev-{scenario['id']}-git"
            evidence_sources[ev_id] = "read_revision_file"
            return httpx.Response(
                200,
                json={
                    "id": ev_id,
                    "classification": "source",
                    "content": scenario.get("git_content", "ok"),
                    "complete": True,
                    "provenance": f"git:{scenario.get('deployment','unknown')}:config.yaml",
                },
            )
        content_map = {
            "get_incident": scenario.get("incident", ""),
            "get_deployment": scenario.get("deployment", "unknown"),
            "get_agent_run": scenario.get("agent_run", "no agent run"),
            "get_metric_window": "metric window ok",
        }
        ev_id = f"ev-{scenario['id']}-{tool}"
        evidence_sources[ev_id] = tool
        return httpx.Response(
            200,
            json={
                "id": ev_id,
                "classification": "metadata",
                "content": content_map.get(tool, ""),
                "complete": not scenario.get("missing_all", False),
                "provenance": f"bench:{tool}",
            },
        )

    return httpx.MockTransport(handler)


async def evaluate() -> dict:
    scenarios = json.loads((Path(__file__).resolve().parent / "scenarios.json").read_text(encoding="utf-8"))
    summary: dict[str, dict] = {}

    for mode in ("deterministic", "single_agent", "multi_agent"):
        scores: list[ScenarioScore] = []
        for sc in scenarios:
            ev_sources: dict[str, str] = {}
            gw_transport = _make_gateway_transport(sc, ev_sources)
            spec_app = create_specialist_app(SpecialistSettings(), transport=gw_transport)
            req = CoordinatorRequest(
                job_id=f"job-{sc['id']}-{mode}",
                project_id="proj-bench",
                service_id="svc-bench",
                lease_epoch=1,
                incident_id=f"inc-{sc['id']}",
                mode=mode,
                revision_file_path=sc.get("revision_file_path"),
                permitted_classes=sc.get("permitted_classes", ["metadata"]),
                allow_deterministic_baseline=True,
            )
            t0 = time.perf_counter()
            res = await run_investigation(
                req,
                gateway_url="http://gateway/internal/v1/evidence/query",
                gateway_secret=GW_SECRET,
                specialist_url="http://specialist",
                gateway_transport=gw_transport,
                specialist_transport=httpx.ASGITransport(app=spec_app),
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            scores.append(score_scenario_outcome(sc, res, evidence_sources=ev_sources, latency_ms=elapsed_ms))

        summary[mode] = aggregate_metrics(
            scores,
            evaluation_kind="deterministic_fixture",
            environment_note="Deterministic rule baseline (no live LLM) over mock gateway & ASGITransport specialist",
        )
    return summary


if __name__ == "__main__":
    result = asyncio.run(evaluate())
    out_path = Path(__file__).resolve().parent / "results.json"
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
