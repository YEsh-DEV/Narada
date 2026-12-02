"""20-scenario AgentLens V1 benchmark runner (deterministic vs single_agent vs multi_agent)."""

import asyncio
import json
from pathlib import Path
import sys
import time

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "apps" / "intelligence" / "src"))
sys.path.insert(0, str(ROOT / "apps" / "specialist" / "src"))

from agentlens_intelligence.coordinator import CoordinatorRequest, run_investigation
from agentlens_specialist.app import SpecialistSettings, create_specialist_app

GW_SECRET = "benchmark-gateway-secret-32chars!"
SPEC_SECRET = "benchmark-specialist-secret-32ch!"


def _make_gateway_transport(scenario: dict) -> httpx.MockTransport:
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
            return httpx.Response(
                200,
                json={
                    "id": f"ev-{scenario['id']}-git",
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
        return httpx.Response(
            200,
            json={
                "id": f"ev-{scenario['id']}-{tool}",
                "classification": "metadata",
                "content": content_map.get(tool, ""),
                "complete": not scenario.get("missing_all", False),
                "provenance": f"bench:{tool}",
            },
        )

    return httpx.MockTransport(handler)


async def evaluate() -> dict:
    scenarios = json.loads((Path(__file__).resolve().parent / "scenarios.json").read_text())
    summary: dict[str, dict] = {}

    for mode in ("deterministic", "single_agent", "multi_agent"):
        correct = 0
        verified_refs = 0
        latencies: list[float] = []
        heldout_total = 0
        heldout_correct = 0

        for sc in scenarios:
            gw_transport = _make_gateway_transport(sc)
            spec_app = create_specialist_app(
                SpecialistSettings(),
                transport=gw_transport,
            )
            req = CoordinatorRequest(
                job_id=f"job-{sc['id']}-{mode}",
                project_id="proj-bench",
                service_id="svc-bench",
                lease_epoch=1,
                incident_id=f"inc-{sc['id']}",
                mode=mode,
                revision_file_path=sc.get("revision_file_path"),
                permitted_classes=sc.get("permitted_classes", ["metadata"]),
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
            latencies.append((time.perf_counter() - t0) * 1000.0)
            if res.reference_verified:
                verified_refs += 1

            outcome_ok = res.report.outcome == sc["expected_outcome"]
            kw = sc.get("expected_keyword", "").lower()
            kw_ok = True if not kw else any(kw in h.statement.lower() for h in res.report.hypotheses)
            passed = outcome_ok and kw_ok
            if passed:
                correct += 1
            if sc["split"] == "heldout":
                heldout_total += 1
                if passed:
                    heldout_correct += 1

        summary[mode] = {
            "total": len(scenarios),
            "passed": correct,
            "accuracy": round(correct / len(scenarios), 4),
            "heldout_total": heldout_total,
            "heldout_accuracy": round(heldout_correct / heldout_total, 4),
            "reference_verified_rate": round(verified_refs / len(scenarios), 4),
            "avg_latency_ms": round(sum(latencies) / len(latencies), 2),
        }
    return summary


if __name__ == "__main__":
    results = asyncio.run(evaluate())
    out_path = Path(__file__).resolve().parent / "results.json"
    out_path.write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2))
