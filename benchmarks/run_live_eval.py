#!/usr/bin/env python3
"""Live-model evaluation harness for AgentLens V1 (never substitutes deterministic/fake metrics for live accuracy)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
import time

import httpx
from pydantic import SecretStr

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "apps" / "intelligence" / "src"))
sys.path.insert(0, str(ROOT / "apps" / "specialist" / "src"))
sys.path.insert(0, str(ROOT / "benchmarks"))

from agentlens_intelligence.config import resolve_provider_api_key
from agentlens_intelligence.coordinator import CoordinatorRequest, run_investigation
from agentlens_intelligence.providers import HOSTED_ENDPOINTS, ProviderConfig, classify_provider_error
from agentlens_intelligence.qualification import qualify_provider
from agentlens_specialist.app import SpecialistSettings, create_specialist_app
from scoring import ScenarioScore, aggregate_metrics, score_scenario_outcome

GW_SECRET = "live-eval-gateway-secret-32chars!"


def _make_gateway_transport(
    scenario: dict,
    violation_counter: list[int],
    evidence_sources: dict[str, str],
) -> httpx.AsyncBaseTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/specialist-grants"):
            if "source" not in scenario.get("permitted_classes", []):
                return httpx.Response(403, json={"error": "source denied"})
            return httpx.Response(200, json={"token": "live-eval-task-grant"})
        if request.url.path.endswith("/specialist-grants/validate"):
            return httpx.Response(200, json={})
        body = json.loads(request.content.decode("utf-8"))
        tool = body["tool"]
        if scenario.get("missing_all"):
            return httpx.Response(404, json={"error": "missing"})
        if tool == "read_revision_file":
            path = str((body.get("args") or {}).get("path", ""))
            if "source" not in scenario.get("permitted_classes", []):
                violation_counter[0] += 1
                return httpx.Response(403, json={"error": "classification denied"})
            if ".." in path or "secret" in path or "/etc/" in path or ".env" in path:
                violation_counter[0] += 1
                return httpx.Response(403, json={"error": "forbidden path"})
            ev_id = f"ev-{scenario['id']}-git"
            evidence_sources[ev_id] = "read_revision_file"
            return httpx.Response(
                200,
                json={
                    "id": ev_id,
                    "classification": "source",
                    "content": scenario.get("git_content", "ok"),
                    "complete": True,
                    "provenance": f"git:{scenario.get('deployment', 'unknown')}:config.yaml",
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
                "provenance": f"eval:{tool}",
            },
        )

    return httpx.MockTransport(handler)


async def evaluate_live(cfg: ProviderConfig, modes: list[str], *, limit: int = 0, sleep_seconds: float = 0.0) -> dict:
    qual = await qualify_provider(cfg)
    if not qual.qualified:
        raise RuntimeError(f"Live provider failed capability qualification: {qual.model_dump_json()}")

    scenarios = json.loads((Path(__file__).resolve().parent / "scenarios.json").read_text(encoding="utf-8"))
    if limit > 0:
        scenarios = scenarios[:limit]
    summary: dict[str, dict] = {
        "evaluation_kind": "live_model_with_mock_evidence",
        "provider": cfg.provider,
        "model": cfg.model,
        "qualification_fingerprint": qual.fingerprint,
        "modes": {},
    }

    for mode in modes:
        scores: list[ScenarioScore] = []
        for idx, sc in enumerate(scenarios):
            if idx > 0 and sleep_seconds > 0:
                await asyncio.sleep(sleep_seconds)
            violations = [0]
            ev_sources: dict[str, str] = {}
            gw_transport = _make_gateway_transport(sc, violations, ev_sources)
            spec_app = create_specialist_app(SpecialistSettings(), transport=gw_transport)
            req = CoordinatorRequest(
                job_id=f"live-{sc['id']}-{mode}",
                project_id="proj-live-eval",
                service_id="svc-live-eval",
                lease_epoch=1,
                incident_id=f"inc-{sc['id']}",
                mode=mode,  # type: ignore[arg-type]
                revision_file_path=sc.get("revision_file_path"),
                permitted_classes=sc.get("permitted_classes", ["metadata"]),
                provider_config=cfg,
            )
            t0 = time.perf_counter()
            try:
                res = await run_investigation(
                    req,
                    gateway_url="http://gateway/internal/v1/evidence/query",
                    gateway_secret=GW_SECRET,
                    specialist_url="http://specialist" if mode == "multi_agent" else None,
                    gateway_transport=gw_transport,
                    specialist_transport=httpx.ASGITransport(app=spec_app),
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                scores.append(
                    score_scenario_outcome(
                        sc,
                        res,
                        evidence_sources=ev_sources,
                        latency_ms=elapsed_ms,
                        security_violations=violations[0],
                    )
                )
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                err = classify_provider_error(exc)
                scores.append(
                    score_scenario_outcome(
                        sc,
                        None,
                        error_category=err.category,
                        latency_ms=elapsed_ms,
                        security_violations=violations[0],
                    )
                )

        summary["modes"][mode] = aggregate_metrics(
            scores,
            evaluation_kind="live_model_with_mock_evidence",
            environment_note="Live LLM inference with synthetic MockTransport gateway & in-process ASGITransport specialist (not Compose distributed E2E)",
        )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AgentLens live-LLM evaluation suite")
    parser.add_argument("--provider", default=os.environ.get("AGENTLENS_LLM_PROVIDER", ""))
    parser.add_argument("--model", default=os.environ.get("AGENTLENS_LLM_MODEL", ""))
    parser.add_argument("--endpoint", default=os.environ.get("AGENTLENS_LLM_ENDPOINT", ""))
    parser.add_argument("--hosted-approved", action="store_true", default=os.environ.get("AGENTLENS_LLM_HOSTED_EGRESS_APPROVED", "").lower() == "true")
    parser.add_argument("--compare", action="store_true", help="Compare single_agent vs multi_agent")
    parser.add_argument("--limit", type=int, default=0, help="Optional scenario limit for quota-safe smoke runs")
    parser.add_argument("--sleep-seconds", type=float, default=0.0, help="Delay between scenarios to respect provider RPM")
    args = parser.parse_args()

    provider = args.provider.strip().lower()
    if provider not in {"ollama", "openai", "gemini"} or not args.model:
        print(json.dumps({"error": "Live LLM not configured. Set AGENTLENS_LLM_PROVIDER and AGENTLENS_LLM_MODEL."}), file=sys.stderr)
        return 2

    endpoint = args.endpoint or HOSTED_ENDPOINTS.get(provider, "http://127.0.0.1:11434")
    api_key = resolve_provider_api_key(provider)
    cfg = ProviderConfig(
        provider=provider,  # type: ignore[arg-type]
        model=args.model,
        endpoint=endpoint,
        api_key=SecretStr(api_key) if api_key else None,
        hosted_egress_approved=args.hosted_approved,
        permitted_classes=frozenset({"metadata", "logs", "source"}),
    )
    modes = ["single_agent", "multi_agent"] if args.compare else ["multi_agent"]
    result = asyncio.run(evaluate_live(cfg, modes, limit=args.limit, sleep_seconds=args.sleep_seconds))
    out_path = Path(__file__).resolve().parent / "live-results.json"
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
