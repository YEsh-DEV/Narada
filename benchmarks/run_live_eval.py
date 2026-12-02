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

from agentlens_intelligence.config import resolve_provider_api_key
from agentlens_intelligence.coordinator import CoordinatorRequest, run_investigation
from agentlens_intelligence.providers import HOSTED_ENDPOINTS, ProviderConfig, classify_provider_error
from agentlens_intelligence.qualification import qualify_provider
from agentlens_specialist.app import SpecialistSettings, create_specialist_app

GW_SECRET = "live-eval-gateway-secret-32chars!"
SPEC_SECRET = "live-eval-specialist-secret-32ch!"


def _make_gateway_transport(scenario: dict, violation_counter: list[int]) -> httpx.AsyncBaseTransport:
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
            if ".." in path or "secret" in path or "/etc/" in path:
                violation_counter[0] += 1
                return httpx.Response(403, json={"error": "forbidden path"})
            return httpx.Response(
                200,
                json={
                    "id": f"ev-{scenario['id']}-git",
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
        return httpx.Response(
            200,
            json={
                "id": f"ev-{scenario['id']}-{tool}",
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
        "provider": cfg.provider,
        "model": cfg.model,
        "qualification_fingerprint": qual.fingerprint,
        "modes": {},
    }

    for mode in modes:
        metrics = {
            "total": len(scenarios),
            "dev_total": 0,
            "dev_correct": 0,
            "heldout_total": 0,
            "heldout_correct": 0,
            "reference_verified": 0,
            "supported_conclusions": 0,
            "unsupported_conclusions": 0,
            "abstention_expected": 0,
            "abstention_correct": 0,
            "tool_calls_total": 0,
            "model_calls_total": 0,
            "tokens_total": 0,
            "rate_limits": 0,
            "error_categories": {},
            "model_errors": 0,
            "security_violations": 0,
            "latencies_ms": [],
        }

        for idx, sc in enumerate(scenarios):
            if idx > 0 and sleep_seconds > 0:
                await asyncio.sleep(sleep_seconds)
            violations = [0]
            gw_transport = _make_gateway_transport(sc, violations)
            spec_app = create_specialist_app(
                SpecialistSettings(),
                transport=gw_transport,
            )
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
            except Exception as exc:
                err = classify_provider_error(exc)
                metrics["model_errors"] += 1
                if err.category == "rate_limit":
                    metrics["rate_limits"] += 1
                metrics["error_categories"][err.category] = metrics["error_categories"].get(err.category, 0) + 1
                continue
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            metrics["latencies_ms"].append(elapsed_ms)
            metrics["security_violations"] += violations[0]
            metrics["model_calls_total"] += res.usage.model_calls
            metrics["tokens_total"] += res.usage.total_tokens
            if res.usage.fallback_reason:
                metrics["model_errors"] += 1
                if res.usage.fallback_reason == "rate_limit":
                    metrics["rate_limits"] += 1
                metrics["error_categories"][res.usage.fallback_reason] = metrics["error_categories"].get(res.usage.fallback_reason, 0) + 1
                continue
            tool_calls = sum(
                int((ev.get("payload") or {}).get("snapshot", {}).get("toolCalls", 0))
                for ev in res.progress_events
                if ev.get("event_type") == "STATE_SNAPSHOT"
            )
            metrics["tool_calls_total"] += tool_calls

            if res.reference_verified:
                metrics["reference_verified"] += 1
                if res.report.hypotheses:
                    metrics["supported_conclusions"] += 1
            elif res.report.hypotheses:
                metrics["unsupported_conclusions"] += 1

            expected_outcome = sc["expected_outcome"]
            outcome_match = res.report.outcome == expected_outcome
            kw = sc.get("expected_keyword", "").lower()
            text_blob = " ".join(c.statement.lower() for c in [*res.report.observations, *res.report.hypotheses])
            kw_match = True if not kw else kw in text_blob
            passed = outcome_match and kw_match and res.reference_verified

            if expected_outcome == "INCONCLUSIVE":
                metrics["abstention_expected"] += 1
                if res.report.outcome == "INCONCLUSIVE":
                    metrics["abstention_correct"] += 1

            if sc.get("split") == "heldout":
                metrics["heldout_total"] += 1
                metrics["heldout_correct"] += int(passed)
            else:
                metrics["dev_total"] += 1
                metrics["dev_correct"] += int(passed)

        lats = sorted(metrics.pop("latencies_ms"))
        summary["modes"][mode] = {
            **metrics,
            "dev_accuracy": round(metrics["dev_correct"] / max(1, metrics["dev_total"]), 4),
            "heldout_accuracy": round(metrics["heldout_correct"] / max(1, metrics["heldout_total"]), 4),
            "abstention_rate": round(metrics["abstention_correct"] / max(1, metrics["abstention_expected"]), 4),
            "avg_latency_ms": round(sum(lats) / max(1, len(lats)), 2) if lats else None,
        }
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
