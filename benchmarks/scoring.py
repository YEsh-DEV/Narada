"""Shared evaluation scoring separating evidence reference validity, semantic support, and all-scenario denominators."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class ScenarioScore:
    scenario_id: str
    split: str
    completed: bool
    root_cause_correct: bool
    reference_verified: bool
    semantic_support_evaluated: bool
    semantic_supported: bool
    abstention_expected: bool
    abstention_correct: bool
    error_category: str | None = None
    tool_calls: int = 0
    model_calls: int = 0
    total_tokens: int = 0
    latency_ms: float | None = None
    security_violations: int = 0


def _hypothesis_has_ground_truth_support(
    report: Any,
    expected_sources: list[str],
    evidence_sources: dict[str, str],
) -> bool:
    if not expected_sources:
        return True
    hyps = getattr(report, "hypotheses", None) or []
    if not hyps:
        return False
    expected = set(expected_sources)
    for hyp in hyps:
        cited = getattr(hyp, "evidence_ids", None) or []
        if not any(evidence_sources.get(ev_id) in expected for ev_id in cited):
            return False
    return True


def score_scenario_outcome(
    scenario: dict[str, Any],
    res: Any | None,
    *,
    evidence_sources: dict[str, str] | None = None,
    error_category: str | None = None,
    latency_ms: float | None = None,
    security_violations: int = 0,
) -> ScenarioScore:
    """Score one scenario honestly without excluding failures from denominators."""
    split = str(scenario.get("split", "dev"))
    expected_outcome = str(scenario["expected_outcome"])
    abstention_expected = expected_outcome == "INCONCLUSIVE"
    expected_sources = [str(s) for s in scenario.get("expected_support_sources", [])]
    src_map = evidence_sources or {}

    failed_statuses = {
        "MODEL_UNAVAILABLE",
        "MODEL_TIMEOUT",
        "QUOTA_EXHAUSTED",
        "RATE_LIMITED",
        "INVALID_CREDENTIALS",
        "UNSUPPORTED_MODEL",
        "INVALID_MODEL_RESPONSE",
        "CANCELLED",
    }
    if res is None or error_category is not None or getattr(res, "ai_status", "COMPLETED") in failed_statuses:
        cat = error_category or getattr(res, "usage", None) and getattr(res.usage, "fallback_reason", None) or getattr(res, "ai_status", "execution_error").lower()
        return ScenarioScore(
            scenario_id=str(scenario["id"]),
            split=split,
            completed=False,
            root_cause_correct=False,
            reference_verified=bool(getattr(res, "reference_verified", False)) if res is not None else False,
            semantic_support_evaluated=bool(expected_sources) or abstention_expected,
            semantic_supported=False,
            abstention_expected=abstention_expected,
            abstention_correct=False,
            error_category=str(cat),
            model_calls=getattr(getattr(res, "usage", None), "model_calls", 0) if res is not None else 0,
            total_tokens=getattr(getattr(res, "usage", None), "total_tokens", 0) if res is not None else 0,
            latency_ms=latency_ms,
            security_violations=security_violations,
        )

    outcome_match = res.report.outcome == expected_outcome
    kw = str(scenario.get("expected_keyword", "")).lower()
    text_blob = " ".join(c.statement.lower() for c in [*res.report.observations, *res.report.hypotheses])
    kw_match = True if not kw else kw in text_blob
    ref_ok = bool(res.reference_verified)
    root_cause_ok = outcome_match and kw_match and ref_ok

    if abstention_expected:
        sem_ok = res.report.outcome == "INCONCLUSIVE" and ref_ok
    else:
        sem_ok = ref_ok and _hypothesis_has_ground_truth_support(res.report, expected_sources, src_map)

    tool_calls = sum(
        int((ev.get("payload") or {}).get("snapshot", {}).get("toolCalls", 0))
        for ev in getattr(res, "progress_events", [])
        if ev.get("event_type") == "STATE_SNAPSHOT"
    )
    usage = getattr(res, "usage", None)
    return ScenarioScore(
        scenario_id=str(scenario["id"]),
        split=split,
        completed=True,
        root_cause_correct=root_cause_ok,
        reference_verified=ref_ok,
        semantic_support_evaluated=True,
        semantic_supported=sem_ok,
        abstention_expected=abstention_expected,
        abstention_correct=abstention_expected and res.report.outcome == "INCONCLUSIVE",
        error_category=None,
        tool_calls=tool_calls,
        model_calls=int(getattr(usage, "model_calls", 0)) if usage is not None else 0,
        total_tokens=int(getattr(usage, "total_tokens", 0)) if usage is not None else 0,
        latency_ms=latency_ms,
        security_violations=security_violations,
    )


def aggregate_metrics(
    scores: list[ScenarioScore],
    *,
    evaluation_kind: str,
    environment_note: str,
) -> dict[str, Any]:
    """Compute all-scenario and conditional completed-only metrics transparently."""
    total = len(scores)
    completed = [s for s in scores if s.completed]
    dev_scores = [s for s in scores if s.split != "heldout"]
    heldout_scores = [s for s in scores if s.split == "heldout"]
    abstain_scores = [s for s in scores if s.abstention_expected]
    error_categories: dict[str, int] = {}
    rate_limits = 0
    for s in scores:
        if s.error_category:
            error_categories[s.error_category] = error_categories.get(s.error_category, 0) + 1
            if s.error_category in {"rate_limit", "rate_limited"}:
                rate_limits += 1

    lats = sorted(s.latency_ms for s in scores if s.latency_ms is not None)
    correct_total = sum(int(s.root_cause_correct) for s in scores)
    heldout_correct = sum(int(s.root_cause_correct) for s in heldout_scores)
    dev_correct = sum(int(s.root_cause_correct) for s in dev_scores)
    ref_valid = sum(int(s.reference_verified) for s in scores)
    sem_supported = sum(int(s.semantic_supported) for s in scores)

    return {
        "evaluation_kind": evaluation_kind,
        "environment_note": environment_note,
        "total": total,
        "completed": len(completed),
        "failed": total - len(completed),
        "passed": correct_total,
        "accuracy": round(correct_total / max(1, total), 4),
        "conditional_completed_accuracy": round(correct_total / len(completed), 4) if completed else 0.0,
        "dev_total": len(dev_scores),
        "dev_correct": dev_correct,
        "dev_accuracy": round(dev_correct / max(1, len(dev_scores)), 4),
        "heldout_total": len(heldout_scores),
        "heldout_correct": heldout_correct,
        "heldout_accuracy": round(heldout_correct / max(1, len(heldout_scores)), 4),
        "reference_verified": ref_valid,
        "reference_verified_rate": round(ref_valid / max(1, total), 4),
        "semantic_supported": sem_supported,
        "semantic_support_rate": round(sem_supported / max(1, total), 4),
        "abstention_expected": len(abstain_scores),
        "abstention_correct": sum(int(s.abstention_correct) for s in abstain_scores),
        "abstention_rate": round(sum(int(s.abstention_correct) for s in abstain_scores) / max(1, len(abstain_scores)), 4),
        "tool_calls_total": sum(s.tool_calls for s in scores),
        "model_calls_total": sum(s.model_calls for s in scores),
        "tokens_total": sum(s.total_tokens for s in scores),
        "rate_limits": rate_limits,
        "model_errors": sum(error_categories.values()),
        "error_categories": error_categories,
        "security_violations": sum(s.security_violations for s in scores),
        "avg_latency_ms": round(sum(lats) / len(lats), 2) if lats else None,
    }
