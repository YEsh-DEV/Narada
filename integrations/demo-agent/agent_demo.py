"""Synthetic Python support-agent demo emitting bounded AgentLens run summaries."""

import json
import sys
import uuid


def simulate_support_agent(refund_timeout: bool = True, max_retries: int = 4) -> dict:
    """Simulate an order lookup + mock refund tool call sequence (no real payments)."""
    events = [{"seq": 1, "tool": "verify_order", "status": "OK", "duration_ms": 22}]
    seq = 2
    failed = 0
    if refund_timeout:
        for _ in range(max_retries):
            events.append({"seq": seq, "tool": "refund", "status": "TIMEOUT", "duration_ms": 1500})
            seq += 1
            failed += 1
        status = "FAILED"
    else:
        events.append({"seq": 2, "tool": "refund", "status": "OK", "duration_ms": 85})
        status = "SUCCEEDED"

    return {
        "runId": f"demo-run-{uuid.uuid4().hex[:10]}",
        "status": status,
        "complete": True,
        "totalToolCalls": len(events),
        "failedToolCalls": failed,
        "durationMs": sum(e["duration_ms"] for e in events),
        "events": events,
    }


if __name__ == "__main__":
    broken = "--fixed" not in sys.argv
    print(json.dumps(simulate_support_agent(refund_timeout=broken), indent=2))
