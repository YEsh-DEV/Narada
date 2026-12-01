# AgentLens Intelligence — G0 Deterministic Fixture

> **Status:** G0 test fixture only (`G0_DETERMINISTIC_STUB_NOT_AI_INVESTIGATION`).
> This service does **not** perform LLM reasoning, MCP/A2A/AG-UI execution, or database/telemetry access.

## Endpoint

- `GET /healthz`: unauthenticated liveness indicator reporting `mode: "g0-fixture"`.
- `POST /internal/v1/investigations`: authenticated via `Authorization: Bearer <secret>` compared against `AGENTLENS_INTERNAL_BEARER_SECRET` using `secrets.compare_digest` (fails closed with HTTP `503` if the secret is unset/empty).

## Local Virtualenv Verification

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
```
