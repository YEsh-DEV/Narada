# AgentLens V1

Privacy-first, self-hosted incident investigator and reliability-testing toolkit for conventional and AI applications (Revision 1.3).

## Architecture Overview

- **`apps/core-api` (Java 21 / Spring Boot 4.2 / Spring Security 7):** Control plane owning identity, project/environment/service isolation, Flyway migrations (`V1`–`V3`), SSRF-safe HTTP/Prometheus/Loki/pinned-Git connectors, deterministic detection rules, incident fingerprint grouping, PostgreSQL transactional outbox + RabbitMQ quorum-queue job dispatch with epoch-fenced leases, default-deny Evidence Gateway (`SecretRedactor`), deterministic Assertion Engine, sanitized JSON Incident Capsules, and `/api/v1/doctor`.
- **`apps/intelligence` (Python 3.14 / FastAPI):** Bounded investigation coordinator, MCP server (`mcp==2.3.0` `MCPServer` registering 6 read-only evidence tools), AG-UI lifecycle tracker (`ag-ui-protocol==1.0.0`), BYOLLM provider policy (`none`, local `ollama`, approved `openai`), A2A client, and explicit G0 deterministic stub fixture (`POST /internal/v1/investigations`).
- **`apps/specialist` (Python 3.14 / FastAPI / `a2a-sdk==1.4.0`):** Independently deployed A2A specialist exposing `/.well-known/agent.json` and `/a2a/v1/tasks/*` with narrower `source`-only evidence scope.
- **`apps/dashboard` (React 19 / TypeScript / Vite):** Engineering workstation covering Sign-in, Overview, Services, Connections & Deployments, Incidents & Investigation, Test Lab & Capsules, and Settings/Model Policy/Audit/Doctor.
- **`integrations/`:** Synthetic PayCore stub (`integrations/paycore-stub/app.py`) and synthetic Python support-agent demo (`integrations/demo-agent/agent_demo.py`).
- **`benchmarks/`:** 20-scenario synthetic evaluation harness (`benchmarks/run_eval.py`).
- **`tools/`:** Standalone sanitized capsule validator (`tools/capsule_validate.py`).

## Build & Verification Commands

```bash
# Java unit & security tests (excludes Docker and PG-integration tests)
make test-java

# Java real PostgreSQL 16.6 Spring Boot & security E2E suite (requires local PG on 127.0.0.1:55432)
make test-pg-integration

# Multi-process backend E2E demo (boots isolated PostgreSQL 16.6 + specialist + intelligence + core-api)
make demo-backend

# Full Docker Compose stack E2E (PostgreSQL + RabbitMQ + Prometheus + Loki + PayCore stub + restart recovery)
/home/yesh/Projects/agentic/apps/intelligence/.venv/bin/python tools/verify_compose_stack.py

# Java real PostgreSQL + RabbitMQ Testcontainers integration test (requires Docker access)
make test-java-integration

# Deterministic backend load & crash-recovery benchmark (no LLM spend)
make perf-bench

# Live-model evaluation (opt-in; requires AGENTLENS_LLM_PROVIDER + model / API key)
make test-live-eval

# Python intelligence + specialist tests
apps/intelligence/.venv/bin/pytest -v apps/intelligence/tests
PYTHONPATH=apps/specialist/src apps/intelligence/.venv/bin/pytest -v apps/specialist/tests

# Dashboard build & unit tests
npm --prefix apps/dashboard run build
npm --prefix apps/dashboard test

# 20-scenario synthetic benchmark
PYTHONPATH=apps/intelligence/src:apps/specialist/src apps/intelligence/.venv/bin/python benchmarks/run_eval.py
```

## Known Limitations

- Live model qualification (`ollama` / `openai`), live-LLM scenario demonstrations, and `make test-live-eval` require an operator-configured local Ollama daemon or approved `OPENAI_API_KEY`; without an LLM, monitoring, evidence inspection, deterministic assertions, and capsules operate normally.
- Browser-level Playwright UI E2E was outside the backend closure sprint scope (`apps/dashboard` unit tests and `vite build` exist).
