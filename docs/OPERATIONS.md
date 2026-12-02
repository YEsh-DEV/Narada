# Operations Guide: Install, Upgrade, Backup & Restore

## 1. Fresh Installation (Docker Compose)

1. Copy `.env.example` to `.env` and populate strong random values for `POSTGRES_PASSWORD`, `RABBITMQ_PASSWORD`, and `AGENTLENS_INTERNAL_BEARER_SECRET` (>= 32 chars). Specialist source evidence uses Java-issued ephemeral task capabilities (`V4__specialist_grants.sql`), not a static shared secret.
2. Generate a BCrypt cost-12 hash for your bootstrap admin password and set `AGENTLENS_BOOTSTRAP_HASH`.
3. Start the core stack:
   ```bash
   docker compose -f infrastructure/compose.yaml --env-file .env up -d --build
   ```
   Optional synthetic monitoring/demo profile:
   ```bash
   docker compose -f infrastructure/compose.yaml --profile demo --env-file .env up -d --build
   ```
4. Access the dashboard strictly over loopback `http://127.0.0.1:3000`. Use TLS termination (`COOKIE_SECURE=true`) for any non-loopback deployment.

## 1A. Self-Hosted LLM Topologies (Linux & Compose)

AgentLens remains completely operational without any LLM (health probes, Prometheus/Loki telemetry, incidents, deterministic assertions, and JSON capsules continue working). AI investigations stay unavailable (`make test-live-eval` exits `2`, `/internal/v1/providers/qualify` returns `503`) until explicitly configured and qualified.

To prevent DNS-rebinding SSRF, `ProviderConfig` requires either `https://api.openai.com/v1` (with `AGENTLENS_LLM_HOSTED_EGRESS_APPROVED=true` and `OPENAI_API_KEY`), `https://generativelanguage.googleapis.com` (with `AGENTLENS_LLM_HOSTED_EGRESS_APPROVED=true` and `GEMINI_API_KEY`), or an explicit private/loopback IPv4/IPv6 origin (`http://<ip>:<port>`) for Ollama. Inside `infrastructure/compose.yaml`, `postgres`, `rabbitmq`, and `specialist` stay strictly on the `internal: true` `backend` network, while `intelligence` attaches to `[backend, llm_egress]` so approved model traffic can route out without exposing `intelligence` on host ports. Note: `llm_egress` provides Docker bridge routing only (not a stateful destination firewall); strict destination/classification allowlisting is enforced at the Java `ModelPolicyController` / `EvidenceGateway` and Python `ProviderConfig` layers, and production deployments may add host egress firewall rules to `generativelanguage.googleapis.com` / `api.openai.com` if required.

1. **Non-Compose host run + Host Ollama:** Set `AGENTLENS_LLM_ENDPOINT=http://127.0.0.1:11434`.
2. **Docker Compose + Host Ollama (Linux):** Inside a container, `127.0.0.1` refers to the `intelligence` container itself — not the host. Bind Ollama to the Docker bridge IP (e.g. `OLLAMA_HOST=172.17.0.1:11434`) or host LAN IP and configure `AGENTLENS_LLM_ENDPOINT=http://172.17.0.1:11434` (still a pinned private IP).
3. **Docker Compose + Containerized Ollama or Private LAN Server:** Attach an Ollama container on a pinned private IPv4 or set `AGENTLENS_LLM_ENDPOINT=http://<private-lan-ip>:11434` (reachable over `llm_egress`).
4. **Docker Compose + Approved Hosted Gemini:** Set `AGENTLENS_LLM_PROVIDER=gemini`, `AGENTLENS_LLM_MODEL=gemini-2.5-flash`, `AGENTLENS_LLM_ENDPOINT=https://generativelanguage.googleapis.com`, `AGENTLENS_LLM_HOSTED_EGRESS_APPROVED=true`, `AGENTLENS_LLM_SYNTHETIC_ONLY=true`, and pass `GEMINI_API_KEY` solely via runtime environment / non-committed `.env` (do not set a conflicting `GOOGLE_API_KEY`).
5. **Docker Compose + Approved Hosted OpenAI:** Set `AGENTLENS_LLM_PROVIDER=openai`, `AGENTLENS_LLM_MODEL=gpt-4o-mini`, `AGENTLENS_LLM_ENDPOINT=https://api.openai.com/v1`, `AGENTLENS_LLM_HOSTED_EGRESS_APPROVED=true`, and pass `OPENAI_API_KEY` solely via runtime environment / non-committed `.env`.

## 2. Diagnostics (`Doctor`)

Sign in and query `GET /api/v1/doctor` (or check Settings & Audit in the UI) to verify PostgreSQL connectivity, applied Flyway migration count, RabbitMQ reachability, intelligence `/healthz`, and presence (never values) of internal secrets and Git allowed roots.

## 3. Backup & Restore

- **PostgreSQL (authoritative state):**
  ```bash
  docker compose -f infrastructure/compose.yaml exec -T postgres pg_dump -U narada -Fc narada > agentlens-backup.dump
  ```
  Restore into a stopped `core-api` environment:
  ```bash
  docker compose -f infrastructure/compose.yaml exec -T postgres pg_restore -U narada -d narada --clean --if-exists < agentlens-backup.dump
  ```
- **RabbitMQ:** Ephemeral dispatch queue; on recovery after restore, `InvestigationDispatcher.recoverExpiredLeases()` and `relayOutbox()` reconcile pending/due jobs from PostgreSQL.

## 4. Upgrades & Rollback Limits

- Flyway migrations (`V1`–`V5`) are forward-only (`apps/core-api/src/main/resources/db/migration/`). Always take a `pg_dump` backup before upgrading container tags; rolling back across a schema migration requires restoring the pre-upgrade dump.
- Note: Specialist task state (`apps/specialist`) is bounded in-memory (`max_active=8`, `max_retained=128`, `retention_seconds=120.0`) and does not survive specialist process restart; authoritative investigation reports and evidence live in PostgreSQL.
