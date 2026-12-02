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

- Flyway migrations (`V1`–`V4`) are forward-only (`apps/core-api/src/main/resources/db/migration/`). Always take a `pg_dump` backup before upgrading container tags; rolling back across a schema migration requires restoring the pre-upgrade dump.
- Note: Specialist task state (`apps/specialist`) is bounded in-memory (`max_active=8`, `max_retained=128`, `retention_seconds=120.0`) and does not survive specialist process restart; authoritative investigation reports and evidence live in PostgreSQL.
