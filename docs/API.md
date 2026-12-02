# AgentLens V1 Backend API Reference

All operator endpoints use `HttpOnly` session cookies (`JSESSIONID`) plus CSRF header verification (`GET /api/v1/csrf`). Machine endpoints authenticate via scoped project API keys (`Authorization: Bearer <key>` or `X-AgentLens-Api-Key`). Internal service-to-service endpoints use `AGENTLENS_INTERNAL_BEARER_SECRET`.

## 1. Authentication & Sessions

- `GET /healthz` — Public liveness check (`200 {"status":"UP"}`).
- `GET /api/v1/csrf` — Returns `{"token":"...","headerName":"X-CSRF-TOKEN"}`.
- `POST /api/v1/login` — Body `{"username":"...","password":"..."}` with CSRF header; rotates `JSESSIONID` and CSRF token.
- `GET /api/v1/session` — Returns `{"username":"..."}` (`401` if unauthenticated).
- `POST /api/v1/logout` — Clears session (`204`).

```bash
curl -sS -c cookies.txt http://127.0.0.1:8080/api/v1/csrf > csrf.json
CSRF=$(jq -r .token csrf.json)
curl -sS -b cookies.txt -c cookies.txt -H "Content-Type: application/json" -H "X-CSRF-TOKEN: $CSRF" \
  -d '{"username":"demo_admin","password":"..."}' http://127.0.0.1:8080/api/v1/login
curl -sS -b cookies.txt -c cookies.txt http://127.0.0.1:8080/api/v1/csrf > csrf.json
```

## 2. Projects, Memberships, Services, Deployments & API Keys

- `GET /api/v1/projects`, `POST /api/v1/projects` (`{"name":"PayCore Demo"}`)
- `GET /api/v1/projects/{projectId}/members` (`VIEWER`), `PUT /api/v1/projects/{projectId}/members` (`OWNER`, `{"username":"...","role":"OWNER|EDITOR|VIEWER"}`), `DELETE /api/v1/projects/{projectId}/members/{username}` (`OWNER`, protects last `OWNER` with `409`)
- `GET /api/v1/projects/{projectId}/services`, `POST /api/v1/projects/{projectId}/services` (`{"name":"paycore-api","environment":"staging"}`)
- `GET /api/v1/projects/{projectId}/deployments` (supports optional `serviceId` & `environment`), `POST /api/v1/projects/{projectId}/deployments` (`{"serviceId":"...","environment":"staging","deliveryId":"...","repoId":"paycore","commitSha":"<40-hex>","provenance":"github-actions"}`)
- `POST /api/v1/deployments` — Scoped machine deploy webhook (`DEPLOY` API key).
- `GET /api/v1/projects/{projectId}/dependencies`, `POST /api/v1/projects/{projectId}/dependencies`
- `GET /api/v1/projects/{projectId}/api-keys`, `POST /api/v1/projects/{projectId}/api-keys` (`{"name":"...","scope":"INGEST|DEPLOY|READ"}`), `DELETE /api/v1/projects/{projectId}/api-keys/{keyId}`
- `GET /api/v1/projects/{projectId}/audit` — Scoped audit trail.

## 3. Connectors (SSRF-Safe HTTP, Prometheus, Loki, Pinned Git)

- `GET /api/v1/projects/{projectId}/connections`
- `POST /api/v1/projects/{projectId}/connections` — `OWNER` required. Rejects non-HTTP schemes, obfuscated numeric IPs, IMDS (`169.254.169.254`, `fd00:ec2::`), and private/ULA/CGNAT IPs unless `allowPrivateNetwork:true`.
- `POST /api/v1/projects/{projectId}/connections/{connectionId}/check` — Executes SSRF-safe probe/query, records observation, and evaluates rules.
- `PATCH /api/v1/projects/{projectId}/connections/{connectionId}` (`OWNER`, `{"enabled":true|false}`), `DELETE /api/v1/projects/{projectId}/connections/{connectionId}` (`OWNER`).

## 4. Detection Rules, Incidents & Machine Intake

- `GET /api/v1/projects/{projectId}/rules` (optional `serviceId`, `environment`), `POST /api/v1/projects/{projectId}/rules` — Supports `HEALTH_CONSECUTIVE`, `HTTP_ERROR_RATE`, `LATENCY_P95`, `AGENT_RETRY_LOOP`.
- `PATCH /api/v1/projects/{projectId}/rules/{ruleId}` (`{"config":...,"enabled":true|false,"cooldownSeconds":300}` — increments `version`), `DELETE /api/v1/projects/{projectId}/rules/{ruleId}`.
- `POST /api/v1/projects/{projectId}/services/{serviceId}/evaluate?environment=staging` — Returns `404` when `(projectId, serviceId, environment)` is missing.
- `GET /api/v1/projects/{projectId}/incidents` (supports optional `status`, `severity`, `serviceId`, `environment`, `q`, `cursor`, `limit`), `POST /api/v1/projects/{projectId}/incidents`, `GET /api/v1/projects/{projectId}/incidents/{incidentId}`, `PATCH /api/v1/projects/{projectId}/incidents/{incidentId}` (`{"status":"OPEN|ACKNOWLEDGED|RESOLVED","version":0}`).
- `POST /api/v1/webhooks/alerts` — Scoped `INGEST` API key + optional `X-AgentLens-Signature` HMAC-SHA256.
- `POST /api/v1/agent-runs` (machine `INGEST` key) and `POST /api/v1/projects/{projectId}/agent-runs` (user session).

## 5. Investigation Jobs, Evidence Gateway & AG-UI SSE

- `POST /api/v1/projects/{projectId}/incidents/{incidentId}/investigations` — Returns `202 {"id":"...","jobId":"...","state":"QUEUED"}` with optional `Idempotency-Key` UUID header.
- `GET /api/v1/projects/{projectId}/jobs` (optional `incidentId`, `state`, `limit`), `GET /api/v1/projects/{projectId}/jobs/{jobId}`, `GET /api/v1/projects/{projectId}/jobs/{jobId}/report`.
- `POST /api/v1/projects/{projectId}/jobs/{jobId}/cancel` — Cooperative cancellation (`QUEUED`/`RUNNING`/`RETRY_WAIT` -> `CANCELLED`).
- `GET /api/v1/projects/{projectId}/jobs/{jobId}/events?afterSeq=0` — SSE stream supporting `Last-Event-ID` reconnect + `SNAPSHOT`.
- `GET /api/v1/projects/{projectId}/jobs/{jobId}/evidence` — Bounded persisted `evidence_snapshots` for a job.
- `POST /internal/v1/evidence/query` — Coordinator-only (`ROLE_INTERNAL`) Evidence Gateway verifying active `lease_epoch` and `model_policies.permitted_classes`.
- `POST /internal/v1/specialist-grants` & `POST /internal/v1/specialist-grants/revoke` — Coordinator-only (`ROLE_INTERNAL`) endpoints issuing/revoking short-lived (2-minute, max 16 per job epoch) SHA-256-hashed task capabilities restricted strictly to `evidence_class='source'` (`read_revision_file`) and assigned `(project_id, service_id, environment, job_id, task_id, lease_epoch, source_path)`.
- `POST /internal/v1/specialist-grants/validate` & `POST /internal/v1/specialist-evidence/query` — Specialist-only (`ROLE_SPECIALIST`) endpoints validating task capability and querying bounded `source` snapshots without trusting caller-supplied `callerClasses`.
- **Atomic finalization invariant (`JobStore.finalizeInvestigation`):** A worker cannot finalize a job without committing its fenced terminal state, durable row in `investigation_reports`, and terminal `RUN_FINISHED` row in `job_progress_events` inside one PostgreSQL transaction.

## 6. Test Lab, Capsules, Model Policy & Doctor

- `GET /api/v1/projects/{projectId}/tests`, `POST /api/v1/projects/{projectId}/tests`, `GET /api/v1/projects/{projectId}/tests/{specId}`
- `POST /api/v1/projects/{projectId}/tests/{specId}/approve` — Required before execution (`409` if unapproved).
- `POST /api/v1/projects/{projectId}/tests/{specId}/runs`, `GET /api/v1/projects/{projectId}/tests/{specId}/runs` — Evaluates `HTTP_STATUS`, `HTTP_LATENCY_MAX`, `BODY_CONTAINS`, `MAX_TOOL_CALLS`, `REQUIRED_TOOL_BEFORE`, `RUN_STATUS` (`PASS|FAIL|INCONCLUSIVE|ERROR`).
- `POST /api/v1/projects/{projectId}/incidents/{incidentId}/capsules`, `GET /api/v1/projects/{projectId}/capsules`, `POST /api/v1/projects/{projectId}/incidents/{incidentId}/capsules/import` — Sanitized canonical SHA-256 JSON capsules (`<= 256 KiB`, max nesting depth `16`, rejects `script`/`command`/`shell`/`eval`/`exec`/`hook`/`code`).
- `GET / PUT /api/v1/projects/{projectId}/model-policy` and `POST /api/v1/projects/{projectId}/model-policy/qualify` — Supports `none`, `ollama`, `openai` (`https://api.openai.com/v1`), and `gemini` (`https://generativelanguage.googleapis.com`). Enforces `hostedEgressApproved=true` (`403`/`400`) and verifies Ollama `/api/tags` + model, hosted endpoint reachability, and Python capability qualification (`503` if unreachable).
- `GET /api/v1/doctor` — Checks PostgreSQL migrations, RabbitMQ TCP (when enabled), Python intelligence `/healthz`, Git root config, `noLlmModeSupported`, and `supportedProviders`.
- Machine-readable route inventory: [contracts/v1/backend-endpoints.json](../contracts/v1/backend-endpoints.json).
