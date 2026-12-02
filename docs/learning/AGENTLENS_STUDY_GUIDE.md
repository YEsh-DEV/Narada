# AgentLens V1 Study & Architecture Guide

This guide maps every Revision 1.3 concept directly to the implemented files, classes, and tests in this repository.

## 1. End-to-End Request & Job Lifecycle

1. **Browser Session & CSRF (`SecurityConfiguration`, `SessionController`, `apps/dashboard/src/api.ts`):**
   - `api.ts` calls `GET /api/v1/csrf` before any mutating request, then sends the token header on `POST /api/v1/login`.
   - `SessionController.login(...)` authenticates via `AuthenticationManager` (`BCryptPasswordEncoder(12)`), rotates session ID (`ChangeSessionIdAuthenticationStrategy`), rotates CSRF token (`CsrfAuthenticationStrategy`), and saves `SecurityContext` via `HttpSessionSecurityContextRepository.saveContext(...)`.
   - Machine routes (`/api/v1/webhooks/alerts`, `/api/v1/deployments`, `/api/v1/agent-runs`) and internal routes (`/internal/v1/**`) are handled transiently by `MachineAuthFilter` without creating `HttpSession`s.
2. **Detection & Incident Grouping (`DetectionRules`, `DetectionService`, `IncidentStore`, `MachineIntakeController`):**
   - `DetectionRules` evaluates `HEALTH_CONSECUTIVE`, `HTTP_ERROR_RATE`, `LATENCY_P95`, and `AGENT_RETRY_LOOP`, returning `TRIGGERED`, `CLEAR`, or `UNKNOWN` (missing/incomplete data never equals healthy).
   - `IncidentStore.recordAlertAndGroup(...)` deduplicates `alerts(project_id, event_id)` and atomically upserts active incidents via PostgreSQL partial unique index `incidents_active` (`WHERE status <> 'RESOLVED'`).
3. **Durable Job, Transactional Outbox & RabbitMQ (`V1__jobs.sql`, `JobStore`, `RabbitTransport`, `InvestigationDispatcher`):**
   - `JobStore.create(...)` inserts into `jobs` and `outbox` in one JDBC transaction.
   - `InvestigationDispatcher.relayOutbox()` claims due outbox rows via `FOR UPDATE SKIP LOCKED` (`JobStore.reserveOutbox`), publishes persistent notifications with `confirmSelect()` + `waitForConfirmsOrDie` + `mandatory=true` return check (`RabbitTransport.publish`), and marks `published_at`.
   - The consumer thread claims a fenced lease (`JobStore.claim`: increments `attempt` and `lease_epoch`), renews `lease_until` every 20s, invokes `PythonFixtureClient`, appends intermediate progress steps, and commits report + terminal `RUN_FINISHED` event + terminal job state atomically via `JobStore.finalizeInvestigation(...)` (enforcing the invariant that no completed investigation exists without its durable report and `RUN_FINISHED` event) before sending RabbitMQ `basicAck`. Unparseable broker frames are rejected (`basicReject(tag, false)`) to `agentlens.jobs.dead.v1`.
4. **Evidence Gateway, Specialist Grants, MCP, A2A & AG-UI (`EvidenceGateway`, `SpecialistGrantService`, `SecretRedactor`, `mcp_tools.py`, `a2a_client.py`, `apps/specialist/src/agentlens_specialist/app.py`, `coordinator.py`, `agui.py`):**
   - `EvidenceGateway.query(...)` enforces active `lease_epoch`, tool allowlist, project `model_policies.permitted_classes`, secret redaction (`SecretRedactor.redact`), and audit logging before persisting `evidence_snapshots` (ignoring any caller-supplied `callerClasses`).
   - For A2A delegation, Java `SpecialistGrantService` (`V4__specialist_grants.sql`) mints short-lived 256-bit SHA-256-hashed capabilities scoped to `(project, service, environment, job, task_id, lease_epoch, 'source', path)`. `MachineAuthFilter` maps them strictly to `ROLE_SPECIALIST`, isolating specialist access to `/internal/v1/specialist-grants/validate` and `/internal/v1/specialist-evidence/query`.
   - Python coordinator (`coordinator.py`) registers the 6 tools on `mcp.server.mcpserver.MCPServer` (`mcp==2.3.0`), discovers and invokes `apps/specialist` via official `a2a-sdk==1.4.0` A2A `1.0` (`HTTP+JSON`) `A2ACardResolver` + `RestTransport` (with bounded active/retained tasks, TTL reaper, body cap, and terminal non-cancellation `409`), emits public `ag-ui-protocol==1.0.0` events (`RUN_STARTED`, `STEP_STARTED`, `STEP_FINISHED`, `STATE_SNAPSHOT`, `RUN_FINISHED`, `RUN_ERROR`), and verifies every report claim via `reports.validate_references(...)`.
5. **Connectors, Assertions & Capsules (`SsrfSafeHttpClient`, `ObservabilityQueryAdapter`, `PinnedGitReader`, `AssertionEngine`, `CapsuleService`):**
   - `SsrfSafeHttpClient` pins validated IPs inside Apache HttpClient 5's `DnsResolver` with `disableRedirectHandling()`.
   - `ObservabilityQueryAdapter` uses fixed PromQL/LogQL templates only; `PinnedGitReader` verifies `allowed-roots`, 40-char hex SHAs, and rejects symlinks (`120000`) and traversal.
   - `AssertionEngine` evaluates `HTTP_STATUS`, `HTTP_LATENCY_MAX`, `BODY_CONTAINS`, `MAX_TOOL_CALLS`, `REQUIRED_TOOL_BEFORE`, and `RUN_STATUS` into `PASS`/`FAIL`/`INCONCLUSIVE`/`ERROR`.
   - `CapsuleService` exports/validates canonical SHA-256 JSON capsules (`<= 256 KiB`) while blocking executable keys.

## 2. Interview Q&A Checkpoints

1. **Why use PostgreSQL `lease_epoch` fencing when RabbitMQ already has manual `basicAck`?**
   If a worker stalls (e.g., long GC or network partition), `JobStore.recover()` can re-queue the job after `lease_until` expires and a second worker claims it at `epoch + 1`. When the stalled worker wakes up, `UPDATE ... WHERE lease_epoch = ?` updates 0 rows, preventing stale results from overwriting the new attempt.
2. **Why does `SsrfSafeHttpClient` use Apache HttpClient 5 `DnsResolver` instead of pre-checking `InetAddress.getAllByName()` before `java.net.http.HttpClient`?**
   Pre-checking before `java.net.http.HttpClient.send()` leaves a TOCTOU DNS-rebinding window because JDK `HttpClient` resolves the hostname again internally. Hooking `DnsResolver` inside `PoolingHttpClientConnectionManagerBuilder` validates the exact IP used for socket connect while keeping HTTP `Host` and TLS SNI intact, while `validateUri` rejects decimal/hex/octal obfuscated IP literals before DNS runs.
3. **Why does `SsrfSafeHttpClient.isBlockedAddress` check `(b0 & 0xFE) == 0xFC` manually?**
   In Java 21, `Inet6Address.isSiteLocalAddress()` checks only deprecated `fec0::/10` and returns `false` for RFC 4193 IPv6 Unique Local Addresses (`fc00::/7`).
4. **Why verify `validate_references(report, collected)` in Python and Java even when using structured output?**
   Structured output guarantees JSON shape, not truthfulness; a model or indirect prompt injection can emit a schema-valid `Claim` referencing `"invented-id"`. Independent set-inclusion checking in both Python (`reports.py`) and Java (`EvidenceGateway.verifyReportReferences`) turns ungrounded reports into `INCONCLUSIVE`.
5. **Why must `MachineAuthFilter` use `SecurityContextHolder.createEmptyContext()` instead of mutating `SecurityContextHolder.getContext()` in place?**
   If a browser client holds a valid `JSESSIONID` and sends a machine bearer token, mutating the existing `SecurityContext` overwrites the `Authentication` inside the user's `HttpSession` object reference. Creating an isolated empty context and restoring the authenticated user context after `chain.doFilter` keeps session identity intact across mixed requests.
6. **How does AgentLens enforce safety when using hosted Gemini (`gemini`) vs local Ollama?**
   Java `ModelPolicyController` (`V5__gemini_provider_policy.sql`) and Python `ProviderConfig` (`providers.py`) allow `https://generativelanguage.googleapis.com` **only** when `hosted_egress_approved=true` and `GEMINI_API_KEY` is configured cleanly (`config.py` rejects conflicting `GEMINI_API_KEY` + `GOOGLE_API_KEY` rather than guessing). Qualification checks send credentials in `x-goog-api-key` headers (never URL query strings), DeepAgents `AllowedToolMiddleware` exposes only AgentLens's 6 read-only evidence tools (blocking built-in shell/fs tools and never attaching Google Search or code execution tools), `max_retries=2` + `max_output_tokens=2048` + `timeout=30.0` bound retries/cost, and `classify_provider_error` turns `429`/quota/`401` errors into explicit categories rather than silent fallback.

## 3. Guided Owner Exercise

Run `make demo-backend` to boot isolated PostgreSQL 16.6, `specialist`, `intelligence`, and `core-api` and inspect [tools/demo_backend.py](../../tools/demo_backend.py) alongside [docs/API.md](../API.md) to trace both the PayCore health outage (Scenario A) and support-agent retry loop (Scenario B) end-to-end.
