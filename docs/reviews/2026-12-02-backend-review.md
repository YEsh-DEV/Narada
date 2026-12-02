# Independent backend review

Reviewed HEAD 3bdf32b. This is a focused source review, not certification of every requirement.

## Independently executed verification

`newgrp docker` child shell, then `make test-java test-java-integration test-python`:
- Java unit/security: 19 passed, zero failures/errors/skips.
- PostgreSQL 18.7 and RabbitMQ 4.4.1 Testcontainers: 1 integration method passed, zero failures/errors/skips. This is one multi-scenario test, not exhaustive recovery coverage.
- Intelligence: 27 passed; specialist: 3 passed. Dependency deprecation warnings remain.
- `git fetch origin`: main is eight commits ahead, zero behind; implementation commits unpushed.
- Working tree clean before this review; no tracked .env, target, venv or node_modules paths found. This filename check is not a comprehensive secret scan.

## Findings requiring closure

1. HIGH: InvestigationDispatcher.process calls jobs.complete before jobs.saveReport in separate database operations. If report persistence fails after completion, fail cannot transition the terminal job back to retry. A durable result remains in jobs.result, but the dedicated report and terminal progress may be absent permanently. Commit fenced finalization, report and terminal event atomically; test injected failure between writes.
2. HIGH: Specialist receives the general internal gateway credential. Its source-only restriction is a caller-supplied callerClasses field, not a distinct identity enforced by Java. Compromised specialist code can use the broad credential directly. Introduce independently authenticated narrower grants and test rejected widening. Shared secret task lookup/cancellation also needs job-specific ownership.
3. MEDIUM: CI unit command excludes integration only, so pg-integration is included and defaults to localhost:55432 without a CI PostgreSQL service. Provision that database explicitly or run the separate suite with a documented harness. Do not silently remove its coverage.
4. MEDIUM: A2A client uses custom httpx endpoints and protobuf parsing. Passing these tests proves paired-service behavior, not interoperability with the official SDK transport. Validate discovery and send/get/cancel with an independent compatible SDK client; cancellation currently changes already-completed tasks to canceled.
5. MEDIUM: Qualification timeout test times asyncio.sleep; malformed-output check validates a fixed malformed string. These test local primitives, not provider transport timeout/retry behavior. Tool check verifies emitted names but does not execute a complete tool-response round trip. Preserve separate live capability and local policy evidence.
6. MEDIUM: Python top-level pins have no transitive lock; CI actions use mutable version tags. Reproducible clean builds, dependency/license/security scanning and release artifact checks remain outstanding.
7. Resource limits: specialist task dictionary has no eviction, request body cap or scoped retrieval; add bounded retention and authorization tests.

## Implemented work present

Java identity/registry, health polling, connectors, incidents, outbox/jobs, evidence, assertions, capsules and diagnostics; Python coordinator, provider policies, MCP tools, specialist service and progress schema; Compose/demo/benchmark scripts; dashboard (not reviewed visually in this sprint).

AGY reports Compose monitoring/restart checks, local PostgreSQL HTTP E2E and load measurements. These were not rerun in this review and must remain attributed to AGY. Live-model qualification and live diagnosis evaluation remain unavailable. Passing deterministic benchmark results are not live model accuracy.

## Git quality

Recent fixes are logically separated by Java, AI, Compose and operations. Initial Java commit adds 6,199 lines across 55 files: too broad for feature-sized review. Preserve history; make subsequent fixes smaller with relevant test evidence. No force-push or stable release tag. Push status is not release readiness.

## Hardening follow-up: atomic finalization

`JobStore.finalizeInvestigation` now commits the fenced terminal job state, report and
`RUN_FINISHED` event using one JDBC transaction. Report/event trigger failures roll back
all effects and leave the lease retryable. `InvestigationDispatcher` ACKs only after
this operation returns or a durable failure transition is recorded. Duplicate results
write nothing; this is not exactly-once external execution.

Verification: `make test-java` (19 passed), `make test-java-integration` (9 passed,
no skips; eight atomic-finalization cases plus the RabbitMQ pipeline). Logs during this
run: `/tmp/agentlens-atomic-tests.log` and `/tmp/agentlens-atomic-integration.log`.
Reproduction exercise: run the integration suite and inspect the two rejecting PostgreSQL
trigger tests in `AtomicFinalizationIntegrationTest`; removing either transactional write
must make the rollback assertions fail.

## Hardening closure: specialist grants, A2A 1.0, qualification boundaries & CI

All seven findings in this review have now been addressed in code and verified against local PostgreSQL, RabbitMQ Testcontainers, multi-process backend E2E, and 8-container Compose:
1. **Atomic finalization (HIGH):** Closed in commit `b532356` (`JobStore.finalizeInvestigation` + `AtomicFinalizationIntegrationTest` 8/8).
2. **Specialist identity & task-scoped grants (HIGH):** Closed via `V4__specialist_grants.sql`, `SpecialistGrantService`, `SpecialistGrantController`, `ROLE_SPECIALIST` in `MachineAuthFilter` / `SecurityConfiguration`, removal of shared internal secrets from `specialist`, and `SpecialistGrantIntegrationTest` (3/3).
3. **CI database provisioning & separated commands (MEDIUM):** Closed in `.github/workflows/ci.yml` (`postgres:18.7-bookworm` service + `-DexcludedGroups=integration,pg-integration`, separate `pg-integration`, `integration`, `intelligence`, `specialist`, `benchmark`, `verify-compose`, and `dashboard` jobs) and `Makefile`.
4. **Genuine A2A 1.0 SDK interoperability & cancellation (MEDIUM):** Closed in `apps/intelligence/.../a2a_client.py` + `apps/specialist/.../app.py` (`a2a-sdk==1.4.0` `HTTP+JSON` `1.0` `A2ACardResolver` + `RestTransport`, terminal non-cancellation `409`, task ownership validated via Java).
5. **Qualification transport & tool round-trip coverage (MEDIUM):** Closed in `apps/intelligence/.../qualification.py` + `test_qualification_transport.py` (`ToolMessage` multi-turn round trip, loopback `ThreadingHTTPServer` timeout/connection/malformed-JSON/bounded-retry probes, and `live` vs `deterministic_fixture` mode separation).
6. **Lockfiles & supply chain (MEDIUM):** Closed via SHA-256 `requirements.lock` files, pinned CI Action SHAs, `.github/workflows/security.yml` (Trivy `vuln,secret,license` + CycloneDX SBOM), `docs/SUPPLY_CHAIN.md`, and `THIRD_PARTY_NOTICES.md`. Live CI Action / Trivy container scans remain to run in GitHub Actions or once `trivy` is installed locally.
7. **Specialist resource limits:** Closed with streamed pre-parse `16384`-byte body guard (`413`), `max_active=8` (`429`), `max_retained=128`, `retention_seconds=120.0` reaper, `deadline_seconds=8.0`, and per-grant task ownership (`apps/specialist/tests/test_specialist_a2a.py`). Ephemeral in-memory task retention across restarts is documented in `docs/OPERATIONS.md`.

Remaining unverified scope: live LLM qualification and live-model evaluation (`V1-F06`, `V1-F10`, `V1-F11`, `V1-F18` live portions), blocked solely by absence of local Ollama or `OPENAI_API_KEY`.
