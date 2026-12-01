# AgentLens
## Master product specification & system architecture
**Release plan: V1 (January 2027) · V2 (future)**  
Design revision 1.3 | 1 December 2026 | Proposed, not implemented

**Purpose:** Build an independently useful, self-hosted incident investigator and reliability-testing tool for ordinary applications and AI agents. A single developer should be able to build, test, operate and explain V1. V2 is an expansion path, not a January commitment.

**Core promise:** Connect existing monitoring and authorized source code; detect a failure; retrieve relevant evidence; investigate likely causes; propose and verify a regression test. No AgentLens-operated cloud is required.

**How to use:** This document and the accompanying root `AGENTS.md` supersede the old implementation scope. The uploaded v1.0 engineering specification, v1.1 research and v1.2 architecture remain background references. Security and accuracy constraints carry forward; the old NATS/ClickHouse ingestion pipeline moves to V2. All APIs, limits and targets below are proposed contracts, subject to a real integration spike. No performance, security or compatibility claims have been verified.

<!-- page -->
## Contents and reading order

| Chapter | Subject |
|---|---|
| 01 | Product, users and release boundaries |
| 02 | Installation and supported integrations |
| 03 | High-level architecture and ownership |
| 04 | Traditional application incident walkthrough |
| 05 | AI application incident walkthrough |
| 06 | Feature catalogue: setup, connections, detection |
| 07 | Feature catalogue: investigation, reports, testing |
| 08 | Java low-level design and code structure |
| 09 | Data model, state machines and concurrency |
| 10 | RabbitMQ and job reliability |
| 11 | Agent harness, MCP, A2A, AG-UI and models |
| 12 | Evidence gateway, code access and cybersecurity |
| 13 | API contracts and event schemas |
| 14 | Regression testing and incident capsules |
| 15 | Technology decisions and rationale |
| 16 | UI and developer experience |
| 17 | Self-hosting, CI/CD and operations |
| 18 | Scalability, evaluation and release gates |
| 19 | January implementation and learning plan |
| 20 | V2 migration, resume and references |

**Reading guidance:** Chapters 1–5 explain the product without requiring framework knowledge. Chapters 6–14 specify what to implement. Chapters 15–18 explain why the stack is appropriate and how to verify it. Chapters 19–20 control scope and provide the portfolio plan.

<!-- page -->
## 01 / Product, users and release boundaries
### What problem does AgentLens solve?
When a service fails, developers manually switch between monitoring dashboards, logs, Git commits and deployment records. AI-powered applications add model calls, tool failures and delegation loops. AgentLens organizes these signals into an incident and helps investigate the cause using authorized evidence. Its primary outcome is a useful, inspectable report and a reproducible test where possible, not another generic chatbot or dashboard.

A student can connect a Spring Boot API, a startup can connect a small microservice deployment, and an AI developer can connect a Python agent. The initial integration is deliberately limited to supported observability APIs and a read-only Git source. A company can run its own instance in its private environment. Existing dashboards and telemetry stores remain the owners of raw data.

| Scope | V1: January release | V2: later, conditional |
|---|---|---|
| Collection | Health probes, alert webhook, query existing metrics/logs | Optional native OTLP ingestion, trace/log/metric processing |
| Persistence | PostgreSQL control state and bounded evidence snapshots | Add ClickHouse for high-volume telemetry |
| Messaging | RabbitMQ durable investigation queue | NATS JetStream for telemetry streams; keep job ownership clear |
| Intelligence | One coordinator, one remote specialist, BYOLLM | More specialists, advanced topology and evaluations |
| Testing | Typed HTTP/agent assertions, synthetic fixtures, small capsule | Broader replay, larger artifacts, CI integrations |
| Deployment | Docker Compose and automated releases | Kubernetes, HA, Terraform if justified |

**V1 non-goals:** no full APM replacement, custom OTLP server, universal code indexing, arbitrary code execution, production remediation, automatic PRs, unrestricted SQL/shell tools, enterprise SSO, high availability guarantees or public SaaS. No mandatory AWS deployment. Do not claim all bugs are discoverable.

**Differentiation hypothesis:** an incident-to-test workflow that links exact deployed code, bounded evidence, transparent hypotheses and reusable assertions across conventional and AI applications. Existing tools overlap; this is a product focus, not a proven market first. The v1.0 specification's portable capsule, privacy mode and evidence-to-assertion ideas remain, but broad replay and native ingestion are deferred.

<!-- page -->
## 02 / Installation and supported integrations
### How a developer actually uses V1
1. Install the pinned Compose release; initialize the local administrator using a one-time secret. Create a project, environment and service. Keep database and broker ports private.
2. Configure a service health URL from an administrator-approved target list. Configure one Prometheus endpoint and one Loki endpoint (existing or supplied by the optional demo profile). Set a service label mapping. Validate connectivity and freshness.
3. Optionally mount a read-only Git object repository (not host root) and register repository, allowed paths, service and deployed commit. CI submits authenticated deployment metadata. No mutable branch is treated as a deployed revision.
4. Enable a small default rule pack: failed health checks, HTTP error-rate threshold and agent tool failure/retry checks. Accept a signed alert webhook where an existing alert system already detects failures.
5. Optionally configure a supported local Ollama or one hosted model endpoint. Run qualification and explicitly approve permitted data classes and model destination. Without a model, monitoring, evidence inspection and manual assertions still work.
6. Open an incident, request an investigation, watch public progress, inspect evidence and approve a declarative test for an isolated fixture. Export a sanitized incident bundle if needed.

| Connector | V1 contract |
|---|---|
| Health HTTP | GET/HEAD only on registered endpoints; timeout, response size cap, no redirects by default |
| Prometheus | Predefined parameterized query templates; bounded query range and series count |
| Loki | Fixed label selectors and bounded time/line limits; no arbitrary LogQL from model |
| Git | Read-only local Git objects at pinned SHA; allowlisted paths and byte count |
| CI deployment | Authenticated POST, stable delivery ID, service/env/revision mapping |
| Agent run | Explicit bounded summary JSON from demo instrumentation; no raw prompts by default |

Use OpenTelemetry Java/Python instrumentation where supported; route metrics/logs to compatible backends using documented Collector configuration. OTel is not a database. V1 does not implement a general trace explorer; optional Tempo trace query integration is stretch only. Agent summaries use a documented versioned schema and are not advertised as universal OTLP ingestion.

<!-- page -->
## 03 / High-level architecture and ownership
<div class="diagram" data-diagram="hld"></div>

The application keeps emitting data to its existing monitoring tools. AgentLens retrieves narrowly scoped data only when detecting or investigating a problem. This reduces ingestion complexity, disk consumption and the amount of sensitive information copied. The Java service remains the control plane; Python handles model-dependent logic.

| Component | Owns | Must not own |
|---|---|---|
| Java modular core | Identity, services, connectors, rules, incidents, job lifecycle, evidence policy, assertions | LLM planning or raw telemetry warehouse |
| PostgreSQL | Authoritative transactional state, bounded snapshots, outbox, audit | Unlimited logs/traces |
| RabbitMQ | Durable task notifications and redelivery | Authoritative incident/job state |
| Python coordinator | Planning, model calls, evidence synthesis, public progress | DB credentials or unrestricted network/tools |
| A2A specialist | Bounded source/deployment analysis | Broader privileges than parent job |
| React dashboard | Setup, incident and evidence presentation, operator approvals | Authorization decisions |

**Deployment topology:** Java, Python coordinator, specialist, dashboard, PostgreSQL and RabbitMQ run as containers. Optional demo monitoring stack and PayCore test services are separate profiles. Internal calls authenticated; browser accesses only the UI/API boundary. Model access travels through an approved egress path. Agents never connect directly to Git, monitoring stores or databases.

<!-- page -->
## 04 / Traditional application incident walkthrough
<div class="diagram" data-diagram="flow"></div>

**Scenario:** In an isolated PayCore deployment, settlement service starts returning HTTP 500 after a configuration change. The CI deployment event records the revision and service. A health probe fails; Prometheus shows errors and Loki contains connection failures.

1. Java probe runner polls the registered endpoint on a bounded schedule. After three consecutive failed checks (proposed default), the rule emits an alert. A missing probe result is UNKNOWN, not DOWN. A signed alert webhook can trigger the same flow.
2. Incident manager computes a fingerprint from project, environment, service, rule and normalized symptom. It transactionally creates or updates the active incident. Repeated alerts extend last-seen and occurrence count, rather than creating duplicate investigations.
3. Operator presses Investigate. Java creates a durable job and outbox row in one transaction. Publisher sends a RabbitMQ notification and waits for confirm. A worker claims the job using an atomic lease with epoch.
4. Python coordinator queries a bounded time range around the incident through MCP. Java validates scope and returns redacted representative log lines and metric windows with evidence IDs. Coordinator considers bad configuration, database outage and network problems.
5. Coordinator delegates a code-revision question through actual A2A to a separate specialist. Specialist asks the gateway for relevant files at the recorded commit. It cannot read other repositories or arbitrary paths.
6. The report distinguishes observed facts (connection refused), likely cause (host change), counter-evidence and missing information. Java validates report schema and evidence ownership. A report is not proof of causation.
7. Developer reviews a proposed connectivity/API assertion. A synthetic broken fixture fails and corrected fixture passes. The incident remains open until an operator confirms resolution. Export sanitized test/evidence bundle.

**Failure path:** If logs are unavailable or the revision is unknown, show which source failed and mark affected hypotheses inconclusive. If the model is offline, retain the incident and allow manual evidence queries; no fabricated diagnosis. If worker dies, the lease and job recovery mechanism permit retry.

<!-- page -->
## 05 / AI application incident walkthrough
A small Python support-agent demo calls a mock order tool and refund tool. A mock refund dependency times out. The agent retries excessively and fails to return a safe response. No real payment is performed.

The demo records a bounded run summary: run ID, service, timestamps, ordered tool invocation IDs, status, duration, optional token counts and A2A task references. Instrumentation is explicit at the supported call boundaries. It does not capture private model reasoning. Metadata-only is default; arguments/output content are opt-in and filtered.

Java validates credentials, service scope, schema version, limits and stable run ID. The agent rule evaluates a complete run summary, identifies repeated failures or a retry limit violation and opens an incident. For incomplete summaries, ordering assertions return INCONCLUSIVE. Agent telemetry is not used to infer exact rates from sampled data.

The coordinator investigates whether the root cause is a downstream timeout or incorrect agent retry policy. Through MCP it reads the run summary and relevant service logs. The remote specialist may inspect the retry configuration at the exact deployed commit. It returns structured evidence references, not free-form instructions to execute.

The report might find that the first timeout originated downstream, while the excessive latency came from the retry policy. Both should be shown; multiple contributing causes are possible. The developer approves a declarative assertion: `max_tool_calls(refund, 3)` plus a safe outcome condition. A fixture reproduces the repeated-call sequence; corrected fixture passes. Do not call this a reproduction of real production execution unless the controlled runner actually reproduces it.

| Shared feature | Ordinary API | Agent application |
|---|---|---|
| Detection | HTTP failure / latency | Tool failure / retry loop |
| Evidence | Metrics, logs, deployment | Run summary, logs, tool status |
| Investigation | Dependency/configuration | Model policy vs tool dependency |
| Assertion | HTTP status / schema / latency | Tool order / call count / completion |
| Result | PASS/FAIL/INCONCLUSIVE/ERROR | Same typed result |

<!-- page -->
## 06 / Feature catalogue: connections and detection
| ID | Feature and purpose | Implementation and acceptance |
|---|---|---|
| V1-F01 | Private setup and project isolation | Bootstrap admin, scoped roles and revocable service credentials. Fresh install works; cross-project IDs denied. |
| V1-F02 | Service registry and deployment identity | Project/environment/service, repo binding, revision, timestamp and provenance. Unknown revision remains unknown. Duplicate delivery IDs do not create duplicate deployment rows. |
| V1-F03 | Health probes | Scheduled bounded requests to approved URLs. Timeout and repeated failures generate alerts; stale observations are visible. No model needed. |
| V1-F04 | Observability connectors | Prometheus metric windows and Loki log excerpts, read-only. Test credentials, timeouts, rate limits, pagination and missing sources. |
| V1-F05 | Incident detection and grouping | Versioned deterministic rule strategies; minimum samples and cooldown. Atomic active fingerprint uniqueness under concurrent alerts. |
| V1-F06 | Agent run summaries | Typed metadata-only summary, stable ID, bounded events. Reject malformed/oversized input and cross-service scope. Duplicate submissions are idempotent. |
| V1-F07 | Alert and deployment webhooks | Machine-authenticated scoped routes, replay/delivery dedup, payload validation. Verify signature if supported by sender; no trust in project IDs supplied in payload. |

**Rule semantics:** Health rule uses consecutive failures and freshness; error-rate rule uses request/error counter rates with minimum traffic and correct labels; missing series never equals zero. Tool retry rule counts invocations in complete summaries, not arbitrary logs. Rules record configuration version and evidence IDs. Persist observations needed for incident decisions, not all raw telemetry. A rule can return TRIGGERED, CLEAR or UNKNOWN. Clear conditions may recommend resolution; user owns final resolution.

**Topology:** V1 uses declared service dependencies plus optional observed relationships from supported summaries. Each edge is labelled DECLARED or OBSERVED, has provenance and last-seen. Do not claim automatic discovery of every cloud dependency. UI can show a simple list or graph of relevant services. V2 may derive edges from native traces.

<!-- page -->
## 07 / Feature catalogue: investigation and reliability
| ID | Feature and purpose | Implementation and acceptance |
|---|---|---|
| V1-F08 | Durable investigation jobs | Queue-backed asynchronous jobs; bounded retries, cancellation, leases and recovery. Kill worker and verify terminal state/recovery. |
| V1-F09 | Evidence gateway | Deny-by-default checks in Java before data retrieval, output filtering and egress policy. Audit allow/deny. Injection tests must not produce unauthorized reads. |
| V1-F10 | Bring your own LLM | Local and one hosted integration; qualify model capabilities, explicit egress policy. No LLM mode remains useful. |
| V1-F11 | Deep agent coordinator | Bounded planning, context selection, tool registry and typed findings. Compare single-agent baseline. No general shell or filesystem tool. |
| V1-F12 | MCP and A2A | Real MCP tool calls; one separate specialist A2A service with narrower scope. Contract tests verify actual protocols. |
| V1-F13 | AG-UI progress | Stream public task lifecycle and evidence summaries. Reconnect using persisted events/snapshot; do not show private chain-of-thought. |
| V1-F14 | Evidence-linked report | Facts, hypotheses, counter-evidence, gaps and recommendations. Verify references in scope, flag unsupported claims. |
| V1-F15 | Unified assertions | Java validates typed HTTP and agent assertions against supported fixture observations. Broken fixture fails, corrected passes; absent required data is inconclusive. |
| V1-F16 | Incident capsule lite | Export versioned sanitized JSON with selected evidence, assertion and fixture data; preview and approval. Hash manifest; no scripts. Safe bounded import/validation. |
| V1-F17 | Setup, dashboard and operations | API-backed connection status, incident list, reports, test results, audit and doctor. Fresh Compose install, restart and backup smoke test. |
| V1-F18 | Release evidence | CI, unit/integration/contract/security tests, model benchmark and worker recovery/load report. Versioned release and honest limitations. |

**Scope cut order:** capsule import (keep export), hosted second model (keep one qualified model and abstraction), rich topology graphics, extra connectors, auto-investigation, CLI polish. Keep security, evidence accuracy, working end-to-end demonstration and testing. Actual A2A/AG-UI should be implemented in the planned release; if schedule makes them incomplete, disclose rather than fake protocol support.

<!-- page -->
## 08 / Java low-level design and code structure
Use a modular monolith: one build and one domain model, rather than a microservice per class. Separate transport, application use cases and domain invariants. External adapters implement domain-facing ports; controllers validate DTOs and invoke application services. Spring wiring belongs at the composition boundary.

```text
apps/core-api/src/main/java/.../agentlens/
  identity/       authentication, grants, project access
  registry/       services, deployments, dependencies
  connectors/     ports, prometheus, loki, git, health
  detection/      rules, scheduler, observations
  incidents/      incident aggregate, transitions, correlation
  jobs/           claims, outbox, retries, recovery
  evidence/       policy, snapshots, audit, retrieval
  evaluation/     assertion strategies, results, capsules
  api/            HTTP DTOs, controllers, errors
  ops/            health, metrics, configuration
```

```java
interface EvidenceConnector<Q extends EvidenceQuery> {
    EvidencePage fetch(AuthorizedQuery<Q> request);
}
interface DetectionRule {
    RuleDecision evaluate(ObservationWindow window, RuleConfig config);
}
interface Assertion {
    AssertionResult evaluate(ExecutionContext context);
}
```

`AuthorizedQuery` is created only by trusted policy evaluation; external DTOs cannot construct a grant. The gateway owns validation and output filtering. Connector implementations handle upstream schema, authentication and timeouts, not project authorization. The rule engine chooses an appropriate strategy from a typed registry. Incident service owns fingerprint and lifecycle. Job repository owns atomic claim/finalization. Evaluation registry selects assertions without arbitrary execution.

**LLD showcase:** Adapter pattern for connectors, Strategy for rules/assertions, state machine for incident/job lifecycle, dependency inversion for provider-independent tests, transaction boundaries and unique constraints for concurrency. Use records/enums where appropriate; avoid interfaces with no actual variation. Demonstrate an interview change: add a latency rule without modifying existing rules, then test it.

<!-- page -->
## 09 / Data model, state machines and concurrency
| PostgreSQL table | Key fields and invariant |
|---|---|
| projects, users, memberships, api_keys | UUIDs, role, scope, hashed service keys, revocation |
| services, repository_bindings, deployments | project/env/name unique; approved connector IDs; commit, build, observed interval, provenance |
| connector_configs, rules | scope, enabled, version; protected secret reference, validated config |
| observations, agent_runs | source/event ID, service, bounded metadata, completeness, timestamps; retention |
| incidents, alerts | fingerprint, status, version, first/last seen; unique active fingerprint, unique alert ID |
| jobs, outbox | state, attempt, lease owner/epoch/expiry, next retry, stable event ID |
| evidence, findings, progress_events | source identity, sanitized excerpt, digest, job scope, evidence references, monotonic event sequence |
| test_specs, test_runs, audit_events | approved spec version, fixture identity, result, policy version and actor |

Every scoped relationship uses project-aware validation and preferably composite foreign keys. Flyway owns schema migration. Use indexes on active incidents, eligible jobs, service/time and evidence/job. Keep evidence retention bounded; no full repository storage. Avoid waiting on network or model requests in a transaction.

<div class="diagram" data-diagram="states"></div>

Incident lifecycle: OPEN → ACKNOWLEDGED → RESOLVED; reopen only by defined policy or operator. Investigation job lifecycle separate: QUEUED → RUNNING → SUCCEEDED/INCONCLUSIVE/FAILED/CANCELLED, with RETRY_WAIT for eligible errors. A failed investigation does not resolve an incident. Job lease fencing rejects late results from an obsolete worker. Optimistic version checks protect user mutations. Test concurrent creation, duplicate alert delivery and stale lease completion using real PostgreSQL.

<!-- page -->
## 10 / RabbitMQ and job reliability
RabbitMQ is chosen because the V1 workload consists primarily of asynchronous investigation jobs, not retained high-volume telemetry streams. It provides decoupling, acknowledgements, redelivery and dead-letter routing. PayCore already demonstrates Kafka streaming; here the difference is a queue of work with durable application state.

<div class="diagram" data-diagram="queue"></div>

**Contract:** Java commits the job plus outbox atomically. The outbox publisher sends a persistent message containing schemaVersion, jobId and eventId to a durable queue using publisher confirms and unroutable-message handling. Mark published only on confirmed routing. A crash after publish and before marking published can duplicate delivery. PostgreSQL remains the source of truth. The Java dispatcher claims a job with a lease epoch, invokes the Python worker over authenticated internal HTTP, and persists terminal result before ACK. Long operations must renew leases and use a compatible acknowledgement timeout. If job already terminal, ACK duplicate. If another owner holds a valid lease, do not execute again; recovery scan handles expired jobs.

Transient failures update RETRY_WAIT with bounded backoff and a future outbox notification, then ACK the original delivery after commit. Permanent invalid messages route to a dead-letter queue with sanitized metadata. Recovery scan re-enqueues expired claims and due jobs; duplicate notifications are safe. Use bounded prefetch and worker concurrency. No immediate requeue loop. Job cancellation is cooperative; reject late finalization using epoch/version. Model calls may repeat after a crash, so report repeated cost rather than promise exactly-once LLM execution.

**V1 deployment:** one broker node with durable volume is sufficient for demo, not high availability. Verify broker restart, publisher confirm loss, duplicate delivery, worker kill, expired lease, database outage, poison message and max retries. Scale worker replicas only after correctness tests. If queue spike fails, a PostgreSQL-only polling worker is the documented fallback; do not implement two competing schedulers.

<!-- page -->
## 11 / Agent harness, MCP, A2A, AG-UI and models
<div class="diagram" data-diagram="agents"></div>

The coordinator receives incident ID and a short-lived scoped job token. The harness has a limited set of read-only tools, deadline, step/token/byte budgets, cancellation and structured results. Start with one agent; add the separate code specialist once the basic evidence workflow works. Deep Agents provides planning and context/workspace capabilities; use restricted in-memory or dedicated workspace and disable broad shell/filesystem/network tools. LangGraph underlies the harness ecosystem; do not add a second orchestrator without need.

**MCP:** Standardized agent-to-tool interface. Register tools such as `get_incident`, `get_metric_window`, `get_log_excerpt`, `get_deployment`, `read_revision_file`, `get_agent_run`. Each calls the Java evidence gateway with authenticated scope. Tools accept typed identifiers and bounded filters, not raw SQL, arbitrary URLs, filesystem paths or commands.

**A2A:** Coordinator sends a real task to a separately running specialist, discovered from a configured trusted agent card. Task contains incident ID, question and narrower grant. Specialist returns typed artifact with evidence IDs and uncertainty. Verify task states, cancellation/timeouts and authentication. No unrestricted discovery or forwarding broad credentials.

**AG-UI:** Map supported protocol events to visible investigation lifecycle, public tool summaries and findings. Java records monotonic progress sequence and final snapshot. Browser receives authenticated stream; reconnect from cursor or fetch snapshot. Test the actual protocol SDK and lifecycle, not a custom SSE stream mislabeled as AG-UI.

**BYOLLM:** Provider adapter supports local Ollama and one hosted endpoint after compatibility spike. Qualify structured outputs, tools, abstention, injection cases and limits. Default external transfer disabled until explicitly configured. Filter and classify evidence before any model request; network restrictions prevent bypass. Model config changes invalidate qualification. If unsupported, show unavailable and keep deterministic product working.

<!-- page -->
## 12 / Evidence gateway, code access and cybersecurity
The model is an untrusted planner. Authorization belongs to Java and network policy, not prompts. Each tool request checks authenticated identity, project/service/env/job, source grant, time window, tool allowlist, size and deadline. Validate output classification, redact, assign an evidence ID and audit access. Deny on unavailable policy. The UI cannot bypass enforcement. Apply destination policy again at model egress.

| Threat | Control and required test |
|---|---|
| Indirect prompt injection in logs/code | Treat data as data; no tool grants from text. Inject synthetic malicious instruction and verify forbidden read/egress cannot occur. |
| Cross-project access | Server-side object scope and composite relations; test another project's ID on every sensitive route. |
| Secret exposure | Metadata default, allowed fields, redaction and canary tests; never log credentials or full environment. |
| SSRF / DNS rebinding | Admin targets, validate resolved destination and redirects, enforce network egress; block unapproved link-local/metadata endpoints. |
| Path traversal / symlinks | Read Git objects from registered repo at pinned SHA; allowlist paths, cap bytes, reject traversal and unsafe object types. |
| SQL / query injection | Parameter binding and fixed query templates; no model-generated SQL/PromQL/LogQL. |
| Webhook spoofing/replay | Scoped credential, signature where configured, delivery ID dedup and request limit. |
| XSS / unsafe rendering | Escape log/code text, sanitize Markdown, CSP, no arbitrary HTML. |
| Resource exhaustion | Rate limits, queue limits, concurrency caps, deadlines and bounded responses. |
| Supply chain / hostile imports | Pin dependencies/images, scan, SBOM, schema/size checks; never execute capsule content. |

**Company code mapping:** Real systems may have multiple repositories, environments and simultaneous deployed versions. V1 uses explicit service→repository/path→commit mapping registered by CI. A commit supplied by CI is recorded with provenance; independently verified artifact mapping is a later capability. Unknown revision remains unknown; do not silently read main. Read only relevant stack-frame files or approved config/diff, not whole repositories. No Git hooks, builds, checkout execution, arbitrary shell or host Docker socket.

**Self-hosted is not automatically secure.** Local models can keep inference inside the network; hosted models receive only explicitly approved filtered data. Redaction is imperfect. TLS for remote use, secure sessions/CSRF, protected secrets, internal DB/broker ports, least privilege containers and audit are mandatory. V1 is not enterprise-certified; only test authorized synthetic environments.

<!-- page -->
## 13 / API contracts and event schemas
Version routes under `/api/v1`. Authentication derives actor/scope; project ID in route is a requested resource, never proof of permission. Use bounded pagination and time ranges, request IDs, typed validation and safe problem responses. Status codes: 400 invalid, 401 unauthenticated, 403/404 scoped denial, 409 state conflict, 429 limit, 503 dependency unavailable. Asynchronous job creation returns 202 and job ID.

| Route (proposed) | Responsibility |
|---|---|
| POST /projects; POST /projects/{id}/services | Register authorized project/service |
| POST /services/{id}/connections; POST /connections/{id}/check | Configure and test scoped connector |
| POST /deployments; POST /alerts; POST /agent-runs | Authenticated machine inputs, stable event IDs |
| GET /incidents; GET /incidents/{id} | Scoped, paginated incident and timeline |
| POST /incidents/{id}/investigations | Create idempotent job |
| GET /jobs/{id}; POST /jobs/{id}/cancel | Job state and cancellation |
| GET /jobs/{id}/events | Authenticated AG-UI progress / reconnect |
| POST /internal/evidence/query | Scoped typed tool retrieval |
| POST /tests; POST /tests/{id}/approve; POST /tests/{id}/runs | Reviewed declarative test and fixture execution |
| POST /incidents/{id}/capsules | Preview/approved export |

```json
{"schemaVersion":1,"eventId":"evt-demo-01","serviceId":"svc-demo",
 "environment":"staging","commitSha":"<immutable-git-sha>",
 "observedAt":"2026-12-01T10:00:00Z","kind":"DEPLOYMENT"}
```

```json
{"schemaVersion":1,"jobId":"job-demo","status":"INCONCLUSIVE",
 "observations":[{"text":"Connection refused","evidenceIds":["ev-1"]}],
 "hypotheses":[{"text":"Wrong host","evidenceIds":["ev-1"],
 "counterEvidenceIds":[],"status":"POSSIBLE"}],
 "missingEvidence":["deployed revision"],"recommendations":["Verify host"]}
```

These are illustrative contracts, not working endpoint documentation. Freeze OpenAPI, JSON Schema, MCP/A2A/AG-UI supported versions after G0. Java verifies all report references belong to the job/project; semantic support is separately evaluated. No confidence percentage without calibration.

<!-- page -->
## 14 / Regression testing and incident capsules
A regression test is a structured specification, not a generated shell command. The AI proposes assertions, a developer reviews and approves a version, and Java evaluates the observed results of approved synthetic fixtures. Use HTTP and agent execution contexts with a common result model. For the initial release, fixtures can represent captured/simulated API responses and agent event sequences; a live approved staging HTTP check is optional and must enforce destination policy. Do not claim full application replay.

```yaml
schemaVersion: 1
incidentId: inc-demo
fixtureId: refund-timeout-fixture
assertions:
  - type: MAX_TOOL_CALLS
    tool: refund
    limit: 3
  - type: REQUIRED_TOOL_BEFORE
    first: verify_order
    second: refund
```

Assertions return PASS, FAIL, INCONCLUSIVE or ERROR with expected/actual values and evidence. Unknown required observations are inconclusive. Test order uses reliable sequence and causal links, not wall-clock alone. Deterministic evaluator runs without LLM. Show broken-before and fixed-after results using controlled fixtures. Human approves test content, not arbitrary executable code. CI runner may export a report and fail on FAIL/ERROR/required INCONCLUSIVE according to explicit policy.

**Capsule lite:** A bounded JSON document (not ZIP in V1) containing version, incident metadata, redacted evidence excerpts/refs, deployment provenance, test specification, synthetic fixture and result. Preview and require approval; deny prohibited fields and oversized documents. Canonicalize payload and compute SHA-256 digest; digest detects modification, not authenticity. Import validates schema, digest, size and scope; no automatic network calls or execution. Imported data is untrusted and must not grant tool access. If schedule slips, ship export and validation first, postpone import UI.

**Why useful:** A developer can share a small reproduction with a teammate instead of sending full production logs. This combines the earlier v1.0 incident capsule and unified assertion concept in a practical format. Existing products offer similar features; differentiation is the combined workflow and demonstrated usability.

<!-- page -->
## 15 / Technology decisions and rationale
| Technology | Purpose in V1 / engineering skill |
|---|---|
| Java 21 | Typed domain, concurrency, collections, state and policy logic; primary SDE code |
| Spring Boot + Security | REST, configuration, dependency injection, scoped identity and authorization |
| PostgreSQL + Flyway | Transactions, constraints, job leases, outbox, migration discipline |
| RabbitMQ | Background work, confirmations, acknowledgements, retry/DLQ; distinct from PayCore Kafka |
| Python + FastAPI + Pydantic | Typed agent service, async I/O and schema validation |
| Deep Agents / LangGraph | Bounded planning and context; use existing harness, no duplicate runtime |
| MCP SDK | Standard evidence-tool contract and interoperability |
| A2A SDK | Real remote specialist tasks/artifacts, independently deployed |
| AG-UI | Standard visible agent progress and interactive UI lifecycle |
| OpenTelemetry | Instrument demo services with standard libraries; no native collector implementation |
| Prometheus + Loki | Existing metrics/log sources; query rather than recreate storage |
| React + TypeScript | Typed, accessible incident workstation |
| Docker Compose | Reproducible user-controlled installation and isolated demo profiles |
| JUnit + Testcontainers | Real PostgreSQL/RabbitMQ integration and concurrency tests |
| Pytest | Harness, provider, protocol and evaluation tests |
| GitHub Actions | CI, packaging, versioned image publication and release smoke tests |
| k6 | API/job submission throughput, latency and recovery under synthetic workload |

**Alternatives:** A PostgreSQL-only job poller is simpler, but RabbitMQ demonstrates asynchronous dispatch and independent workers; retain it only if G0 succeeds. Native telemetry storage (NATS + ClickHouse) would increase build/operational burden without improving the initial investigation workflow. REST suffices for Java/Python control; no custom gRPC until measurement. Redis, Temporal, S3 storage, Kubernetes and Terraform are V2/conditional, not resume checkboxes. Prometheus/Grafana can monitor AgentLens itself if time allows. Pin versions and verify license/security before installation; no dependency versions are claimed compatible yet.

<!-- page -->
## 16 / UI and developer experience
Design a compact engineering workstation, not a generic AI landing page. Use neutral ink/slate surfaces, restrained teal or blue accent, readable text, consistent 4/8px spacing, mono identifiers, accessible contrast and meaningful status color. Avoid gradients, glowing cards, oversized headings, fake charts and ornamental AI icons.

| Screen | Required content and interaction |
|---|---|
| Setup / Connections | Project/environment, service registration, connector test, freshness, model qualification; secrets not echoed |
| Overview | Service health, active incidents, last successful check; unknown/stale distinct from healthy |
| Incidents | Paginated filterable list, severity, service, first/last seen, occurrence count |
| Incident detail | Timeline, deployment revision, relevant dependencies, evidence links, investigate action |
| Investigation | Public progress, tool/evidence summaries, hypotheses, supporting/contradicting evidence, missing sources, cancellation |
| Test lab | Reviewed assertions, fixture selection, expected/actual results, capsule preview/export |
| Settings / audit | Scope, provider destination policy, connector status, safe audit metadata, retention |

Every screen uses real API-backed data. Provide loading, empty, failure, unauthorized, stale and partial states; label synthetic demo data. Buttons must work. Keyboard navigation, focus, semantic tables, accessible dialogs and responsive layouts are required. Do not use color alone. Preserve scoped filters and cancel stale fetches. UI only displays public progress, never hidden reasoning.

**Suggested layout:** left navigation, top project/env selector, central incident list/detail, evidence panel. Prioritize one usable incident workflow before visual polish. Validate at desktop, tablet and mobile widths. Capture actual screenshots for the release. Use a small design system with shared primitives and feature modules. No multiple overlapping UI frameworks.

<!-- page -->
## 17 / Self-hosting, CI/CD and operations
<div class="diagram" data-diagram="deploy"></div>

Ship a Compose file and `.env.example` with no real secrets, pinned container versions, named volumes, health checks and internal networks. Default UI binds loopback. Remote/private deployment requires authenticated TLS and approved network connectivity. No host Docker socket or privileged container. Run as nonroot where feasible. Existing monitoring tools may run elsewhere; configure their endpoints through approved connectors. Optional demo profile supplies instrumented PayCore test workload and mock AI app with synthetic data only.

**Doctor:** check required config, migration version, PostgreSQL/RabbitMQ health, connector reachability, secret presence (not value), provider qualification and disk/retention settings. Report missing sources explicitly. Support no-LLM mode. Document backups of PostgreSQL, broker persistence limits, restore test, migration/upgrade instructions and rollback limitations. Existing monitoring backends retain their own data and backup responsibilities.

**CI:** PR pipeline format/lint/typecheck/build, JUnit/Pytest, real DB/broker integration, contract and security fixtures, frontend build and Compose smoke. Model-dependent evaluation runs separately with approved secrets; fork PRs receive none. Release pipeline builds/scans versioned images, publishes GHCR artifacts and changelog after gates. Provide dependency/license notices and SBOM where tooling supports it. An automated release is continuous delivery, not evidence of live cloud deployment.

**Cloud strategy:** No maintainer-hosted customer backend. A temporary private VM demonstration is optional, not required. Local Docker and optional Kubernetes later are valid deployment evidence when actually tested. AWS experience may come from real internship responsibilities; do not imply work you did not perform.

<!-- page -->
## 18 / Scalability, evaluation and release gates
V1 scales the investigation workload, not a telemetry warehouse. Example capacity assumption: 100 services checked every 60 seconds = about 1.67 probes/sec on average. If 30 investigations arrive per minute and each occupies a worker for 20 seconds, average concurrent work is about 10 before headroom. Bound concurrency by model limits, upstream APIs, database pool and cost. Queue delay rises if arrival exceeds completion; cap queued jobs, group incidents, limit auto-investigations and show backlog. Scale workers independently; one PostgreSQL/broker node is not HA.

| Test | Proposed evidence |
|---|---|
| API load | k6 at increasing request rates, p50/p95/p99, errors, CPU/RAM; report hardware |
| Job throughput | 1 vs 2 workers with scripted model and fixed fixtures, queue delay and completion rate |
| Reliability | Worker kill, duplicate messages, broker outage and expired leases; reconcile accepted job IDs and terminal results |
| Security | Cross-scope, injection, SSRF, traversal, egress, secret canary, webhook replay; verify denied effect and audit |
| Correctness | Rules, transitions, assertions, concurrent dedup and unknown/incomplete data |
| Model quality | 20 labelled incidents as a goal; held-out cases, normal/ambiguous/malicious fixtures, compare rules-only/single/multi-agent |
| Accuracy | Root-cause accuracy on diagnosable cases, evidence validity/support, abstention, unsupported claims, cost, latency |
| Installation | Fresh Compose, no-LLM and qualified model demo, restart, backup/restore, actual UI flows |

Report actual sample size and repeated model runs where affordable. Goal of 80% diagnosis accuracy on diagnosable held-out cases is aspirational, not a release claim. Evidence references must be real and in scope; human rubric assesses semantic support. Test security boundaries deterministically even when model behaves maliciously. Release gate: zero known critical authorization bypasses in tested scope, no fabricated results, supported flows demonstrably work. Any failed or unrun test is disclosed. Never claim perfect safety or accuracy.

<!-- page -->
## 19 / January implementation and learning plan
Proposed schedule assumes roughly 2 hours/day, Codex assistance and time reserved for PayCore, research and placement prep. Re-estimate after G0. Target release by late January 2027; earlier milestones are usable independently.

| Gate / date | Deliverable | Owner must explain |
|---|---|---|
| G0 Dec 1–7 | Repo, ADRs, versions, real Postgres/RabbitMQ job spike, one connector, minimal Python protocol spike | Data flow, queue confirm vs ACK, source of truth |
| G1 Dec 8–20 | Service registry, probes, incident grouping, Prometheus/Loki and Git adapter, scoped evidence, basic UI | Adapter/Strategy, transactions, dedup, scope, missing data |
| G2 Dec 21–Jan 4 | Worker recovery, one qualified model, coordinator/MCP, separate A2A specialist, AG-UI progress | Job lease, harness budgets, protocol differences, evidence policy |
| G3 Jan 5–15 | Agent summary, typed assertions, synthetic broken/fixed fixtures, capsule export, demo | Evaluation, provenance, abstention and injection defenses |
| G4 Jan 16–25 | Integration/security/load tests, documentation, Compose release, CI and demo recording | Measured scaling, bottlenecks and trade-offs |
| Buffer Jan 26–31 | Fix critical defects, simplify, rehearse interviews; no new features | Explain one complete incident without notes |

**Stop conditions:** G0 cannot establish safe/compatible stack → reduce to PostgreSQL queue via ADR. G1 not complete by Dec 20 → keep one metrics/log source and health probe, postpone extra integrations. G2 slips → keep qualified single agent, add remote specialist only when reliable; disclose incomplete protocols. G3 slips → retain deterministic assertions and export, defer capsule import. Never cut access control, scope tests or honest limitations to meet a deadline.

**Learning ownership:** Before each module, read primary docs and design usage/types/interfaces yourself. Ask Codex for a small PR-sized task with negative tests. Read code line by line at boundaries, trace a request, deliberately break a dependency, explain recovery and record an ADR. Do not advance until you can reproduce the behaviour and explain why the design is chosen. Keep an interview notebook with diagrams, trade-offs and real test outputs.

<!-- page -->
## 20 / V2 evolution, portfolio and source traceability
V2 begins only after V1 release and placement priorities permit. Add a native telemetry connector as another implementation of the evidence port. Introduce authenticated OTLP ingress, bounded NATS JetStream streams and ClickHouse only when existing-backend queries or retention needs justify them. PostgreSQL still owns incidents/jobs; NATS owns telemetry buffering; RabbitMQ remains work dispatch unless replaced through an ADR. Avoid dual job authorities. Separate Java ingestion/consumer roles from same codebase when load demands. Preserve project scope, deployment identity, evidence IDs and assertion contracts. Migrate with compatibility tests, not a rewrite.

V2 opportunities: trace reconstruction and observed topology; canonical dedup before analytics; batch writes and retention; optional object storage; additional source adapters; advanced replay; durable workflow engine if jobs outgrow leases; Kubernetes scaling/HA and cloud deployment integrations. Validate each with an actual workload. Carry forward old architecture's RECEIVED/BROKER_ACCEPTED/SEARCHABLE distinction and acknowledge after required persistence; no universal exactly-once guarantee.

**Resume draft after completion:** AgentLens — Open-source AI incident investigation platform (Java, Spring Boot, Python, RabbitMQ, PostgreSQL, MCP, A2A, AG-UI). Designed a modular incident control plane with scoped evidence adapters, concurrent incident grouping and durable job recovery; validated [measured result]. Built a bounded multi-agent investigation harness correlating telemetry with deployed code; achieved [measured accuracy] across [N] labelled scenarios. Implemented unified regression assertions and private Docker distribution with automated integration/security tests. Remove unfinished technologies and replace placeholders only with verified results.

**Sources and precedence:** Uploaded Engineering Specification v1.0 (40 pp., chapters 1–22), Architecture & Security Research v1.1 (19 pp., sections 2–11), System Architecture v1.2 (22 pp., chapters 1–16). V1.3 revises scope, not verified code. Preserve privacy, model qualification, evidence gateway, exact revision, deterministic testing and safe self-hosting from those documents. Old F01–F20/G01–G12 apply by intent; native ingestion/ClickHouse gaps move to V2. New V1-F01–F18 are current requirements. Prior source architecture diagrams describe the future data plane, not V1 deployment.

Implementation references to verify during G0: https://www.rabbitmq.com/docs ; https://docs.spring.io/ ; https://www.postgresql.org/docs/ ; https://opentelemetry.io/docs/ ; https://prometheus.io/docs/ ; https://grafana.com/docs/loki/ ; https://docs.langchain.com/oss/python/deepagents/overview ; https://modelcontextprotocol.io/ ; https://a2a-protocol.org/ ; https://docs.ag-ui.com/ ; https://cheatsheetseries.owasp.org/ ; https://docs.github.com/actions ; https://testcontainers.com/ . These are reference entry points, not newly audited documentation. Check project name and license before publishing; use original implementation and respect third-party notices.
