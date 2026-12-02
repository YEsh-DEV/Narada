# Third-Party Notices & Open-Source Reuse Record

AgentLens V1 is an original self-hosted control plane and bounded investigation system that relies exclusively on permissively licensed open-source dependencies and official protocol SDKs via standard package manifests (`apps/core-api/pom.xml`, `apps/intelligence/requirements.lock`, `apps/specialist/requirements.lock`, `apps/dashboard/package.json`).

**No proprietary, commercial, or enterprise-only source files from upstream repositories have been copied into this repository.** All Python and Java dependencies are installed from upstream packages with exact hash-locked transitive Python resolution and CI CycloneDX SBOM + Trivy license/vulnerability checks configured in `.github/workflows/security.yml` and documented in `docs/SUPPLY_CHAIN.md`.

## Upstream Dependencies & SDK Reuse Inventory

### 1. Python Intelligence & A2A Specialist Services

| Component / Package | Version | Upstream Repository | License | Usage in AgentLens V1 |
|---|---|---|---|---|
| `a2a-sdk` | `1.4.0` | `a2aproject/a2a-python` | Apache-2.0 | Official `A2ACardResolver`, `RestTransport`, and `a2a.types` (A2A Protocol `1.0` `HTTP+JSON` binding) in `apps/intelligence` & `apps/specialist` |
| `mcp` | `2.3.0` | `modelcontextprotocol/python-sdk` | MIT | Official `MCPServer`, `ClientSession`, stdio & in-memory JSON-RPC streams in `apps/intelligence/src/agentlens_intelligence/mcp_tools.py` |
| `ag-ui-protocol` | `1.0.0` | `ag-ui-protocol/ag-ui` | MIT | Official event models (`RUN_STARTED`, `STEP_STARTED`, `STEP_FINISHED`, `STATE_SNAPSHOT`, `RUN_FINISHED`, `RUN_ERROR`) in `agui.py` |
| `deepagents` | `0.7.44` | `langchain-ai/deepagents` | MIT | Bounded agent harness (`create_deep_agent`, `StateBackend`) wrapped with default-deny `AllowedToolMiddleware` |
| `langgraph` | `1.2.25` | `langchain-ai/langgraph` | MIT | Execution runtime backing DeepAgents |
| `langchain-google-genai` | `4.5.3` | `langchain-ai/langchain-google` | MIT | Approved hosted Gemini adapter (`google-genai==3.6.1`, Apache-2.0) disabled until explicit egress approval |
| `langchain-ollama` | `1.2.0` | `langchain-ai/langchain` | MIT | Approved local Ollama model adapter & live HTTP boundary checks |
| `langchain-openai` | `1.8.5` | `langchain-ai/langchain` | MIT | Approved hosted OpenAI adapter (disabled until explicit egress approval) & bounded retry checks |
| `fastapi` | `0.128.0` | `fastapi/fastapi` | MIT | Internal ASGI HTTP APIs with custom pre-deserialization body bounds |
| `pydantic` | `2.12.5` | `pydantic/pydantic` | MIT | Strict request/report schemas (`extra="forbid"`) |
| `httpx` | `0.28.1` | `encode/httpx` | BSD-3-Clause | Bounded HTTP transport (`trust_env=False`, explicit timeouts) |
| `uvicorn` | `0.40.0` | `encode/uvicorn` | BSD-3-Clause | ASGI server runtime |
| `pytest` | `9.0.2` | `pytest-dev/pytest` | MIT | Test runner (test-only / lockfile consistency) |

### 2. Java Control Plane (`apps/core-api/pom.xml`)

| Component / Artifact | Upstream Repository / Project | License | Usage in AgentLens V1 |
|---|---|---|---|
| Spring Boot (`4.2.0`), Spring WebMVC, Spring JDBC, Spring Security (`7.x`) | `spring-projects/spring-boot`, `spring-projects/spring-security` | Apache-2.0 | Authoritative control plane, session/CSRF auth, scoped filters |
| Flyway (`flyway-database-postgresql`) | `flyway/flyway` | Apache-2.0 | Forward-only PostgreSQL migrations (`V1`–`V5`) |
| PostgreSQL JDBC Driver (`org.postgresql:postgresql`) | `pgjdbc/pgjdbc` | BSD-2-Clause | Direct parameterized JDBC transactions, leases & outbox |
| RabbitMQ AMQP Java Client (`com.rabbitmq:amqp-client`) | `rabbitmq/rabbitmq-java-client` | Apache-2.0 / MPL-2.0 | Publisher confirms, manual ACK, DLQ notifications |
| Apache HttpClient 5 (`org.apache.httpcomponents.client5:httpclient5`) | `apache/httpcomponents-client` | Apache-2.0 | SSRF-safe DNS-pinned outbound connector HTTP client |
| Testcontainers (`testcontainers-postgresql`, `testcontainers-rabbitmq`) | `testcontainers/testcontainers-java` | MIT | Real PostgreSQL `18.7` & RabbitMQ `4.4.1` integration verification (test scope only) |

### 3. Container & CI Tooling

- Official base/runtime images configured in `infrastructure/compose.yaml`, `apps/*/Dockerfile`, and `.github/workflows/`:
  - `postgres:18.7-bookworm` (PostgreSQL License)
  - `rabbitmq:4.4.1-alpine` (MPL-2.0)
  - `prom/prometheus:v3.2.1` (Apache-2.0, `demo` profile)
  - `grafana/loki:3.4.2` (AGPL-3.0, optional external `demo` monitoring target queried over HTTP, never linked/embedded in AgentLens binaries)
  - `eclipse-temurin:21-jre-jammy` & `maven:3.9-eclipse-temurin-21` (GPL-2.0 w/ Classpath Exception)
  - `python:3.14-slim` (PSF-2.0)
  - `aquasecurity/trivy-action` (`57a97c7e7821a5776cebc9bb87c984fa69cba8f1`, Apache-2.0) for vulnerability, secret, license, and CycloneDX SBOM generation.
