package dev.narada;

import com.sun.net.httpserver.HttpServer;
import dev.narada.connectors.HealthProbeScheduler;
import dev.narada.evidence.EvidenceGateway;
import dev.narada.jobs.JobStore;
import java.io.IOException;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.*;

@Tag("pg-integration")
@SpringBootTest(
        classes = AgentLensApplication.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class V1PostgreSqlEndToEndIntegrationTest {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String INTERNAL_SECRET = "test-internal-secret-at-least-32b";

    @TempDir
    static Path tempRoot;

    static Path gitAllowedRoot;
    static Path gitRepoDir;
    static String gitCommitSha;
    static HttpServer paycoreStub;
    static int paycoreStubPort;
    static final AtomicBoolean paycoreHealthy = new AtomicBoolean(false);
    static final AtomicBoolean promFresh = new AtomicBoolean(false);

    @LocalServerPort
    int port;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    JobStore jobStore;

    @Autowired
    EvidenceGateway evidenceGateway;

    @Autowired
    HealthProbeScheduler probeScheduler;

    @Autowired
    PlatformTransactionManager txManager;

    @org.junit.jupiter.api.AfterAll
    static void stopPaycoreStub() {
        if (paycoreStub != null) {
            paycoreStub.stop(0);
        }
    }

    @DynamicPropertySource
    static void registerProperties(DynamicPropertyRegistry registry) throws Exception {
        gitAllowedRoot = tempRoot.resolve("git-repos");
        gitRepoDir = gitAllowedRoot.resolve("paycore");
        Files.createDirectories(gitRepoDir.resolve("secrets"));
        Files.createDirectories(gitRepoDir.resolve("src"));
        Files.writeString(gitRepoDir.resolve("config.yaml"), "db_host: paycore-db-wrong\npool_max: 8\n");
        Files.writeString(gitRepoDir.resolve(".env"), "DB_PASSWORD=top-secret-env-value\n");
        Files.writeString(gitRepoDir.resolve("secrets/key.pem"), "-----BEGIN PRIVATE KEY-----\nSECRET\n");
        Files.writeString(gitRepoDir.resolve("credentials.json"), "{\"api_key\":\"supersecret\"}\n");
        Files.writeString(gitRepoDir.resolve("src/app.py"),
                "GEMINI_KEY = 'AIzaSyFakeCanaryToken1234567890abcdef'\nTIMEOUT_MS = 250\n");
        runCmd(gitRepoDir, "git", "init");
        runCmd(gitRepoDir, "git", "config", "user.email", "test@agentlens.local");
        runCmd(gitRepoDir, "git", "config", "user.name", "AgentLens Test");
        runCmd(gitRepoDir, "git", "add", "config.yaml", ".env", "secrets/key.pem", "credentials.json", "src/app.py");
        runCmd(gitRepoDir, "git", "commit", "-m", "initial config and canary fixtures");
        gitCommitSha = runCmd(gitRepoDir, "git", "rev-parse", "HEAD").trim();

        paycoreStub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        paycoreStub.createContext("/health", ex -> {
            byte[] body = (paycoreHealthy.get() ? "{\"status\":\"ok\"}" : "{\"error\":\"db down sk-canaryhealth9876543210\"}")
                    .getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(paycoreHealthy.get() ? 200 : 500, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        paycoreStub.createContext("/api/v1/query", ex -> {
            String query = ex.getRequestURI().getQuery() == null ? "" : ex.getRequestURI().getQuery();
            long ts = promFresh.get()
                    ? Instant.now().minusSeconds(2).getEpochSecond()
                    : Instant.now().minusSeconds(600).getEpochSecond();
            String val = query.contains("5..") ? "0.28" : (query.contains("histogram_quantile") ? "850.0" : "10.0");
            String payload = "{\"status\":\"success\",\"data\":{\"resultType\":\"vector\",\"result\":[{\"metric\":{\"service\":\"paycore-prom\"},\"value\":["
                    + ts + ",\"" + val + "\"]}]}}";
            byte[] body = payload.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        paycoreStub.start();
        paycoreStubPort = paycoreStub.getAddress().getPort();

        String pgUrl = System.getProperty("agentlens.test.pg.url", "jdbc:postgresql://127.0.0.1:55432/agentlens");
        String pgUser = System.getProperty("agentlens.test.pg.user", "agentlens");
        String pgPass = System.getProperty("agentlens.test.pg.password", "agentlens");

        registry.add("spring.datasource.url", () -> pgUrl);
        registry.add("spring.datasource.username", () -> pgUser);
        registry.add("spring.datasource.password", () -> pgPass);
        registry.add("server.servlet.session.cookie.secure", () -> "false");
        registry.add("agentlens.internal.bearer-secret", () -> INTERNAL_SECRET);
        registry.add("agentlens.rabbit.enabled", () -> "false");
        registry.add("agentlens.probes.interval-ms", () -> "3600000");
        registry.add("agentlens.git.allowed-roots", () -> gitAllowedRoot.toAbsolutePath().toString());
        registry.add("agentlens.connectors.allowed-private-targets", () -> "http://127.0.0.1:" + paycoreStubPort);
    }

    @Test
    void verifiesAuthRbacDetectionJobsEvidenceGatewaySseAssertionsAndCapsulesAgainstPostgres16() throws Exception {
        var encoder = new BCryptPasswordEncoder(12);
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String ownerA = "ownerA_" + suffix;
        String viewerA = "viewerA_" + suffix;
        String ownerB = "ownerB_" + suffix;
        String pass = "StrongTestPass!2026";
        String passHash = encoder.encode(pass);

        jdbc.update("INSERT INTO users(username, password_hash) VALUES (?, ?), (?, ?), (?, ?)",
                ownerA, passHash, viewerA, passHash, ownerB, passHash);

        SessionClient clientA = new SessionClient("http://127.0.0.1:" + port);
        SessionClient clientViewer = new SessionClient("http://127.0.0.1:" + port);
        SessionClient clientB = new SessionClient("http://127.0.0.1:" + port);

        // 1. Unauthenticated access denied (401) & CSRF enforcement on login and authenticated mutations
        assertThat(clientA.get("/api/v1/projects").statusCode()).isEqualTo(401);
        assertThat(clientA.postNoCsrf("/api/v1/login", Map.of("username", ownerA, "password", pass)).statusCode())
                .isIn(401, 403);

        clientA.fetchCsrf();
        String preLoginSession = clientA.sessionCookie();
        var loginRes = clientA.postJson("/api/v1/login", Map.of("username", ownerA, "password", pass));
        assertThat(loginRes.statusCode()).isEqualTo(200);
        assertThat(clientA.sessionCookie()).isNotEqualTo(preLoginSession);
        clientA.fetchCsrf(); // fetch rotated CSRF token after login
        assertThat(clientA.postNoCsrf("/api/v1/projects", Map.of("name", "NoCsrf")).statusCode()).isEqualTo(403);

        clientViewer.login(viewerA, pass);
        clientB.login(ownerB, pass);

        // 2. Project, Service, RBAC, and cross-tenant isolation
        JsonNode projA = readJson(clientA.postJson("/api/v1/projects", Map.of("name", "PayCore-" + suffix)), 201);
        UUID projectA = UUID.fromString(projA.path("id").asText());
        jdbc.update("INSERT INTO memberships(project_id, username, role) VALUES (?, ?, 'VIEWER')", projectA, viewerA);

        JsonNode projB = readJson(clientB.postJson("/api/v1/projects", Map.of("name", "Other-" + suffix)), 201);
        UUID projectB = UUID.fromString(projB.path("id").asText());
        assertThat(projectA).isNotEqualTo(projectB);

        // Cross-tenant IDOR must be rejected
        assertThat(clientB.get("/api/v1/projects/" + projectA + "/incidents").statusCode()).isIn(403, 404);
        // VIEWER can read, cannot mutate
        assertThat(clientViewer.get("/api/v1/projects/" + projectA + "/services").statusCode()).isEqualTo(200);
        assertThat(clientViewer.postJson("/api/v1/projects/" + projectA + "/services",
                Map.of("name", "paycore-api", "environment", "staging")).statusCode()).isEqualTo(403);

        JsonNode svcA = readJson(clientA.postJson("/api/v1/projects/" + projectA + "/services",
                Map.of("name", "paycore-api", "environment", "staging")), 201);
        UUID serviceA = UUID.fromString(svcA.path("id").asText());

        // 3. API Key creation, machine validation (400), and revocation (401)
        JsonNode keyRes = readJson(clientA.postJson("/api/v1/projects/" + projectA + "/api-keys",
                Map.of("name", "ci-ingest", "scope", "INGEST")), 201);
        UUID keyId = UUID.fromString(keyRes.path("metadata").path("id").asText());
        String rawApiKey = keyRes.path("plaintextKey").asText();
        assertThat(rawApiKey).isNotBlank();

        // Invalid webhook payload triggers Jakarta validation -> 400 (not 200 or 500)
        var badWebhook = clientA.bearerPost("/api/v1/webhooks/alerts", rawApiKey, Map.of("fingerprint", "fp-missing-fields"));
        assertThat(badWebhook.statusCode()).isEqualTo(400);

        // Valid agent-run ingestion with secret canary embedded
        var runRes = clientA.bearerPost("/api/v1/agent-runs", rawApiKey, Map.of(
                "serviceId", serviceA,
                "environment", "staging",
                "runId", "run-" + suffix,
                "status", "FAILED",
                "complete", true,
                "totalToolCalls", 4,
                "failedToolCalls", 3,
                "durationMs", 1500,
                "events", List.of(Map.of("tool", "refund", "status", "TIMEOUT", "token", "sk-canarysecret1234567890abcdef"))));
        assertThat(runRes.statusCode()).isIn(200, 201, 202);

        // Create scoped DEPLOY key: allowed on /api/v1/deployments, DENIED (403) on /api/v1/webhooks/alerts and /api/v1/agent-runs
        JsonNode deployKeyRes = readJson(clientA.postJson("/api/v1/projects/" + projectA + "/api-keys",
                Map.of("name", "ci-deploy", "scope", "DEPLOY")), 201);
        UUID deployKeyId = UUID.fromString(deployKeyRes.path("metadata").path("id").asText());
        String rawDeployKey = deployKeyRes.path("plaintextKey").asText();
        assertThat(clientA.bearerPost("/api/v1/webhooks/alerts", rawDeployKey, Map.of()).statusCode()).isEqualTo(403);
        assertThat(clientA.bearerPost("/api/v1/agent-runs", rawDeployKey, Map.of()).statusCode()).isEqualTo(403);
        assertThat(clientA.bearerPost("/api/v1/deployments", rawApiKey, Map.of()).statusCode()).isEqualTo(403);
        assertThat(clientA.delete("/api/v1/projects/" + projectA + "/api-keys/" + deployKeyId).statusCode()).isIn(200, 204);

        assertThat(clientA.delete("/api/v1/projects/" + projectA + "/api-keys/" + keyId).statusCode()).isIn(200, 204);
        assertThat(clientA.bearerPost("/api/v1/webhooks/alerts", rawApiKey, Map.of()).statusCode()).isEqualTo(401);

        // 4. SSRF rejection on IMDS connector, installation private target policy, + real HealthProbeScheduler detection
        var ssrfConn = clientA.postJson("/api/v1/projects/" + projectA + "/connections", Map.of(
                "serviceId", serviceA,
                "environment", "staging",
                "kind", "HEALTH_HTTP",
                "name", "evil-imds",
                "targetUrl", "http://169.254.169.254/latest/meta-data/",
                "allowPrivateNetwork", true));
        assertThat(ssrfConn.statusCode()).isEqualTo(400);

        var unapprovedPrivateConn = clientA.postJson("/api/v1/projects/" + projectA + "/connections", Map.of(
                "serviceId", serviceA,
                "environment", "staging",
                "kind", "HEALTH_HTTP",
                "name", "unapproved-private",
                "targetUrl", "http://127.0.0.1:59999/health",
                "allowPrivateNetwork", true));
        assertThat(unapprovedPrivateConn.statusCode()).isEqualTo(403);

        {
            int stubPort = paycoreStubPort;
            readJson(clientA.postJson("/api/v1/projects/" + projectA + "/connections", Map.of(
                    "serviceId", serviceA,
                    "environment", "staging",
                    "kind", "HEALTH_HTTP",
                    "name", "paycore-health",
                    "targetUrl", "http://127.0.0.1:" + stubPort + "/health",
                    "allowPrivateNetwork", true)), 201);

            readJson(clientA.postJson("/api/v1/projects/" + projectA + "/rules", Map.of(
                    "serviceId", serviceA,
                    "environment", "staging",
                    "kind", "HEALTH_CONSECUTIVE",
                    "config", Map.of("consecutiveFailures", 2),
                    "cooldownSeconds", 60)), 201);

            // Trigger 2 scheduled polls -> opens 1 grouped incident
            probeScheduler.runDueProbes();
            probeScheduler.runDueProbes();

            JsonNode incidents = readJson(clientA.get("/api/v1/projects/" + projectA + "/incidents"), 200).path("items");
            assertThat(incidents).hasSize(1);
            UUID incidentId = UUID.fromString(incidents.get(0).path("id").asText());
            assertThat(incidents.get(0).path("status").asText()).isEqualTo("OPEN");

            // Probe once more -> grouped into same incident (still 1 row!)
            probeScheduler.runDueProbes();
            assertThat(readJson(clientA.get("/api/v1/projects/" + projectA + "/incidents"), 200).path("items")).hasSize(1);

            // 5. Git connector + Deployment provenance + Outbox Atomicity + Lease Fencing + Stale Reject
            readJson(clientA.postJson("/api/v1/projects/" + projectA + "/connections", Map.of(
                    "serviceId", serviceA,
                    "environment", "staging",
                    "kind", "GIT",
                    "name", "paycore-repo",
                    "targetUrl", gitRepoDir.toAbsolutePath().toString(),
                    "allowPrivateNetwork", true)), 201);

            readJson(clientA.postJson("/api/v1/projects/" + projectA + "/deployments", Map.of(
                    "serviceId", serviceA,
                    "environment", "staging",
                    "deliveryId", "ci-deliv-" + suffix,
                    "repoId", "paycore",
                    "commitSha", gitCommitSha,
                    "provenance", "github-actions")), 201);

            // Atomic failure check: invalid service FK aborts transaction with zero jobs/outbox rows
            UUID rollbackKey = UUID.randomUUID();
            assertThatThrownBy(() -> jobStore.create(new JobStore.Scope(projectA, UUID.randomUUID(), "staging"), incidentId, rollbackKey))
                    .isInstanceOf(Exception.class);
            Integer rolledBackCount = jdbc.queryForObject("SELECT COUNT(*) FROM jobs WHERE request_key=?", Integer.class, rollbackKey);
            assertThat(rolledBackCount).isZero();
            Integer rolledBackOutbox = jdbc.queryForObject("SELECT COUNT(*) FROM outbox WHERE project_id=? AND job_id NOT IN (SELECT id FROM jobs)", Integer.class, projectA);
            assertThat(rolledBackOutbox).isZero();

            // Create real investigation job via API -> atomic job + outbox + RUN_QUEUED progress
            JsonNode jobResp = readJson(clientA.postJson(
                    "/api/v1/projects/" + projectA + "/incidents/" + incidentId + "/investigations", Map.of()), 202);
            UUID jobId = UUID.fromString(jobResp.path("jobId").asText());
            Integer outboxCount = jdbc.queryForObject("SELECT COUNT(*) FROM outbox WHERE job_id=?", Integer.class, jobId);
            assertThat(outboxCount).isEqualTo(1);

            // Concurrent claim test: 2 threads race on the same job -> exactly 1 wins with lease_epoch=1
            UUID worker1 = UUID.randomUUID();
            UUID worker2 = UUID.randomUUID();
            try (var pool = Executors.newFixedThreadPool(2)) {
                Callable<Optional<JobStore.Lease>> call1 = () -> jobStore.claim(projectA, jobId, worker1, 30);
                Callable<Optional<JobStore.Lease>> call2 = () -> jobStore.claim(projectA, jobId, worker2, 30);
                Future<Optional<JobStore.Lease>> f1 = pool.submit(call1);
                Future<Optional<JobStore.Lease>> f2 = pool.submit(call2);
                var c1 = f1.get();
                var c2 = f2.get();
                assertThat(List.of(c1.isPresent(), c2.isPresent()).stream().filter(Boolean::booleanValue).count()).isEqualTo(1);
                JobStore.Lease firstLease = c1.orElseGet(c2::orElseThrow);
                assertThat(firstLease.epoch()).isEqualTo(1L);

                // Renew works on active lease, fails on wrong epoch 99
                assertThat(jobStore.renew(firstLease, 30)).isTrue();
                assertThat(jobStore.renew(new JobStore.Lease(jobId, projectA, firstLease.owner(), 99L), 30)).isFalse();

                // 6. Evidence Gateway: default fail-closed denies source until policy allows it, denies wrong project/epoch
                assertThatThrownBy(() -> evidenceGateway.query(
                        new EvidenceGateway.EvidenceQueryRequest(projectA, jobId, 1L, "read_revision_file", Map.of("path", "config.yaml"), Set.of("source"))))
                        .isInstanceOf(ResponseStatusException.class);

                readJson(clientA.putJson("/api/v1/projects/" + projectA + "/model-policy", Map.of(
                        "provider", "none",
                        "model", "",
                        "endpoint", "",
                        "hostedEgressApproved", false,
                        "permittedClasses", List.of("metadata", "logs", "source"))), 200);

                // Wrong project & stale epoch rejected
                assertThatThrownBy(() -> evidenceGateway.query(
                        new EvidenceGateway.EvidenceQueryRequest(projectB, jobId, 1L, "read_revision_file", Map.of("path", "config.yaml"), Set.of("source"))))
                        .isInstanceOf(ResponseStatusException.class);
                assertThatThrownBy(() -> evidenceGateway.query(
                        new EvidenceGateway.EvidenceQueryRequest(projectA, jobId, 99L, "read_revision_file", Map.of("path", "config.yaml"), Set.of("source"))))
                        .isInstanceOf(ResponseStatusException.class);

                var gitSnap = evidenceGateway.query(
                        new EvidenceGateway.EvidenceQueryRequest(projectA, jobId, 1L, "read_revision_file", Map.of("path", "config.yaml"), Set.of("source")));
                assertThat(gitSnap.content()).contains("paycore-db-wrong");
                assertThat(gitSnap.provenance()).contains("git:paycore@" + gitCommitSha + ":config.yaml#L1-");

                // Secret-bearing files denied fail-closed + audited; synthetic canary redacted + audited
                for (String sensitivePath : List.of(".env", "secrets/key.pem", "credentials.json")) {
                    assertThatThrownBy(() -> evidenceGateway.query(
                            new EvidenceGateway.EvidenceQueryRequest(projectA, jobId, 1L, "read_revision_file", Map.of("path", sensitivePath), Set.of("source"))))
                            .isInstanceOf(ResponseStatusException.class);
                }
                Integer deniedPolicyCount = jdbc.queryForObject(
                        "SELECT COUNT(*) FROM audit_events WHERE project_id=? AND action='EVIDENCE_DENIED_POLICY'",
                        Integer.class, projectA);
                assertThat(deniedPolicyCount).isGreaterThanOrEqualTo(3);

                var canarySnap = evidenceGateway.query(
                        new EvidenceGateway.EvidenceQueryRequest(projectA, jobId, 1L, "read_revision_file", Map.of("path", "src/app.py"), Set.of("source")));
                assertThat(canarySnap.content()).doesNotContain("AIzaSyFakeCanaryToken").contains("[REDACTED]");
                Integer redactedAuditCount = jdbc.queryForObject(
                        "SELECT COUNT(*) FROM audit_events WHERE project_id=? AND action='EVIDENCE_SOURCE_REDACTED'",
                        Integer.class, projectA);
                assertThat(redactedAuditCount).isGreaterThanOrEqualTo(1);

                // Verify Java independently validates report references against DB snapshots
                assertThat(evidenceGateway.verifyReportReferences(projectA, jobId,
                        "{\"report\":{\"observations\":[{\"evidence_ids\":[\"" + gitSnap.id() + "\"]}]}}")).isTrue();
                assertThat(evidenceGateway.verifyReportReferences(projectA, jobId,
                        "{\"report\":{\"observations\":[{\"evidence_ids\":[\"" + UUID.randomUUID() + "\"]}]}}")).isFalse();

                // Fail job -> backoff -> recover -> second claim increments epoch to 2 -> stale epoch 1 rejected
                assertThat(jobStore.fail(firstLease, true)).isTrue();
                jdbc.update("UPDATE jobs SET due_at = clock_timestamp() - interval '1 second' WHERE project_id=? AND id=?", projectA, jobId);
                assertThat(jobStore.recover()).isGreaterThanOrEqualTo(1);
                var secondLease = jobStore.claim(projectA, jobId, worker2, 30).orElseThrow();
                assertThat(secondLease.epoch()).isEqualTo(2L);

                // Stale complete with epoch 1 must be rejected!
                assertThat(jobStore.complete(firstLease, "SUCCEEDED", "{\"stale\":true}")).isFalse();

                // Simulate worker crash (expired lease) -> recover moves back to QUEUED, incident remains OPEN!
                jdbc.update("UPDATE jobs SET lease_until = clock_timestamp() - interval '5 seconds' WHERE project_id=? AND id=?", projectA, jobId);
                jobStore.recover();
                jdbc.update("UPDATE jobs SET due_at = clock_timestamp() - interval '1 second' WHERE project_id=? AND id=?", projectA, jobId);
                assertThat(jobStore.recover()).isGreaterThanOrEqualTo(1);
                var thirdLease = jobStore.claim(projectA, jobId, worker1, 30).orElseThrow();
                assertThat(thirdLease.epoch()).isEqualTo(3L);

                // Append progress & finalize on valid epoch 3
                jobStore.appendProgress(projectA, jobId, "STEP_STARTED", "{\"step\":\"collect_mcp_evidence\"}");
                jobStore.appendProgress(projectA, jobId, "RUN_FINISHED", "{\"outcome\":\"HYPOTHESIS\"}");
                assertThat(jobStore.complete(thirdLease, "SUCCEEDED", "{\"outcome\":\"HYPOTHESIS\"}")).isTrue();
            }

            // 6b. Job listing, report retrieval, and Doctor check with 4 supported providers
            JsonNode jobList = readJson(clientA.get("/api/v1/projects/" + projectA + "/jobs?incidentId=" + incidentId + "&state=SUCCEEDED"), 200);
            assertThat(jobList).hasSize(1);
            assertThat(jobList.get(0).path("id").asText()).isEqualTo(jobId.toString());
            JsonNode jobReport = readJson(clientA.get("/api/v1/projects/" + projectA + "/jobs/" + jobId + "/report"), 200);
            assertThat(jobReport.path("outcome").asText()).isEqualTo("HYPOTHESIS");
            JsonNode doctor = readJson(clientA.get("/api/v1/doctor"), 200);
            assertThat(doctor.path("checks").path("postgres").path("appliedMigrations").asInt()).isGreaterThanOrEqualTo(5);

            // V5 model-policy check for Gemini hosted provider (no live HTTP egress during updatePolicy)
            JsonNode geminiPolicy = readJson(clientA.putJson("/api/v1/projects/" + projectA + "/model-policy", Map.of(
                    "provider", "gemini",
                    "model", "gemini-2.5-flash",
                    "endpoint", "https://generativelanguage.googleapis.com",
                    "hostedEgressApproved", true,
                    "permittedClasses", List.of("metadata"))), 200);
            assertThat(geminiPolicy.path("provider").asText()).isEqualTo("gemini");

            // 7. AG-UI SSE replay + Last-Event-ID reconnect filtering + genuine live delayed progress stream
            var sseFull = clientA.getWithHeader("/api/v1/projects/" + projectA + "/jobs/" + jobId + "/events", Map.of());
            assertThat(sseFull.statusCode()).isEqualTo(200);
            assertThat(sseFull.body()).contains("event:RUN_QUEUED").contains("event:STEP_STARTED").contains("event:SNAPSHOT");

            var sseReconnect = clientA.getWithHeader(
                    "/api/v1/projects/" + projectA + "/jobs/" + jobId + "/events",
                    Map.of("Last-Event-ID", "1"));
            assertThat(sseReconnect.statusCode()).isEqualTo(200);
            assertThat(sseReconnect.body()).doesNotContain("event:RUN_QUEUED").contains("event:STEP_STARTED").contains("event:SNAPSHOT");

            assertThat(clientB.get("/api/v1/projects/" + projectA + "/jobs/" + jobId + "/events").statusCode()).isEqualTo(404);

            JsonNode liveJobResp = readJson(clientA.postJson(
                    "/api/v1/projects/" + projectA + "/incidents/" + incidentId + "/investigations", Map.of()), 202);
            UUID liveJobId = UUID.fromString(liveJobResp.path("jobId").asText());
            JobStore.Lease liveLease = jobStore.claim(projectA, liveJobId, UUID.randomUUID(), 30).orElseThrow();

            var liveStreamResponse = clientA.getStreamAsync("/api/v1/projects/" + projectA + "/jobs/" + liveJobId + "/events?waitMs=6000")
                    .get(5, java.util.concurrent.TimeUnit.SECONDS);
            assertThat(liveStreamResponse.statusCode()).isEqualTo(200);

            try (var reader = new java.io.BufferedReader(new java.io.InputStreamReader(
                    liveStreamResponse.body(), StandardCharsets.UTF_8))) {
                assertThat(clientA.bearerPost("/internal/v1/jobs/" + liveJobId + "/progress", INTERNAL_SECRET, Map.of(
                        "projectId", projectA,
                        "leaseEpoch", liveLease.epoch(),
                        "eventType", "STEP_STARTED",
                        "payload", Map.of("type", "STEP_STARTED", "stepName", "collect_evidence"))).statusCode()).isEqualTo(200);
                assertThat(clientA.bearerPost("/internal/v1/jobs/" + liveJobId + "/progress", INTERNAL_SECRET, Map.of(
                        "projectId", projectA,
                        "leaseEpoch", liveLease.epoch(),
                        "eventType", "TOOL_CALL_START",
                        "payload", Map.of("type", "TOOL_CALL_START", "toolCallId", "tc-live-1", "toolCallName", "get_metric_window"))).statusCode()).isEqualTo(200);
                assertThat(clientA.bearerPost("/internal/v1/jobs/" + liveJobId + "/progress", INTERNAL_SECRET, Map.of(
                        "projectId", projectA,
                        "leaseEpoch", 99L,
                        "eventType", "STEP_STARTED",
                        "payload", Map.of("type", "STEP_STARTED", "stepName", "stale"))).statusCode()).isEqualTo(409);

                // Verify chunks arrive over the open HTTP stream BEFORE jobStore.complete() while job state is still RUNNING!
                StringBuilder inFlightChunks = new StringBuilder();
                try (var streamReaderPool = Executors.newSingleThreadExecutor()) {
                    String preComplete = streamReaderPool.submit(() -> {
                        String line;
                        while ((line = reader.readLine()) != null) {
                            inFlightChunks.append(line).append('\n');
                            String cur = inFlightChunks.toString();
                            if (cur.contains("event:RUN_QUEUED")
                                    && cur.contains("event:STEP_STARTED")
                                    && cur.contains("event:TOOL_CALL_START")
                                    && cur.contains("get_metric_window")
                                    && line.isEmpty()) {
                                return cur;
                            }
                        }
                        return inFlightChunks.toString();
                    }).get(5, java.util.concurrent.TimeUnit.SECONDS);

                    assertThat(jobStore.find(projectA, liveJobId).orElseThrow().state()).isEqualTo("RUNNING");
                    assertThat(preComplete)
                            .contains("event:RUN_QUEUED")
                            .contains("event:STEP_STARTED")
                            .contains("event:TOOL_CALL_START")
                            .contains("toolCallName")
                            .contains("get_metric_window")
                            .doesNotContain("event:RUN_FINISHED");

                    assertThat(jobStore.complete(liveLease, "INCONCLUSIVE", "{\"outcome\":\"INCONCLUSIVE\"}")).isTrue();
                    String remainder = streamReaderPool.submit(() -> {
                        StringBuilder tail = new StringBuilder();
                        String line;
                        while ((line = reader.readLine()) != null) {
                            tail.append(line).append('\n');
                        }
                        return tail.toString();
                    }).get(5, java.util.concurrent.TimeUnit.SECONDS);
                    assertThat(remainder)
                            .contains("event:RUN_FINISHED")
                            .contains("event:SNAPSHOT");
                }
            }

            // 8. Test Lab approval gate, broken vs fixed fixtures
            JsonNode spec = readJson(clientA.postJson("/api/v1/projects/" + projectA + "/tests", Map.of(
                    "incidentId", incidentId,
                    "title", "PayCore health regression",
                    "assertions", List.of(Map.of("type", "HTTP_STATUS", "params", Map.of("expected", 200))))), 201);
            UUID specId = UUID.fromString(spec.path("id").asText());
            assertThat(readJson(clientA.get("/api/v1/projects/" + projectA + "/tests/" + specId), 200).path("id").asText())
                    .isEqualTo(specId.toString());

            // Must fail with 409 before human approval
            assertThat(clientA.postJson("/api/v1/projects/" + projectA + "/tests/" + specId + "/runs",
                    Map.of("fixtureName", "broken", "fixture", Map.of("httpStatus", 500))).statusCode()).isEqualTo(409);

            assertThat(clientA.postJson("/api/v1/projects/" + projectA + "/tests/" + specId + "/approve", Map.of()).statusCode())
                    .isEqualTo(200);

            JsonNode failRun = readJson(clientA.postJson("/api/v1/projects/" + projectA + "/tests/" + specId + "/runs",
                    Map.of("fixtureName", "broken-paycore", "fixture", Map.of("httpStatus", 500))), 201);
            assertThat(failRun.path("report").path("overall").asText()).isEqualTo("FAIL");

            JsonNode passRun = readJson(clientA.postJson("/api/v1/projects/" + projectA + "/tests/" + specId + "/runs",
                    Map.of("fixtureName", "fixed-paycore", "fixture", Map.of("httpStatus", 200))), 201);
            assertThat(passRun.path("report").path("overall").asText()).isEqualTo("PASS");

            // 9. Capsule export, secret canary redaction, cross-tool Python capsule_validate.py match, tamper/prohibited key rejection
            JsonNode capsule = readJson(clientA.postJson(
                    "/api/v1/projects/" + projectA + "/incidents/" + incidentId + "/capsules", Map.of()), 201);
            String capsuleJson = JSON.writeValueAsString(capsule.path("document"));
            assertThat(capsuleJson).doesNotContain("sk-canarysecret");
            Path capsuleFile = tempRoot.resolve("exported-capsule.json");
            Files.writeString(capsuleFile, capsuleJson);

            Path repoRoot = Path.of("").toAbsolutePath().normalize().getParent().getParent();
            Path validator = repoRoot.resolve("tools/capsule_validate.py");
            if (!Files.exists(validator)) {
                validator = Path.of("/home/yesh/Projects/agentic/tools/capsule_validate.py");
            }
            String pyOut = runCmd(repoRoot, "python3", validator.toString(), capsuleFile.toString());
            assertThat(pyOut.trim()).isEqualTo("OK sha256=" + capsule.path("sha256Digest").asText());

            // Tampered capsule import -> 400; prohibited executable key -> 400
            String tampered = capsuleJson.replace("\"occurrenceCount\":", "\"occurrenceCount\":999,\"x\":");
            // Wait: simple deterministic tamper on digest field:
            String tamperedDigest = capsuleJson.replace(
                    capsule.path("sha256Digest").asText(),
                    "0".repeat(64));
            assertThat(clientA.postRawJson(
                    "/api/v1/projects/" + projectA + "/incidents/" + incidentId + "/capsules/import", tamperedDigest).statusCode())
                    .isEqualTo(400);
            String execCapsule = capsuleJson.replace("\"schemaVersion\":1", "\"schemaVersion\":1,\"script\":\"rm -rf /\"");
            assertThat(clientA.postRawJson(
                    "/api/v1/projects/" + projectA + "/incidents/" + incidentId + "/capsules/import", execCapsule).statusCode())
                    .isEqualTo(400);

            // Cancel a second queued job
            JsonNode secondJob = readJson(clientA.postJson(
                    "/api/v1/projects/" + projectA + "/incidents/" + incidentId + "/investigations", Map.of()), 202);
            UUID job2Id = UUID.fromString(secondJob.path("jobId").asText());
            assertThat(clientA.postJson("/api/v1/projects/" + projectA + "/jobs/" + job2Id + "/cancel", Map.of()).statusCode())
                    .isEqualTo(200);

            // 10. Lifecycle completeness: membership CRUD + last-OWNER guard, incident filters, rule CRUD + eval 404, connector PATCH/DELETE
            JsonNode membersBefore = readJson(clientA.get("/api/v1/projects/" + projectA + "/members"), 200);
            assertThat(membersBefore).hasSize(2);
            assertThat(clientA.delete("/api/v1/projects/" + projectA + "/members/" + ownerA).statusCode()).isEqualTo(409);

            readJson(clientA.putJson("/api/v1/projects/" + projectA + "/members", Map.of(
                    "username", ownerB,
                    "role", "VIEWER")), 200);
            assertThat(readJson(clientB.get("/api/v1/projects/" + projectA + "/incidents?status=OPEN&severity=CRITICAL&q=PayCore"), 200).path("items")).hasSize(1);
            assertThat(readJson(clientB.get("/api/v1/projects/" + projectA + "/incidents?status=RESOLVED"), 200).path("items")).isEmpty();
            assertThat(clientA.delete("/api/v1/projects/" + projectA + "/members/" + ownerB).statusCode()).isEqualTo(204);
            assertThat(clientB.get("/api/v1/projects/" + projectA + "/incidents").statusCode()).isEqualTo(404);

            JsonNode rules = readJson(clientA.get("/api/v1/projects/" + projectA + "/rules"), 200);
            assertThat(rules).isNotEmpty();
            UUID ruleId = UUID.fromString(rules.get(0).path("id").asText());
            JsonNode patchedRule = readJson(clientA.patchJson("/api/v1/projects/" + projectA + "/rules/" + ruleId, Map.of("enabled", false)), 200);
            assertThat(patchedRule.path("enabled").asBoolean()).isFalse();
            assertThat(clientA.delete("/api/v1/projects/" + projectA + "/rules/" + ruleId).statusCode()).isEqualTo(204);
            assertThat(clientA.postJson("/api/v1/projects/" + projectA + "/services/" + UUID.randomUUID() + "/evaluate?environment=staging", Map.of()).statusCode())
                    .isEqualTo(404);

            JsonNode connections = readJson(clientA.get("/api/v1/projects/" + projectA + "/connections"), 200);
            UUID connId = UUID.fromString(connections.get(0).path("id").asText());
            JsonNode disabledConn = readJson(clientA.patchJson("/api/v1/projects/" + projectA + "/connections/" + connId, Map.of("enabled", false)), 200);
            assertThat(disabledConn.path("enabled").asBoolean()).isFalse();
            assertThat(clientA.delete("/api/v1/projects/" + projectA + "/connections/" + connId).statusCode()).isEqualTo(204);

            // 11. Automatic Prometheus detection: stale samples record UNKNOWN (no incident); fresh spike opens incident
            JsonNode svcProm = readJson(clientA.postJson("/api/v1/projects/" + projectA + "/services",
                    Map.of("name", "paycore-prom", "environment", "staging")), 201);
            UUID serviceProm = UUID.fromString(svcProm.path("id").asText());
            readJson(clientA.postJson("/api/v1/projects/" + projectA + "/connections", Map.of(
                    "serviceId", serviceProm,
                    "environment", "staging",
                    "kind", "PROMETHEUS",
                    "name", "paycore-prometheus",
                    "targetUrl", "http://127.0.0.1:" + paycoreStubPort,
                    "allowPrivateNetwork", true)), 201);
            readJson(clientA.postJson("/api/v1/projects/" + projectA + "/rules", Map.of(
                    "serviceId", serviceProm,
                    "environment", "staging",
                    "kind", "HTTP_ERROR_RATE",
                    "config", Map.of("maxErrorRate", 0.05, "minSamples", 1, "minRequestRate", 1.0),
                    "cooldownSeconds", 60)), 201);

            promFresh.set(false);
            probeScheduler.runDueProbes();
            String staleStatus = jdbc.queryForObject(
                    "SELECT status FROM observations WHERE project_id=? AND service_id=? AND source_kind='PROMETHEUS_ERROR_RATE' ORDER BY observed_at DESC LIMIT 1",
                    String.class, projectA, serviceProm);
            assertThat(staleStatus).isEqualTo("UNKNOWN");
            Integer promIncidentsBefore = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM incidents WHERE project_id=? AND service_id=?",
                    Integer.class, projectA, serviceProm);
            assertThat(promIncidentsBefore).isZero();

            promFresh.set(true);
            probeScheduler.runDueProbes();
            Integer promIncidentsAfter = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM incidents WHERE project_id=? AND service_id=? AND status='OPEN'",
                    Integer.class, projectA, serviceProm);
            assertThat(promIncidentsAfter).isEqualTo(1);

            // Logout invalidates session
            assertThat(clientA.postJson("/api/v1/logout", Map.of()).statusCode()).isEqualTo(204);
            assertThat(clientA.get("/api/v1/session").statusCode()).isEqualTo(401);
        }
    }

    private static JsonNode readJson(HttpResponse<String> response, int expectedStatus) throws Exception {
        assertThat(response.statusCode())
                .as("Unexpected HTTP status %d body=%s", response.statusCode(), response.body())
                .isEqualTo(expectedStatus);
        return JSON.readTree(response.body());
    }

    private static String runCmd(Path dir, String... cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).directory(dir.toFile()).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int code = p.waitFor();
        if (code != 0) {
            throw new IllegalStateException("Command failed (" + code + "): " + String.join(" ", cmd) + "\n" + out);
        }
        return out;
    }

    private static final class SessionClient {
        private final String baseUrl;
        private final CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
        private final HttpClient client = HttpClient.newBuilder().cookieHandler(cookies).build();
        private String csrfToken = "";
        private String csrfHeader = "X-CSRF-TOKEN";

        SessionClient(String baseUrl) {
            this.baseUrl = baseUrl;
        }

        void fetchCsrf() throws Exception {
            HttpResponse<String> r = get("/api/v1/csrf");
            assertThat(r.statusCode()).isEqualTo(200);
            JsonNode node = JSON.readTree(r.body());
            this.csrfToken = node.path("token").asText();
            this.csrfHeader = node.path("headerName").asText("X-CSRF-TOKEN");
        }

        void login(String username, String password) throws Exception {
            fetchCsrf();
            assertThat(postJson("/api/v1/login", Map.of("username", username, "password", password)).statusCode())
                    .isEqualTo(200);
            fetchCsrf();
        }

        String sessionCookie() {
            return cookies.getCookieStore().getCookies().stream()
                    .filter(c -> "JSESSIONID".equals(c.getName()))
                    .map(c -> c.getValue())
                    .findFirst()
                    .orElse("");
        }

        HttpResponse<String> get(String path) throws Exception {
            return getWithHeader(path, Map.of());
        }

        java.util.concurrent.CompletableFuture<HttpResponse<java.io.InputStream>> getStreamAsync(String path) {
            return client.sendAsync(
                    HttpRequest.newBuilder(URI.create(baseUrl + path)).GET().build(),
                    HttpResponse.BodyHandlers.ofInputStream());
        }

        HttpResponse<String> getWithHeader(String path, Map<String, String> headers) throws Exception {
            var b = HttpRequest.newBuilder(URI.create(baseUrl + path)).GET();
            headers.forEach(b::header);
            return client.send(b.build(), HttpResponse.BodyHandlers.ofString());
        }

        HttpResponse<String> postNoCsrf(String path, Object body) throws Exception {
            return client.send(HttpRequest.newBuilder(URI.create(baseUrl + path))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body)))
                    .build(), HttpResponse.BodyHandlers.ofString());
        }

        HttpResponse<String> postJson(String path, Object body) throws Exception {
            return postRawJson(path, JSON.writeValueAsString(body));
        }

        HttpResponse<String> postRawJson(String path, String rawJson) throws Exception {
            return client.send(HttpRequest.newBuilder(URI.create(baseUrl + path))
                    .header("Content-Type", "application/json")
                    .header(csrfHeader, csrfToken)
                    .POST(HttpRequest.BodyPublishers.ofString(rawJson))
                    .build(), HttpResponse.BodyHandlers.ofString());
        }

        HttpResponse<String> putJson(String path, Object body) throws Exception {
            return client.send(HttpRequest.newBuilder(URI.create(baseUrl + path))
                    .header("Content-Type", "application/json")
                    .header(csrfHeader, csrfToken)
                    .PUT(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body)))
                    .build(), HttpResponse.BodyHandlers.ofString());
        }

        HttpResponse<String> patchJson(String path, Object body) throws Exception {
            return client.send(HttpRequest.newBuilder(URI.create(baseUrl + path))
                    .header("Content-Type", "application/json")
                    .header(csrfHeader, csrfToken)
                    .method("PATCH", HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body)))
                    .build(), HttpResponse.BodyHandlers.ofString());
        }

        HttpResponse<String> delete(String path) throws Exception {
            return client.send(HttpRequest.newBuilder(URI.create(baseUrl + path))
                    .header(csrfHeader, csrfToken)
                    .DELETE()
                    .build(), HttpResponse.BodyHandlers.ofString());
        }

        HttpResponse<String> bearerPost(String path, String token, Object body) throws Exception {
            return client.send(HttpRequest.newBuilder(URI.create(baseUrl + path))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + token)
                    .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body)))
                    .build(), HttpResponse.BodyHandlers.ofString());
        }
    }
}
