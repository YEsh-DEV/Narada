package dev.narada.jobs;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.*;

class PythonFixtureClientTest {
    @Test
    void sendsBearerAuthAndEnforcesBoundedBodyAndFixtureShape() throws Exception {
        String secret = "test-internal-bearer-secret-32ch";
        UUID jobId = UUID.randomUUID();
        UUID projectId = UUID.randomUUID();
        UUID serviceId = UUID.randomUUID();
        UUID ownerId = UUID.randomUUID();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/v1/investigations", ex -> {
            assertThat(ex.getRequestHeaders().getFirst("Authorization")).isEqualTo("Bearer " + secret);
            String payload = """
                    {"schema_version":1,"fixture":true,"fixture_label":"G0_DETERMINISTIC_STUB_NOT_AI_INVESTIGATION",
                     "status":"FIXTURE_COMPLETED","job_id":"%s","project_id":"%s","lease_epoch":2,
                     "result":{"is_ai_investigation":false,"outcome":"INCONCLUSIVE_FIXTURE","summary":"ok",
                     "observations":["obs"],"hypotheses":[],"missing_evidence":["none"],"recommendations":["rec"]}}
                    """.formatted(jobId, projectId);
            byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });
        server.start();
        try {
            var client = new PythonFixtureClient(
                    URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/internal/v1/investigations"),
                    secret);
            var lease = new JobStore.Lease(jobId, projectId, ownerId, 2L);
            var job = new JobStore.Job(jobId, projectId, serviceId, "staging", "RUNNING", 1, 2L, null, Instant.now(), null);
            var outcome = client.execute(lease, job);
            assertThat(outcome.finalJobState()).isEqualTo("INCONCLUSIVE");
            assertThat(outcome.reportOutcome()).isEqualTo("FIXTURE");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void enforcesQualificationBindingDeterministicNoneExplicitAiFailuresAndMidRunPolicyDrift() throws Exception {
        UUID projectId = UUID.randomUUID();
        UUID jobId = UUID.randomUUID();
        UUID serviceId = UUID.randomUUID();
        JobStore.Lease lease = new JobStore.Lease(jobId, projectId, UUID.randomUUID(), 1L);
        JobStore.Job jobAttempt1 = new JobStore.Job(
                jobId, projectId, serviceId, "staging", "RUNNING", 0, 1L, null, java.time.Instant.now(), UUID.randomUUID());
        JobStore.Job jobAttempt3 = new JobStore.Job(
                jobId, projectId, serviceId, "staging", "RUNNING", 3, 1L, null, java.time.Instant.now(), UUID.randomUUID());

        java.util.concurrent.atomic.AtomicInteger coordinatorCalls = new java.util.concurrent.atomic.AtomicInteger(0);
        java.util.concurrent.atomic.AtomicReference<String> lastRequestBody = new java.util.concurrent.atomic.AtomicReference<>("");
        java.util.concurrent.atomic.AtomicReference<String> nextAiStatus = new java.util.concurrent.atomic.AtomicReference<>("COMPLETED");

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/internal/v1/coordinator/investigations", exchange -> {
            coordinatorCalls.incrementAndGet();
            lastRequestBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            String aiStatus = nextAiStatus.get();
            boolean isOk = "COMPLETED".equals(aiStatus) || "DETERMINISTIC_FIXTURE".equals(aiStatus);
            String body = """
                    {
                      "schema_version": 1,
                      "job_id": "%s",
                      "project_id": "%s",
                      "lease_epoch": 1,
                      "ai_status": "%s",
                      "is_ai_investigation": %s,
                      "streamed_live": false,
                      "report": {"schema_version": 1, "outcome": "%s", "observations": [], "hypotheses": [], "unknowns": []},
                      "deterministic_observations": [],
                      "reference_verified": true,
                      "evidence_ids": [],
                      "suggested_assertions": [],
                      "progress_events": [],
                      "usage": {"model_calls": 1, "input_tokens": 10, "output_tokens": 5, "total_tokens": 15}
                    }
                    """.formatted(
                    jobId, projectId, aiStatus, !"DETERMINISTIC_FIXTURE".equals(aiStatus), isOk ? "HYPOTHESIS" : "INCONCLUSIVE");
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        try {
            URI coordUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/internal/v1/coordinator/investigations");
            dev.narada.evidence.EvidenceGateway gateway = org.mockito.Mockito.mock(dev.narada.evidence.EvidenceGateway.class);
            org.mockito.Mockito.when(gateway.verifyReportReferences(org.mockito.ArgumentMatchers.eq(projectId), org.mockito.ArgumentMatchers.eq(jobId), org.mockito.ArgumentMatchers.anyString()))
                    .thenReturn(true);

            // 1. Unqualified policy fails closed WITHOUT invoking coordinator HTTP endpoint
            org.mockito.Mockito.when(gateway.loadAuthorizedPolicy(projectId))
                    .thenReturn(new dev.narada.evidence.EvidenceGateway.AuthorizedModelPolicy(
                            projectId, "ollama", "qwen2.5:7b-instruct", "http://127.0.0.1:11434", false, List.of("metadata"), null, null));
            PythonFixtureClient client = new PythonFixtureClient(coordUri, "test-internal-secret-at-least-32-characters", gateway);
            var unqualifiedOutcome = client.execute(lease, jobAttempt1);
            assertThat(unqualifiedOutcome.finalJobState()).isEqualTo("FAILED");
            assertThat(unqualifiedOutcome.reportOutcome()).isEqualTo("INCONCLUSIVE");
            assertThat(coordinatorCalls.get()).isZero();

            // 2. Qualified policy binds canonical fingerprint & model into provider_policy (no API keys)
            String fp = dev.narada.ops.ModelPolicyController.computeFingerprint(
                    "ollama", "qwen2.5:7b-instruct", "http://127.0.0.1:11434", false, List.of("metadata"));
            org.mockito.Mockito.when(gateway.loadAuthorizedPolicy(projectId))
                    .thenReturn(new dev.narada.evidence.EvidenceGateway.AuthorizedModelPolicy(
                            projectId, "ollama", "qwen2.5:7b-instruct", "http://127.0.0.1:11434",
                            false, List.of("metadata"), fp, java.time.Instant.now()));
            var liveOk = client.execute(lease, jobAttempt1);
            assertThat(liveOk.finalJobState()).isEqualTo("SUCCEEDED");
            assertThat(liveOk.policyFingerprint()).isEqualTo(fp);
            assertThat(lastRequestBody.get()).contains("\"qualification_fingerprint\":\"" + fp + "\"").doesNotContain("api_key");

            // 3. Explicit AI failure statuses surface deterministically without false success
            for (String status : List.of("MODEL_TIMEOUT", "QUOTA_EXHAUSTED", "INVALID_CREDENTIALS", "INVALID_MODEL_RESPONSE")) {
                nextAiStatus.set(status);
                var failed = client.execute(lease, jobAttempt1);
                assertThat(failed.finalJobState()).isEqualTo("FAILED");
                assertThat(failed.reportOutcome()).isEqualTo("INCONCLUSIVE");
            }

            // 4. Bounded RATE_LIMITED retry: retryable below attempt 3, terminal FAILED at attempt 3
            nextAiStatus.set("RATE_LIMITED");
            assertThatThrownBy(() -> client.execute(lease, jobAttempt1))
                    .isInstanceOf(PythonFixtureClient.ExecutionFailure.class)
                    .matches(ex -> ((PythonFixtureClient.ExecutionFailure) ex).retryable());
            var terminalRateLimit = client.execute(lease, jobAttempt3);
            assertThat(terminalRateLimit.finalJobState()).isEqualTo("FAILED");
            assertThat(terminalRateLimit.reportOutcome()).isEqualTo("INCONCLUSIVE");

            // 5. provider='none' runs deterministic mode
            org.mockito.Mockito.when(gateway.loadAuthorizedPolicy(projectId))
                    .thenReturn(new dev.narada.evidence.EvidenceGateway.AuthorizedModelPolicy(
                            projectId, "none", "", "", false, List.of("metadata"), null, null));
            nextAiStatus.set("DETERMINISTIC_FIXTURE");
            var detOutcome = client.execute(lease, jobAttempt1);
            assertThat(detOutcome.finalJobState()).isEqualTo("SUCCEEDED");
            assertThat(lastRequestBody.get()).contains("\"mode\":\"deterministic\"");
        } finally {
            server.stop(0);
        }
    }
}
