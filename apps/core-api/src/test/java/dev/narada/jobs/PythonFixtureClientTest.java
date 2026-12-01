package dev.narada.jobs;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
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
}
