package dev.narada.evidence;

import dev.narada.AgentLensApplication;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.*;

@Tag("integration")
@Testcontainers
@SpringBootTest(classes = AgentLensApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SpecialistGrantIntegrationTest {
    private static final String INTERNAL = "synthetic-internal-grant-test-secret";
    private static final JsonMapper JSON = JsonMapper.builder().build();
    @Container static final PostgreSQLContainer<?> PG = new PostgreSQLContainer<>("postgres:18.7-bookworm");
    @LocalServerPort int port;
    @Autowired JdbcTemplate jdbc;
    @Autowired SpecialistGrantService grants;
    UUID project, job, service, task;

    @DynamicPropertySource static void properties(DynamicPropertyRegistry props) {
        props.add("spring.datasource.url", PG::getJdbcUrl);
        props.add("spring.datasource.username", PG::getUsername);
        props.add("spring.datasource.password", PG::getPassword);
        props.add("agentlens.internal.bearer-secret", () -> INTERNAL);
        props.add("agentlens.rabbit.enabled", () -> "false");
        props.add("agentlens.probes.interval-ms", () -> "3600000");
    }

    @BeforeEach void seed() {
        project = UUID.randomUUID(); job = UUID.randomUUID(); service = UUID.randomUUID(); task = UUID.randomUUID();
        jdbc.update("INSERT INTO projects(id) VALUES (?)", project);
        jdbc.update("INSERT INTO services(project_id,id,environment) VALUES (?,?,'test')", project, service);
        jdbc.update("""
                INSERT INTO jobs(id,project_id,service_id,environment,request_key,state,lease_epoch,lease_owner,lease_until)
                VALUES (?,?,?,'test',?,'RUNNING',1,?,clock_timestamp()+interval '5 minutes')
                """, job, project, service, UUID.randomUUID(), UUID.randomUUID());
        jdbc.update("INSERT INTO model_policies(project_id,provider,permitted_classes) VALUES (?,'none','[\"metadata\",\"source\"]')", project);
    }

    @Test void grantCredentialEnforcesIndependentScopeAndAuditsDenials() throws Exception {
        String token = issue();
        assertThat(post("/internal/v1/specialist-grants", INTERNAL, issueBody()).statusCode()).isEqualTo(409);
        assertThat(post("/internal/v1/specialist-grants/validate", token, Map.of("taskId", task)).statusCode()).isEqualTo(200);
        assertThat(post("/internal/v1/specialist-grants/validate", token, Map.of("taskId", UUID.randomUUID())).statusCode()).isEqualTo(403);
        assertThat(post("/internal/v1/specialist-evidence/query", token, query(project, job, task, 1, "read_revision_file", "src/Main.java")).statusCode()).isEqualTo(200);
        assertThat(post("/internal/v1/specialist-evidence/query", token, query(UUID.randomUUID(), job, task, 1, "read_revision_file", "src/Main.java")).statusCode()).isEqualTo(403);
        assertThat(post("/internal/v1/specialist-evidence/query", token, query(project, UUID.randomUUID(), task, 1, "read_revision_file", "src/Main.java")).statusCode()).isEqualTo(403);
        assertThat(post("/internal/v1/specialist-evidence/query", token, query(project, job, UUID.randomUUID(), 1, "read_revision_file", "src/Main.java")).statusCode()).isEqualTo(403);
        assertThat(post("/internal/v1/specialist-evidence/query", token, query(project, job, task, 2, "read_revision_file", "src/Main.java")).statusCode()).isEqualTo(403);
        assertThat(post("/internal/v1/specialist-evidence/query", token, query(project, job, task, 1, "read_revision_file", "secret.env")).statusCode()).isEqualTo(403);
        var forged = new java.util.HashMap<>(query(project, job, task, 1, "get_log_excerpt", "src/Main.java"));
        forged.put("callerClasses", java.util.List.of("logs", "metadata", "source"));
        assertThat(post("/internal/v1/specialist-evidence/query", token, forged).statusCode()).isIn(400, 403);
        assertThat(post("/internal/v1/evidence/query", token, query(project, job, task, 1, "get_incident", "src/Main.java")).statusCode()).isEqualTo(401);
        assertThat(post("/internal/v1/specialist-grants", token, issueBody()).statusCode()).isEqualTo(401);
        assertThat(post("/internal/v1/specialist-evidence/query", INTERNAL, query(project, job, task, 1, "read_revision_file", "src/Main.java")).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM evidence_snapshots WHERE project_id=?", Integer.class, project)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_events WHERE project_id=? AND action='SPECIALIST_SCOPE_DENIED'", Integer.class, project)).isGreaterThanOrEqualTo(6);
        String stored = jdbc.queryForObject("SELECT token_hash FROM specialist_grants WHERE task_id=?", String.class, task);
        assertThat(stored).hasSize(64).doesNotContain(token);
    }

    @Test void expiredRevokedStaleCancelledAndPolicyRemovedGrantsFailClosed() throws Exception {
        String token = issue();
        jdbc.update("UPDATE specialist_grants SET expires_at=clock_timestamp()-interval '1 second' WHERE task_id=?", task);
        assertDenied(token);
        jdbc.update("UPDATE specialist_grants SET expires_at=clock_timestamp()+interval '2 minutes' WHERE task_id=?", task);
        jdbc.update("UPDATE jobs SET lease_epoch=2 WHERE id=?", job);
        assertDenied(token);
        jdbc.update("UPDATE jobs SET lease_epoch=1 WHERE id=?", job);
        jdbc.update("UPDATE model_policies SET permitted_classes='[\"metadata\"]' WHERE project_id=?", project);
        assertDenied(token);
        jdbc.update("UPDATE model_policies SET permitted_classes='[\"source\"]' WHERE project_id=?", project);
        var authenticatedBeforeRevocation = grants.authenticate(token).orElseThrow();
        grants.revoke(project, job, task);
        assertThatThrownBy(() -> grants.requireCurrent(authenticatedBeforeRevocation))
                .isInstanceOf(org.springframework.web.server.ResponseStatusException.class);
        assertDenied(token);
        jdbc.update("UPDATE specialist_grants SET revoked_at=NULL WHERE task_id=?", task);
        jdbc.update("UPDATE jobs SET state='CANCELLED',lease_owner=NULL,lease_until=NULL WHERE id=?", job);
        assertDenied(token);
        assertThat(post("/internal/v1/specialist-grants", INTERNAL, issueBody()).statusCode()).isEqualTo(403);
    }

    @Test void issuanceIsSourcePolicyBoundAndCapacityLimited() throws Exception {
        jdbc.update("UPDATE model_policies SET permitted_classes='[\"metadata\"]' WHERE project_id=?", project);
        assertThat(post("/internal/v1/specialist-grants", INTERNAL, issueBody()).statusCode()).isEqualTo(403);
        jdbc.update("UPDATE model_policies SET permitted_classes='[\"source\"]' WHERE project_id=?", project);
        for (int i=0;i<16;i++) {
            task = UUID.randomUUID();
            assertThat(post("/internal/v1/specialist-grants", INTERNAL, issueBody()).statusCode()).isEqualTo(200);
        }
        task = UUID.randomUUID();
        assertThat(post("/internal/v1/specialist-grants", INTERNAL, issueBody()).statusCode()).isEqualTo(429);
    }

    private void assertDenied(String token) throws Exception {
        assertThat(post("/internal/v1/specialist-grants/validate", token, Map.of("taskId", task)).statusCode()).isEqualTo(401);
    }
    private Map<String,Object> issueBody() {
        return Map.of("projectId", project, "jobId", job, "leaseEpoch", 1, "taskId", task, "path", "src/Main.java");
    }
    private String issue() throws Exception {
        var response = post("/internal/v1/specialist-grants", INTERNAL, issueBody());
        assertThat(response.statusCode()).withFailMessage(response.body()).isEqualTo(200);
        JsonNode body = JSON.readTree(response.body());
        return body.path("token").asText();
    }
    private Map<String,Object> query(UUID projectId, UUID jobId, UUID taskId, long epoch, String tool, String path) {
        return Map.of("projectId", projectId, "jobId", jobId, "taskId", taskId, "leaseEpoch", epoch, "tool", tool,
                "args", Map.of("path", path));
    }
    private HttpResponse<String> post(String path, String token, Object body) throws Exception {
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:"+port+path))
                .header("Authorization", "Bearer "+token).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body))).build(), HttpResponse.BodyHandlers.ofString());
    }
}
