package dev.narada.ops;

import com.sun.net.httpserver.HttpServer;
import dev.narada.connectors.SsrfSafeHttpClient;
import dev.narada.identity.AuditService;
import dev.narada.identity.ProjectAccessService;
import dev.narada.identity.ProjectRole;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.web.server.ResponseStatusException;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class ModelPolicyControllerTest {
    @Test
    void qualifyFailsWith503WhenOllamaUnreachableOrModelAbsentAndSucceedsWhenAvailable() throws Exception {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        ProjectAccessService access = mock(ProjectAccessService.class);
        AuditService audit = mock(AuditService.class);
        ModelPolicyController controller = new ModelPolicyController(jdbc, access, audit, new SsrfSafeHttpClient());

        UUID projectId = UUID.randomUUID();
        HttpServer ollama = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        ollama.createContext("/api/tags", ex -> {
            byte[] body = "{\"models\":[{\"name\":\"qwen2.5:7b-instruct\"}]}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        ollama.start();
        try {
            int port = ollama.getAddress().getPort();
            var missingModelPolicy = new ModelPolicyController.ModelPolicyView(
                    projectId, "ollama", "llama3:8b", "http://127.0.0.1:" + port,
                    false, List.of("metadata"), null, null, Instant.now());

            when(jdbc.query(anyString(), any(RowMapper.class), eq(projectId)))
                    .thenReturn(List.of(missingModelPolicy));

            assertThatThrownBy(() -> controller.qualifyPolicy(projectId, () -> "owner@test"))
                    .isInstanceOf(ResponseStatusException.class)
                    .hasMessageContaining("Configured model unavailable");
            verify(audit).record(projectId, "owner@test", "MODEL_POLICY_QUALIFICATION_FAILED", projectId);
            verify(jdbc, never()).update(contains("qualified_at"), anyString(), eq(projectId));

            var validModelPolicy = new ModelPolicyController.ModelPolicyView(
                    projectId, "ollama", "qwen2.5:7b-instruct", "http://127.0.0.1:" + port,
                    false, List.of("metadata"), null, null, Instant.now());
            var qualifiedPolicy = new ModelPolicyController.ModelPolicyView(
                    projectId, "ollama", "qwen2.5:7b-instruct", "http://127.0.0.1:" + port,
                    false, List.of("metadata"), "fp", Instant.now(), Instant.now());
            when(jdbc.query(anyString(), any(RowMapper.class), eq(projectId)))
                    .thenReturn(List.of(validModelPolicy), List.of(qualifiedPolicy));

            var result = controller.qualifyPolicy(projectId, () -> "owner@test");
            assertThat(result.qualifiedAt()).isNotNull();
            verify(jdbc).update(contains("qualified_at"), anyString(), eq(projectId));
            verify(audit).record(projectId, "owner@test", "MODEL_POLICY_QUALIFIED", projectId);
        } finally {
            ollama.stop(0);
        }

        // Unreachable port fails cleanly with 503
        int closedPort;
        try (var s = new java.net.ServerSocket(0)) {
            closedPort = s.getLocalPort();
        }
        var unreachablePolicy = new ModelPolicyController.ModelPolicyView(
                projectId, "ollama", "qwen2.5:7b-instruct", "http://127.0.0.1:" + closedPort,
                false, List.of("metadata"), null, null, Instant.now());
        when(jdbc.query(anyString(), any(RowMapper.class), eq(projectId)))
                .thenReturn(List.of(unreachablePolicy));
        assertThatThrownBy(() -> controller.qualifyPolicy(projectId, () -> "owner@test"))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("unreachable");
        verify(access, atLeastOnce()).requireAccess("owner@test", projectId, ProjectRole.OWNER);
    }

    @Test
    void geminiHostedPolicyEnforcesApprovedOriginAndEgressApproval() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        ProjectAccessService access = mock(ProjectAccessService.class);
        AuditService audit = mock(AuditService.class);
        ModelPolicyController controller = new ModelPolicyController(jdbc, access, audit, new SsrfSafeHttpClient());
        UUID projectId = UUID.randomUUID();

        // Reject arbitrary destination or unapproved hosted egress
        assertThatThrownBy(() -> controller.updatePolicy(
                projectId,
                new ModelPolicyController.UpdateModelPolicyRequest(
                        "gemini", "gemini-2.5-flash", "https://evil.example.com", true, List.of("metadata")),
                () -> "owner@test"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("generativelanguage.googleapis.com");

        assertThatThrownBy(() -> controller.updatePolicy(
                projectId,
                new ModelPolicyController.UpdateModelPolicyRequest(
                        "gemini", "gemini-2.5-flash", "https://generativelanguage.googleapis.com", false, List.of("metadata")),
                () -> "owner@test"))
                .isInstanceOf(IllegalArgumentException.class);

        // Unapproved hosted egress on qualifyPolicy -> 403 Forbidden
        var unapproved = new ModelPolicyController.ModelPolicyView(
                projectId, "gemini", "gemini-2.5-flash", "https://generativelanguage.googleapis.com",
                false, List.of("metadata"), null, null, Instant.now());
        when(jdbc.query(anyString(), any(RowMapper.class), eq(projectId))).thenReturn(List.of(unapproved));
        assertThatThrownBy(() -> controller.qualifyPolicy(projectId, () -> "owner@test"))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("Hosted egress not approved");

        // Valid Gemini hosted policy persists cleanly without calling external API
        var savedView = new ModelPolicyController.ModelPolicyView(
                projectId, "gemini", "gemini-2.5-flash", "https://generativelanguage.googleapis.com",
                true, List.of("metadata", "logs"), null, null, Instant.now());
        when(jdbc.query(anyString(), any(RowMapper.class), eq(projectId))).thenReturn(List.of(savedView));
        var updated = controller.updatePolicy(
                projectId,
                new ModelPolicyController.UpdateModelPolicyRequest(
                        "gemini", "gemini-2.5-flash", "https://generativelanguage.googleapis.com", true, List.of("metadata", "logs")),
                () -> "owner@test");
        assertThat(updated.provider()).isEqualTo("gemini");
        assertThat(updated.endpoint()).isEqualTo("https://generativelanguage.googleapis.com");
        assertThat(updated.hostedEgressApproved()).isTrue();
    }
}
