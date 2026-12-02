package dev.narada.ops;

import dev.narada.connectors.SsrfSafeHttpClient;
import java.net.ServerSocket;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class DoctorControllerTest {
    @Test
    @SuppressWarnings("unchecked")
    void reportsFailuresAccuratelyWhenDbRabbitIntelligenceOrConfigAreMissing() throws Exception {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(jdbc.queryForObject("SELECT 1", Integer.class))
                .thenThrow(new DataAccessResourceFailureException("db down"));

        int closedRabbitPort;
        int closedIntelPort;
        try (ServerSocket s1 = new ServerSocket(0); ServerSocket s2 = new ServerSocket(0)) {
            closedRabbitPort = s1.getLocalPort();
            closedIntelPort = s2.getLocalPort();
        }

        DoctorController doctor = new DoctorController(
                jdbc,
                new SsrfSafeHttpClient(),
                true,
                "127.0.0.1",
                closedRabbitPort,
                "http://127.0.0.1:" + closedIntelPort + "/internal/v1/investigations",
                "",
                "");

        Map<String, Object> result = doctor.check();
        assertThat(result.get("healthy")).isEqualTo(false);
        Map<String, Object> checks = (Map<String, Object>) result.get("checks");
        assertThat(((Map<String, Object>) checks.get("postgres")).get("ok")).isEqualTo(false);
        assertThat(((Map<String, Object>) checks.get("rabbitmq")).get("ok")).isEqualTo(false);
        assertThat(((Map<String, Object>) checks.get("intelligence")).get("ok")).isEqualTo(false);
        Map<String, Object> cfg = (Map<String, Object>) checks.get("config");
        assertThat(cfg.get("internalSecretConfigured")).isEqualTo(false);
        assertThat(cfg.get("gitAllowedRootsConfigured")).isEqualTo(false);
    }
}
