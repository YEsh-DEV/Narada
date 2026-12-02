package dev.narada.ops;

import dev.narada.connectors.SsrfSafeHttpClient;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Operational diagnostics without ever exposing secret values. */
@RestController
public class DoctorController {
    private final JdbcTemplate jdbc;
    private final SsrfSafeHttpClient http;
    private final boolean rabbitEnabled;
    private final String rabbitHost;
    private final int rabbitPort;
    private final String intelligenceUrl;
    private final boolean internalSecretPresent;
    private final boolean gitAllowedRootsConfigured;

    public DoctorController(
            JdbcTemplate jdbc,
            SsrfSafeHttpClient http,
            @Value("${agentlens.rabbit.enabled:false}") boolean rabbitEnabled,
            @Value("${agentlens.rabbit.host:127.0.0.1}") String rabbitHost,
            @Value("${agentlens.rabbit.port:5672}") int rabbitPort,
            @Value("${agentlens.internal.intelligence-url:http://127.0.0.1:8000/internal/v1/investigations}") String intelligenceUrl,
            @Value("${agentlens.internal.bearer-secret:}") String internalSecret,
            @Value("${agentlens.git.allowed-roots:}") String gitAllowedRoots) {
        this.jdbc = jdbc;
        this.http = http;
        this.rabbitEnabled = rabbitEnabled;
        this.rabbitHost = rabbitHost;
        this.rabbitPort = rabbitPort;
        this.intelligenceUrl = intelligenceUrl;
        this.internalSecretPresent = internalSecret != null && !internalSecret.isBlank();
        this.gitAllowedRootsConfigured = gitAllowedRoots != null && !gitAllowedRoots.isBlank();
    }

    @GetMapping("/api/v1/doctor")
    Map<String, Object> check() {
        Map<String, Object> checks = new LinkedHashMap<>();

        boolean dbOk = false;
        Integer migrations = 0;
        try {
            dbOk = Integer.valueOf(1).equals(jdbc.queryForObject("SELECT 1", Integer.class));
            migrations = jdbc.queryForObject("SELECT COUNT(*) FROM flyway_schema_history WHERE success=true", Integer.class);
        } catch (RuntimeException ignored) {
        }
        checks.put("postgres", Map.of("ok", dbOk, "appliedMigrations", migrations == null ? 0 : migrations));

        boolean rabbitOk = !rabbitEnabled;
        if (rabbitEnabled) {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(rabbitHost, rabbitPort), 1500);
                rabbitOk = true;
            } catch (Exception ignored) {
            }
        }
        checks.put("rabbitmq", Map.of("enabled", rabbitEnabled, "ok", rabbitOk));

        boolean intelligenceOk = false;
        try {
            String healthUrl = intelligenceUrl.replaceFirst("/internal/v1/.*$", "/healthz");
            var res = http.fetch(healthUrl, false, true, 4096);
            intelligenceOk = res.statusCode() == 200;
        } catch (Exception ignored) {
        }
        checks.put("intelligence", Map.of("ok", intelligenceOk));

        checks.put("config", Map.of(
                "internalSecretConfigured", internalSecretPresent,
                "gitAllowedRootsConfigured", gitAllowedRootsConfigured,
                "noLlmModeSupported", true,
                "supportedProviders", java.util.List.of("none", "ollama", "openai", "gemini")));

        boolean allRequiredOk = dbOk && (!rabbitEnabled || rabbitOk);
        return Map.of("healthy", allRequiredOk, "checks", checks);
    }
}
