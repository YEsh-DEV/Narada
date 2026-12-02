package dev.narada.connectors;

import dev.narada.detection.DetectionService;
import dev.narada.identity.AuditService;
import dev.narada.identity.ProjectAccessService;
import dev.narada.identity.ProjectRole;
import dev.narada.registry.RegistryStore;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.security.Principal;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.json.JsonMapper;

@RestController
public class ConnectorController {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private final JdbcTemplate jdbc;
    private final RegistryStore registry;
    private final ProjectAccessService access;
    private final AuditService audit;
    private final SsrfSafeHttpClient http;
    private final ConnectorDestinationPolicy destinationPolicy;
    private final ObservabilityQueryAdapter observability;
    private final PinnedGitReader gitReader;
    private final DetectionService detection;

    public ConnectorController(
            JdbcTemplate jdbc, RegistryStore registry, ProjectAccessService access, AuditService audit,
            SsrfSafeHttpClient http, ConnectorDestinationPolicy destinationPolicy,
            ObservabilityQueryAdapter observability, PinnedGitReader gitReader, DetectionService detection) {
        this.jdbc = jdbc;
        this.registry = registry;
        this.access = access;
        this.audit = audit;
        this.http = http;
        this.destinationPolicy = destinationPolicy;
        this.observability = observability;
        this.gitReader = gitReader;
        this.detection = detection;
    }

    public record CreateConnectorRequest(
            @NotNull UUID serviceId,
            @NotBlank @Size(max = 64) @Pattern(regexp = "[A-Za-z0-9._-]+") String environment,
            @NotBlank @Pattern(regexp = "HEALTH_HTTP|PROMETHEUS|LOKI|GIT") String kind,
            @NotBlank @Size(max = 120) String name,
            @Size(max = 512) String targetUrl,
            boolean allowPrivateNetwork,
            Map<String, Object> config,
            @Size(max = 128) String secretRef) {}

    public record ConnectorView(
            UUID id, UUID projectId, UUID serviceId, String environment, String kind, String name,
            String targetUrl, boolean allowPrivateNetwork, boolean secretConfigured,
            boolean enabled, String lastStatus, String lastError, Instant lastCheckedAt) {}

    public record PatchConnectorRequest(@NotNull Boolean enabled) {}

    @GetMapping("/api/v1/projects/{projectId}/connections")
    List<ConnectorView> listConnections(@PathVariable UUID projectId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return jdbc.query(
                """
                SELECT id, project_id, service_id, environment, kind, name, target_url,
                       allow_private_network, secret_ref, enabled, last_status, last_error, last_checked_at
                FROM connector_configs WHERE project_id=? ORDER BY created_at DESC
                """,
                (rs, row) -> mapView(rs),
                projectId);
    }

    private static ConnectorView mapView(java.sql.ResultSet rs) throws java.sql.SQLException {
        return new ConnectorView(
                rs.getObject("id", UUID.class),
                rs.getObject("project_id", UUID.class),
                rs.getObject("service_id", UUID.class),
                rs.getString("environment"),
                rs.getString("kind"),
                rs.getString("name"),
                rs.getString("target_url"),
                rs.getBoolean("allow_private_network"),
                rs.getString("secret_ref") != null && !rs.getString("secret_ref").isBlank(),
                rs.getBoolean("enabled"),
                rs.getString("last_status"),
                rs.getString("last_error"),
                rs.getTimestamp("last_checked_at") == null ? null : rs.getTimestamp("last_checked_at").toInstant());
    }

    @PostMapping("/api/v1/projects/{projectId}/connections")
    @ResponseStatus(HttpStatus.CREATED)
    ConnectorView createConnection(
            @PathVariable UUID projectId,
            @Valid @RequestBody CreateConnectorRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.OWNER);
        registry.requireServiceExists(projectId, req.serviceId(), req.environment());
        if (!"GIT".equals(req.kind())) {
            try {
                destinationPolicy.verifyDestination(req.targetUrl(), req.allowPrivateNetwork(), java.net.InetAddress::getAllByName);
            } catch (java.net.UnknownHostException ex) {
                throw new IllegalArgumentException("Unresolvable connector host");
            } catch (SecurityException ex) {
                audit.record(projectId, principal.getName(), "CONNECTION_DENIED_POLICY", req.serviceId());
                throw ex;
            }
        }
        UUID id = UUID.randomUUID();
        String configJson = JSON.writeValueAsString(req.config() == null ? Map.of() : req.config());
        jdbc.update(
                """
                INSERT INTO connector_configs(
                    id, project_id, service_id, environment, kind, name, target_url,
                    allow_private_network, config_json, secret_ref, last_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, 'UNKNOWN')
                """,
                id, projectId, req.serviceId(), req.environment(), req.kind(), req.name().trim(),
                req.targetUrl() == null ? null : req.targetUrl().trim(),
                req.allowPrivateNetwork(), configJson,
                req.secretRef() == null || req.secretRef().isBlank() ? null : req.secretRef().trim());
        audit.record(projectId, principal.getName(), "CONNECTION_CREATED", id);
        return new ConnectorView(
                id, projectId, req.serviceId(), req.environment(), req.kind(), req.name().trim(),
                req.targetUrl(), req.allowPrivateNetwork(),
                req.secretRef() != null && !req.secretRef().isBlank(),
                true, "UNKNOWN", null, null);
    }

    @PostMapping("/api/v1/projects/{projectId}/connections/{connectionId}/check")
    ConnectorView checkConnection(
            @PathVariable UUID projectId,
            @PathVariable UUID connectionId,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        var row = jdbc.query(
                        """
                        SELECT c.id, c.service_id, c.environment, c.kind, c.name, c.target_url,
                               c.allow_private_network, c.secret_ref, c.enabled, s.name AS service_name
                        FROM connector_configs c
                        JOIN services s ON s.project_id=c.project_id AND s.id=c.service_id AND s.environment=c.environment
                        WHERE c.project_id=? AND c.id=?
                        """,
                        (rs, n) -> Map.of(
                                "serviceId", rs.getObject("service_id", UUID.class),
                                "environment", rs.getString("environment"),
                                "kind", rs.getString("kind"),
                                "name", rs.getString("name"),
                                "targetUrl", rs.getString("target_url") == null ? "" : rs.getString("target_url"),
                                "allowPrivate", rs.getBoolean("allow_private_network"),
                                "secretConfigured", rs.getString("secret_ref") != null && !rs.getString("secret_ref").isBlank(),
                                "enabled", rs.getBoolean("enabled"),
                                "serviceName", rs.getString("service_name")),
                        projectId, connectionId)
                .stream()
                .findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));

        UUID serviceId = (UUID) row.get("serviceId");
        String environment = (String) row.get("environment");
        String kind = (String) row.get("kind");
        String targetUrl = (String) row.get("targetUrl");
        boolean allowPrivate = (Boolean) row.get("allowPrivate");
        String serviceName = (String) row.get("serviceName");

        String status = "UNKNOWN";
        String errorMsg = null;
        try {
            switch (kind) {
                case "HEALTH_HTTP" -> {
                    destinationPolicy.verifyDestination(targetUrl, allowPrivate, java.net.InetAddress::getAllByName);
                    SsrfSafeHttpClient.HttpResult res = http.fetch(
                            targetUrl, false, allowPrivate, 4096, java.net.InetAddress::getAllByName, destinationPolicy);
                    boolean healthy = res.statusCode() >= 200 && res.statusCode() < 400;
                    status = healthy ? "HEALTHY" : "UNHEALTHY";
                    if (!healthy) errorMsg = "HTTP " + res.statusCode();
                    detection.recordObservation(projectId, serviceId, environment, "HEALTH_HTTP",
                            healthy ? "OK" : "FAILED", (double) res.durationMs(), Map.of("status", res.statusCode()));
                    detection.evaluateService(projectId, serviceId, environment, principal.getName());
                }
                case "PROMETHEUS" -> {
                    destinationPolicy.verifyDestination(targetUrl, allowPrivate, java.net.InetAddress::getAllByName);
                    var res = observability.queryPrometheus(targetUrl, allowPrivate, serviceName, "up", destinationPolicy);
                    status = res.ok() ? "HEALTHY" : "UNHEALTHY";
                    if (!res.ok()) errorMsg = res.rawExcerpt();
                }
                case "LOKI" -> {
                    destinationPolicy.verifyDestination(targetUrl, allowPrivate, java.net.InetAddress::getAllByName);
                    Instant now = Instant.now();
                    var res = observability.queryLoki(targetUrl, allowPrivate, serviceName, now.minusSeconds(300), now, 5, destinationPolicy);
                    status = res.ok() ? "HEALTHY" : "UNHEALTHY";
                    if (!res.ok()) errorMsg = "Loki query failed";
                }
                case "GIT" -> {
                    boolean ok = gitReader.checkRepository(targetUrl);
                    status = ok ? "HEALTHY" : "UNHEALTHY";
                }
                default -> status = "UNKNOWN";
            }
        } catch (Exception ex) {
            status = "UNHEALTHY";
            errorMsg = ex.getClass().getSimpleName();
            if ("HEALTH_HTTP".equals(kind)) {
                detection.recordObservation(projectId, serviceId, environment, "HEALTH_HTTP", "FAILED", null, Map.of("error", errorMsg));
                detection.evaluateService(projectId, serviceId, environment, principal.getName());
            }
        }

        jdbc.update(
                "UPDATE connector_configs SET last_checked_at=clock_timestamp(), last_status=?, last_error=? WHERE project_id=? AND id=?",
                status, errorMsg, projectId, connectionId);
        audit.record(projectId, principal.getName(), "CONNECTION_CHECKED", connectionId);

        return new ConnectorView(
                connectionId, projectId, serviceId, environment, kind, (String) row.get("name"),
                targetUrl, allowPrivate, (Boolean) row.get("secretConfigured"),
                (Boolean) row.get("enabled"), status, errorMsg, Instant.now());
    }

    @PatchMapping("/api/v1/projects/{projectId}/connections/{connectionId}")
    ConnectorView updateConnection(
            @PathVariable UUID projectId,
            @PathVariable UUID connectionId,
            @Valid @RequestBody PatchConnectorRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.OWNER);
        List<ConnectorView> updated = jdbc.query(
                """
                UPDATE connector_configs SET enabled=? WHERE project_id=? AND id=?
                RETURNING id, project_id, service_id, environment, kind, name, target_url,
                          allow_private_network, secret_ref, enabled, last_status, last_error, last_checked_at
                """,
                (rs, row) -> mapView(rs),
                req.enabled(), projectId, connectionId);
        if (updated.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        audit.record(projectId, principal.getName(), req.enabled() ? "CONNECTION_ENABLED" : "CONNECTION_DISABLED", connectionId);
        return updated.getFirst();
    }

    @DeleteMapping("/api/v1/projects/{projectId}/connections/{connectionId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void deleteConnection(@PathVariable UUID projectId, @PathVariable UUID connectionId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.OWNER);
        int deleted = jdbc.update("DELETE FROM connector_configs WHERE project_id=? AND id=?", projectId, connectionId);
        if (deleted == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        audit.record(projectId, principal.getName(), "CONNECTION_DELETED", connectionId);
    }
}
