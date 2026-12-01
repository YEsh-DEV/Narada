package dev.narada.connectors;

import dev.narada.detection.DetectionService;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Periodically executes enabled HEALTH_HTTP connectors and triggers deterministic rule evaluation. */
@Component
public class HealthProbeScheduler {
    private static final Logger log = LoggerFactory.getLogger(HealthProbeScheduler.class);
    private final JdbcTemplate jdbc;
    private final SsrfSafeHttpClient http;
    private final DetectionService detection;
    private final boolean enabled;

    public HealthProbeScheduler(
            JdbcTemplate jdbc,
            SsrfSafeHttpClient http,
            DetectionService detection,
            @Value("${agentlens.probes.enabled:true}") boolean enabled) {
        this.jdbc = jdbc;
        this.http = http;
        this.detection = detection;
        this.enabled = enabled;
    }

    private record ProbeTarget(UUID id, UUID projectId, UUID serviceId, String environment, String targetUrl, boolean allowPrivate) {}

    @Scheduled(fixedDelayString = "${agentlens.probes.interval-ms:30000}")
    public void runDueProbes() {
        if (!enabled) {
            return;
        }
        List<ProbeTarget> targets = jdbc.query(
                """
                SELECT id, project_id, service_id, environment, target_url, allow_private_network
                FROM connector_configs
                WHERE kind = 'HEALTH_HTTP' AND enabled = true AND target_url IS NOT NULL
                ORDER BY COALESCE(last_checked_at, to_timestamp(0)) ASC
                LIMIT 25
                """,
                (rs, n) -> new ProbeTarget(
                        rs.getObject("id", UUID.class),
                        rs.getObject("project_id", UUID.class),
                        rs.getObject("service_id", UUID.class),
                        rs.getString("environment"),
                        rs.getString("target_url"),
                        rs.getBoolean("allow_private_network")));
        for (ProbeTarget target : targets) {
            probeOne(target);
        }
    }

    public void probeOne(ProbeTarget target) {
        String status = "UNKNOWN";
        String error = null;
        try {
            SsrfSafeHttpClient.HttpResult res = http.fetch(target.targetUrl(), false, target.allowPrivate(), 4096);
            boolean healthy = res.statusCode() >= 200 && res.statusCode() < 400;
            status = healthy ? "HEALTHY" : "UNHEALTHY";
            if (!healthy) {
                error = "HTTP " + res.statusCode();
            }
            detection.recordObservation(
                    target.projectId(), target.serviceId(), target.environment(),
                    "HEALTH_HTTP", healthy ? "OK" : "FAILED", (double) res.durationMs(),
                    Map.of("status", res.statusCode(), "connectorId", target.id().toString()));
        } catch (Exception ex) {
            log.debug("Health probe failed for connector {}", target.id(), ex);
            status = "UNHEALTHY";
            error = ex.getClass().getSimpleName();
            detection.recordObservation(
                    target.projectId(), target.serviceId(), target.environment(),
                    "HEALTH_HTTP", "FAILED", null, Map.of("error", error));
        }
        jdbc.update(
                "UPDATE connector_configs SET last_checked_at=clock_timestamp(), last_status=?, last_error=? WHERE project_id=? AND id=?",
                status, error, target.projectId(), target.id());
        try {
            detection.evaluateService(target.projectId(), target.serviceId(), target.environment(), "probe-scheduler");
        } catch (RuntimeException ex) {
            log.warn("Rule evaluation failed after probe for service {}", target.serviceId(), ex);
        }
    }
}
