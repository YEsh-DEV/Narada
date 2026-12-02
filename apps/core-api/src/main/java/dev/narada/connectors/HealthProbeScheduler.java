package dev.narada.connectors;

import dev.narada.detection.DetectionService;
import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Periodically polls enabled HEALTH_HTTP and PROMETHEUS connectors without overlapping runs
 * and drives deterministic detection rule evaluation with sample freshness checks.
 */
@Component
public class HealthProbeScheduler {
    private static final Logger log = LoggerFactory.getLogger(HealthProbeScheduler.class);
    private final JdbcTemplate jdbc;
    private final SsrfSafeHttpClient http;
    private final ConnectorDestinationPolicy destinationPolicy;
    private final ObservabilityQueryAdapter observability;
    private final DetectionService detection;
    private final boolean enabled;
    private final long maxPrometheusAgeSeconds;
    private final Clock clock;
    private final AtomicBoolean cycleActive = new AtomicBoolean(false);

    @Autowired
    public HealthProbeScheduler(
            JdbcTemplate jdbc,
            SsrfSafeHttpClient http,
            ConnectorDestinationPolicy destinationPolicy,
            ObservabilityQueryAdapter observability,
            DetectionService detection,
            @Value("${agentlens.probes.enabled:true}") boolean enabled,
            @Value("${agentlens.detection.max-prometheus-sample-age-seconds:120}") long maxPrometheusAgeSeconds) {
        this(jdbc, http, destinationPolicy, observability, detection, enabled, maxPrometheusAgeSeconds, Clock.systemUTC());
    }

    public HealthProbeScheduler(
            JdbcTemplate jdbc,
            SsrfSafeHttpClient http,
            ConnectorDestinationPolicy destinationPolicy,
            ObservabilityQueryAdapter observability,
            DetectionService detection,
            boolean enabled,
            long maxPrometheusAgeSeconds,
            Clock clock) {
        this.jdbc = jdbc;
        this.http = http;
        this.destinationPolicy = destinationPolicy;
        this.observability = observability;
        this.detection = detection;
        this.enabled = enabled;
        this.maxPrometheusAgeSeconds = Math.max(10L, maxPrometheusAgeSeconds);
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    private record ProbeTarget(
            UUID id, UUID projectId, UUID serviceId, String environment, String kind,
            String serviceName, String targetUrl, boolean allowPrivate) {}

    @Scheduled(fixedDelayString = "${agentlens.probes.interval-ms:30000}")
    public void runDueProbes() {
        if (!enabled || !cycleActive.compareAndSet(false, true)) {
            return;
        }
        try {
            List<ProbeTarget> targets = jdbc.query(
                    """
                    SELECT c.id, c.project_id, c.service_id, c.environment, c.kind, s.name AS service_name,
                           c.target_url, c.allow_private_network
                    FROM connector_configs c
                    JOIN services s ON s.project_id=c.project_id AND s.id=c.service_id AND s.environment=c.environment
                    WHERE c.kind IN ('HEALTH_HTTP', 'PROMETHEUS') AND c.enabled = true AND c.target_url IS NOT NULL
                    ORDER BY COALESCE(c.last_checked_at, to_timestamp(0)) ASC
                    LIMIT 25
                    """,
                    (rs, n) -> new ProbeTarget(
                            rs.getObject("id", UUID.class),
                            rs.getObject("project_id", UUID.class),
                            rs.getObject("service_id", UUID.class),
                            rs.getString("environment"),
                            rs.getString("kind"),
                            rs.getString("service_name"),
                            rs.getString("target_url"),
                            rs.getBoolean("allow_private_network")));
            for (ProbeTarget target : targets) {
                if ("PROMETHEUS".equals(target.kind())) {
                    pollPrometheus(target);
                } else {
                    probeOne(target);
                }
            }
        } finally {
            cycleActive.set(false);
        }
    }

    public void probeOne(ProbeTarget target) {
        String status = "UNKNOWN";
        String error = null;
        try {
            destinationPolicy.verifyDestination(target.targetUrl(), target.allowPrivate(), InetAddress::getAllByName);
            SsrfSafeHttpClient.HttpResult res = http.fetch(
                    target.targetUrl(), false, target.allowPrivate(), 4096, InetAddress::getAllByName, destinationPolicy);
            boolean healthy = res.statusCode() >= 200 && res.statusCode() < 400;
            status = healthy ? "HEALTHY" : "UNHEALTHY";
            if (!healthy) {
                error = "HTTP " + res.statusCode();
            }
            detection.recordObservation(
                    target.projectId(), target.serviceId(), target.environment(),
                    "HEALTH_HTTP", healthy ? "OK" : "FAILED", (double) res.durationMs(),
                    Map.of("status", res.statusCode(), "connectorId", target.id().toString()),
                    clock.instant());
        } catch (Exception ex) {
            log.debug("Health probe failed for connector {}", target.id(), ex);
            status = "UNHEALTHY";
            error = ex.getClass().getSimpleName();
            detection.recordObservation(
                    target.projectId(), target.serviceId(), target.environment(),
                    "HEALTH_HTTP", "FAILED", null, Map.of("error", error), clock.instant());
        }
        updateAndEvaluate(target, status, error);
    }

    public void pollPrometheus(ProbeTarget target) {
        String status = "UNKNOWN";
        String error = null;
        boolean anyReachable = false;
        for (String[] pair : new String[][] {
                {"error_rate", "PROMETHEUS_ERROR_RATE"},
                {"latency_p95", "PROMETHEUS_LATENCY_P95"}}) {
            String template = pair[0];
            String sourceKind = pair[1];
            try {
                var res = observability.queryPrometheus(
                        target.targetUrl(), target.allowPrivate(), target.serviceName(), template, destinationPolicy);
                if (!res.ok()) {
                    error = res.rawExcerpt();
                    detection.recordObservation(
                            target.projectId(), target.serviceId(), target.environment(),
                            sourceKind, "UNKNOWN", null, Map.of("reason", "query_failed"), clock.instant());
                    continue;
                }
                anyReachable = true;
                Instant sampleTs = res.sampleTimestamp();
                boolean stale = sampleTs == null
                        || Duration.between(sampleTs, clock.instant()).getSeconds() > maxPrometheusAgeSeconds;
                boolean zeroTraffic = res.requestRate() != null && res.requestRate() <= 0.0;
                if (res.value() == null || stale || zeroTraffic) {
                    String reason = res.value() == null ? "empty_or_nan" : (stale ? "stale_sample" : "zero_traffic");
                    detection.recordObservation(
                            target.projectId(), target.serviceId(), target.environment(),
                            sourceKind, "UNKNOWN", null,
                            Map.of("reason", reason, "connectorId", target.id().toString()),
                            clock.instant());
                } else {
                    Map<String, Object> detail = new java.util.LinkedHashMap<>();
                    detail.put("connectorId", target.id().toString());
                    detail.put("metricTimestamp", sampleTs.toString());
                    if (res.requestRate() != null) {
                        detail.put("requestRate", res.requestRate());
                    }
                    detection.recordObservation(
                            target.projectId(), target.serviceId(), target.environment(),
                            sourceKind, "OK", res.value(), detail, clock.instant());
                }
            } catch (Exception ex) {
                log.debug("Prometheus metric poll failed for connector {} template {}", target.id(), template, ex);
                error = ex.getClass().getSimpleName();
                detection.recordObservation(
                        target.projectId(), target.serviceId(), target.environment(),
                        sourceKind, "UNKNOWN", null, Map.of("error", error), clock.instant());
            }
        }
        status = anyReachable ? "HEALTHY" : "UNKNOWN";
        updateAndEvaluate(target, status, error);
    }

    private void updateAndEvaluate(ProbeTarget target, String status, String error) {
        String safeError = error == null ? null : error.substring(0, Math.min(error.length(), 250));
        jdbc.update(
                "UPDATE connector_configs SET last_checked_at=clock_timestamp(), last_status=?, last_error=? WHERE project_id=? AND id=?",
                status, safeError, target.projectId(), target.id());
        try {
            detection.evaluateService(target.projectId(), target.serviceId(), target.environment(), "probe-scheduler");
        } catch (RuntimeException ex) {
            log.warn("Rule evaluation failed after poll for service {}", target.serviceId(), ex);
        }
    }
}
