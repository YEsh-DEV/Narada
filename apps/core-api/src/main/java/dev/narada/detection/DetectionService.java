package dev.narada.detection;

import dev.narada.identity.AuditService;
import dev.narada.incidents.IncidentStore;
import dev.narada.registry.RegistryStore;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

@Service
public class DetectionService {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private final JdbcTemplate jdbc;
    private final DetectionRules rules;
    private final IncidentStore incidents;
    private final RegistryStore registry;
    private final AuditService audit;
    private final Clock clock;
    private final long maxObservationAgeSeconds;

    public DetectionService(
            JdbcTemplate jdbc, DetectionRules rules, IncidentStore incidents,
            RegistryStore registry, AuditService audit) {
        this(jdbc, rules, incidents, registry, audit, Clock.systemUTC(), 300L);
    }

    @Autowired
    public DetectionService(
            JdbcTemplate jdbc,
            DetectionRules rules,
            IncidentStore incidents,
            RegistryStore registry,
            AuditService audit,
            @Value("${agentlens.detection.max-observation-age-seconds:300}") long maxObservationAgeSeconds) {
        this(jdbc, rules, incidents, registry, audit, Clock.systemUTC(), maxObservationAgeSeconds);
    }

    public DetectionService(
            JdbcTemplate jdbc, DetectionRules rules, IncidentStore incidents,
            RegistryStore registry, AuditService audit, Clock clock, long maxObservationAgeSeconds) {
        this.jdbc = jdbc;
        this.rules = rules;
        this.incidents = incidents;
        this.registry = registry;
        this.audit = audit;
        this.clock = clock == null ? Clock.systemUTC() : clock;
        this.maxObservationAgeSeconds = Math.max(10L, maxObservationAgeSeconds);
    }

    public record RuleRecord(UUID id, UUID projectId, UUID serviceId, String environment,
                             String kind, int version, Map<String, Object> config, boolean enabled, int cooldownSeconds) {}

    public record AgentRunInput(
            UUID serviceId, String environment, String runId, String status, boolean complete,
            int totalToolCalls, int failedToolCalls, long durationMs, List<Map<String, Object>> events) {}

    @Transactional
    public RuleRecord upsertRule(
            UUID projectId, UUID serviceId, String environment, String kind,
            Map<String, Object> config, int cooldownSeconds, String actor) {
        registry.requireServiceExists(projectId, serviceId, environment);
        rules.get(kind); // Validates kind exists
        UUID id = UUID.randomUUID();
        String configJson = JSON.writeValueAsString(config == null ? Map.of() : config);
        jdbc.update(
                """
                INSERT INTO rules(id, project_id, service_id, environment, kind, config_json, cooldown_seconds)
                VALUES (?, ?, ?, ?, ?, ?::jsonb, ?)
                """,
                id, projectId, serviceId, environment, kind, configJson, Math.clamp(cooldownSeconds, 10, 86400));
        audit.record(projectId, actor, "RULE_CREATED", id);
        return new RuleRecord(id, projectId, serviceId, environment, kind, 1, config == null ? Map.of() : config, true, cooldownSeconds);
    }

    public List<RuleRecord> listRules(UUID projectId, UUID serviceId, String environment) {
        StringBuilder sql = new StringBuilder(
                "SELECT id, project_id, service_id, environment, kind, version, config_json::text, enabled, cooldown_seconds FROM rules WHERE project_id=?");
        var params = new java.util.ArrayList<Object>();
        params.add(projectId);
        if (serviceId != null) {
            sql.append(" AND service_id=?");
            params.add(serviceId);
        }
        if (environment != null && !environment.isBlank()) {
            sql.append(" AND environment=?");
            params.add(environment.trim());
        }
        sql.append(" ORDER BY environment ASC, kind ASC, id ASC LIMIT 200");
        return jdbc.query(sql.toString(), (rs, row) -> mapRule(rs), params.toArray());
    }

    @Transactional
    public RuleRecord updateRule(
            UUID projectId, UUID ruleId, Map<String, Object> config,
            Boolean enabled, Integer cooldownSeconds, String actor) {
        RuleRecord current = jdbc.query(
                        "SELECT id, project_id, service_id, environment, kind, version, config_json::text, enabled, cooldown_seconds FROM rules WHERE project_id=? AND id=?",
                        (rs, row) -> mapRule(rs),
                        projectId, ruleId)
                .stream()
                .findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        Map<String, Object> nextConfig = config != null ? config : current.config();
        boolean nextEnabled = enabled != null ? enabled : current.enabled();
        int nextCooldown = cooldownSeconds != null ? Math.clamp(cooldownSeconds, 10, 86400) : current.cooldownSeconds();
        int nextVersion = current.version() + 1;
        jdbc.update(
                "UPDATE rules SET version=?, config_json=?::jsonb, enabled=?, cooldown_seconds=? WHERE project_id=? AND id=?",
                nextVersion, JSON.writeValueAsString(nextConfig), nextEnabled, nextCooldown, projectId, ruleId);
        audit.record(projectId, actor, "RULE_UPDATED", ruleId);
        return new RuleRecord(current.id(), projectId, current.serviceId(), current.environment(),
                current.kind(), nextVersion, nextConfig, nextEnabled, nextCooldown);
    }

    @Transactional
    public void deleteRule(UUID projectId, UUID ruleId, String actor) {
        int deleted = jdbc.update("DELETE FROM rules WHERE project_id=? AND id=?", projectId, ruleId);
        if (deleted == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        audit.record(projectId, actor, "RULE_DELETED", ruleId);
    }

    private static RuleRecord mapRule(java.sql.ResultSet rs) throws java.sql.SQLException {
        return new RuleRecord(
                rs.getObject("id", UUID.class),
                rs.getObject("project_id", UUID.class),
                rs.getObject("service_id", UUID.class),
                rs.getString("environment"),
                rs.getString("kind"),
                rs.getInt("version"),
                parseMap(rs.getString(7)),
                rs.getBoolean("enabled"),
                rs.getInt("cooldown_seconds"));
    }

    public void recordObservation(
            UUID projectId, UUID serviceId, String environment, String sourceKind,
            String status, Double value, Map<String, Object> detail) {
        recordObservation(projectId, serviceId, environment, sourceKind, status, value, detail, clock.instant());
    }

    public void recordObservation(
            UUID projectId, UUID serviceId, String environment, String sourceKind,
            String status, Double value, Map<String, Object> detail, Instant observedAt) {
        registry.requireServiceExists(projectId, serviceId, environment);
        Instant effectiveTs = observedAt == null ? clock.instant() : observedAt;
        jdbc.update(
                """
                INSERT INTO observations(id, project_id, service_id, environment, source_kind, status, value_num, detail_json, observed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?)
                """,
                UUID.randomUUID(), projectId, serviceId, environment, sourceKind, status, value,
                JSON.writeValueAsString(detail == null ? Map.of() : detail),
                Timestamp.from(effectiveTs));
    }

    @Transactional
    public List<RuleDecision> evaluateService(UUID projectId, UUID serviceId, String environment, String actor) {
        String serviceName = jdbc.query(
                        "SELECT name FROM services WHERE project_id=? AND id=? AND environment=?",
                        (rs, row) -> rs.getString(1),
                        projectId, serviceId, environment)
                .stream()
                .findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));

        Timestamp freshnessCutoff = Timestamp.from(clock.instant().minusSeconds(maxObservationAgeSeconds));
        List<DetectionRule.ObservationSample> samples = jdbc.query(
                """
                SELECT source_kind, status, value_num, detail_json::text
                FROM observations
                WHERE project_id=? AND service_id=? AND environment=? AND observed_at >= ?
                ORDER BY observed_at DESC LIMIT 40
                """,
                (rs, row) -> new DetectionRule.ObservationSample(
                        rs.getString("source_kind"),
                        rs.getString("status"),
                        rs.getObject("value_num") == null ? null : rs.getDouble("value_num"),
                        parseMap(rs.getString(4))),
                projectId, serviceId, environment, freshnessCutoff);

        DetectionRule.AgentRunSample latestRun = jdbc.query(
                        """
                        SELECT run_id, status, complete, total_tool_calls, failed_tool_calls, duration_ms
                        FROM agent_runs
                        WHERE project_id=? AND service_id=? AND environment=? AND observed_at >= ?
                        ORDER BY observed_at DESC LIMIT 1
                        """,
                        (rs, row) -> new DetectionRule.AgentRunSample(
                                rs.getString("run_id"),
                                rs.getString("status"),
                                rs.getBoolean("complete"),
                                rs.getInt("total_tool_calls"),
                                rs.getInt("failed_tool_calls"),
                                rs.getLong("duration_ms")),
                        projectId, serviceId, environment, freshnessCutoff)
                .stream()
                .findFirst()
                .orElse(null);

        var window = new DetectionRule.ObservationWindow(serviceName, environment, samples, latestRun);

        List<RuleRecord> activeRules = jdbc.query(
                """
                SELECT id, project_id, service_id, environment, kind, version, config_json::text, enabled, cooldown_seconds
                FROM rules WHERE project_id=? AND service_id=? AND environment=? AND enabled=true
                """,
                (rs, row) -> new RuleRecord(
                        rs.getObject("id", UUID.class),
                        rs.getObject("project_id", UUID.class),
                        rs.getObject("service_id", UUID.class),
                        rs.getString("environment"),
                        rs.getString("kind"),
                        rs.getInt("version"),
                        parseMap(rs.getString(7)),
                        rs.getBoolean("enabled"),
                        rs.getInt("cooldown_seconds")),
                projectId, serviceId, environment);

        List<RuleDecision> decisions = new java.util.ArrayList<>();
        for (RuleRecord rule : activeRules) {
            RuleDecision decision = rules.get(rule.kind()).evaluate(window, rule.config(), rule.version());
            decisions.add(decision);
            if (decision.status() == RuleDecision.Status.TRIGGERED && !inCooldown(projectId, serviceId, environment, decision.fingerprint(), rule.cooldownSeconds())) {
                incidents.recordAlertAndGroup(
                        projectId, serviceId, environment, UUID.randomUUID(),
                        decision.fingerprint(), decision.title(), decision.severity(), actor);
            }
        }
        return decisions;
    }

    private boolean inCooldown(UUID projectId, UUID serviceId, String environment, String fingerprint, int cooldownSeconds) {
        Integer recentResolved = jdbc.queryForObject(
                """
                SELECT COUNT(*) FROM incidents
                WHERE project_id=? AND service_id=? AND environment=? AND fingerprint=?
                  AND status='RESOLVED' AND last_seen > clock_timestamp() - (? * interval '1 second')
                """,
                Integer.class, projectId, serviceId, environment, fingerprint, cooldownSeconds);
        return recentResolved != null && recentResolved > 0;
    }

    @Transactional
    public UUID recordAgentRunAndEvaluate(UUID projectId, AgentRunInput input, String actor) {
        registry.requireServiceExists(projectId, input.serviceId(), input.environment());
        if (input.events() != null && input.events().size() > 50) {
            throw new IllegalArgumentException("Agent run summary exceeds maximum 50 events");
        }
        UUID id = UUID.randomUUID();
        String eventsJson = JSON.writeValueAsString(input.events() == null ? List.of() : input.events());
        int inserted = jdbc.update(
                """
                INSERT INTO agent_runs(
                    id, project_id, service_id, environment, run_id, status,
                    complete, total_tool_calls, failed_tool_calls, duration_ms, events_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb)
                ON CONFLICT (project_id, service_id, environment, run_id) DO NOTHING
                """,
                id, projectId, input.serviceId(), input.environment(), input.runId().trim(),
                input.status(), input.complete(), input.totalToolCalls(), input.failedToolCalls(),
                input.durationMs(), eventsJson);
        if (inserted == 1) {
            audit.record(projectId, actor, "AGENT_RUN_RECORDED", id);
            evaluateService(projectId, input.serviceId(), input.environment(), actor);
        }
        return jdbc.queryForObject(
                "SELECT id FROM agent_runs WHERE project_id=? AND service_id=? AND environment=? AND run_id=?",
                UUID.class, projectId, input.serviceId(), input.environment(), input.runId().trim());
    }

    private static Map<String, Object> parseMap(String raw) {
        try {
            return raw == null || raw.isBlank() ? Map.of() : JSON.readValue(raw, new TypeReference<>() {});
        } catch (RuntimeException ex) {
            return Map.of();
        }
    }
}
