package dev.narada.incidents;

import dev.narada.identity.AuditService;
import dev.narada.registry.RegistryStore;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class IncidentStore {
    private final JdbcTemplate jdbc;
    private final RegistryStore registry;
    private final AuditService audit;

    public IncidentStore(JdbcTemplate jdbc, RegistryStore registry, AuditService audit) {
        this.jdbc = jdbc;
        this.registry = registry;
        this.audit = audit;
    }

    public record IncidentRecord(
            UUID id, UUID projectId, UUID serviceId, String environment, String title,
            String fingerprint, String severity, String status, int version,
            long occurrenceCount, Instant firstSeen, Instant lastSeen) {}

    public record IncidentPage(List<IncidentRecord> items, String nextCursor) {}

    @Transactional
    public IncidentRecord recordAlertAndGroup(
            UUID projectId, UUID serviceId, String environment, UUID eventId,
            String fingerprint, String title, String severity, String actor) {
        registry.requireServiceExists(projectId, serviceId, environment);
        String cleanSeverity = validateSeverity(severity);
        String cleanFp = fingerprint.trim();
        String cleanTitle = title.trim();

        Optional<UUID> existingAlertIncident = jdbc.query(
                        "SELECT incident_id FROM alerts WHERE project_id=? AND event_id=?",
                        (rs, row) -> rs.getObject(1, UUID.class),
                        projectId, eventId)
                .stream()
                .findFirst();
        if (existingAlertIncident.isPresent() && existingAlertIncident.get() != null) {
            return get(projectId, existingAlertIncident.get());
        }

        UUID candidateId = UUID.randomUUID();
        UUID incidentId = jdbc.queryForObject(
                """
                INSERT INTO incidents(id, project_id, service_id, environment, title, fingerprint, severity)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (project_id, service_id, environment, fingerprint) WHERE status <> 'RESOLVED'
                DO UPDATE SET
                    last_seen = clock_timestamp(),
                    occurrence_count = incidents.occurrence_count + 1,
                    severity = CASE
                        WHEN EXCLUDED.severity = 'CRITICAL' OR incidents.severity = 'CRITICAL' THEN 'CRITICAL'
                        WHEN EXCLUDED.severity = 'WARNING' OR incidents.severity = 'WARNING' THEN 'WARNING'
                        ELSE 'INFO'
                    END
                RETURNING id
                """,
                (rs, row) -> rs.getObject(1, UUID.class),
                candidateId, projectId, serviceId, environment, cleanTitle, cleanFp, cleanSeverity);

        int alertInserted = jdbc.update(
                "INSERT INTO alerts(project_id, event_id, incident_id) VALUES (?, ?, ?) ON CONFLICT (project_id, event_id) DO NOTHING",
                projectId, eventId, incidentId);
        if (alertInserted == 1) {
            audit.record(projectId, actor, "INCIDENT_ALERT_RECORDED", incidentId);
        }
        return get(projectId, incidentId);
    }

    public IncidentRecord get(UUID projectId, UUID incidentId) {
        return jdbc.query(
                        """
                        SELECT id, project_id, service_id, environment, title, fingerprint, severity, status,
                               version, occurrence_count, first_seen, last_seen
                        FROM incidents WHERE project_id=? AND id=?
                        """,
                        (rs, row) -> mapRow(rs),
                        projectId, incidentId)
                .stream()
                .findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    public IncidentPage list(UUID projectId, String cursor, int limit) {
        return list(projectId, null, null, null, null, null, cursor, limit);
    }

    public IncidentPage list(
            UUID projectId, String status, String severity, UUID serviceId,
            String environment, String q, String cursor, int limit) {
        int pageSize = Math.clamp(limit, 1, 100);
        StringBuilder sql = new StringBuilder(
                """
                SELECT id, project_id, service_id, environment, title, fingerprint, severity, status,
                       version, occurrence_count, first_seen, last_seen
                FROM incidents WHERE project_id=?
                """);
        var params = new java.util.ArrayList<Object>();
        params.add(projectId);
        if (status != null && !status.isBlank()) {
            String cleanStatus = status.trim();
            if (!List.of("OPEN", "ACKNOWLEDGED", "RESOLVED").contains(cleanStatus)) {
                throw new IllegalArgumentException("Invalid incident status filter");
            }
            sql.append(" AND status=?");
            params.add(cleanStatus);
        }
        if (severity != null && !severity.isBlank()) {
            sql.append(" AND severity=?");
            params.add(validateSeverity(severity.trim()));
        }
        if (serviceId != null) {
            sql.append(" AND service_id=?");
            params.add(serviceId);
        }
        if (environment != null && !environment.isBlank()) {
            sql.append(" AND environment=?");
            params.add(environment.trim());
        }
        if (q != null && !q.isBlank()) {
            String escaped = q.trim()
                    .replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_");
            sql.append(" AND (title ILIKE ? ESCAPE '\\' OR fingerprint ILIKE ? ESCAPE '\\')");
            String like = "%" + escaped + "%";
            params.add(like);
            params.add(like);
        }
        if (cursor != null && !cursor.isBlank()) {
            String[] parts = new String(Base64.getUrlDecoder().decode(cursor), StandardCharsets.UTF_8).split("\\|", 2);
            if (parts.length != 2) {
                throw new IllegalArgumentException("Invalid cursor");
            }
            Instant lastSeenCursor = Instant.parse(parts[0]);
            UUID idCursor = UUID.fromString(parts[1]);
            sql.append(" AND (last_seen, id) < (?, ?)");
            params.add(Timestamp.from(lastSeenCursor));
            params.add(idCursor);
        }
        sql.append(" ORDER BY last_seen DESC, id DESC LIMIT ?");
        params.add(pageSize + 1);
        List<IncidentRecord> rows = jdbc.query(sql.toString(), (rs, row) -> mapRow(rs), params.toArray());
        String nextCursor = null;
        if (rows.size() > pageSize) {
            IncidentRecord last = rows.get(pageSize - 1);
            nextCursor = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString((last.lastSeen().toString() + "|" + last.id()).getBytes(StandardCharsets.UTF_8));
            rows = rows.subList(0, pageSize);
        }
        return new IncidentPage(rows, nextCursor);
    }

    @Transactional
    public IncidentRecord transitionStatus(UUID projectId, UUID incidentId, String targetStatus, int expectedVersion, String actor) {
        if (!List.of("OPEN", "ACKNOWLEDGED", "RESOLVED").contains(targetStatus)) {
            throw new IllegalArgumentException("Invalid incident status");
        }
        IncidentRecord current = get(projectId, incidentId);
        if (current.status().equals(targetStatus)) {
            return current;
        }
        if ("RESOLVED".equals(current.status()) && "ACKNOWLEDGED".equals(targetStatus)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT);
        }
        int updated = jdbc.update(
                """
                UPDATE incidents SET status=?, version=version+1
                WHERE project_id=? AND id=? AND version=?
                """,
                targetStatus, projectId, incidentId, expectedVersion);
        if (updated == 0) {
            throw new ResponseStatusException(HttpStatus.CONFLICT);
        }
        audit.record(projectId, actor, "INCIDENT_" + targetStatus, incidentId);
        return get(projectId, incidentId);
    }

    private static String validateSeverity(String severity) {
        if (!List.of("INFO", "WARNING", "CRITICAL").contains(severity)) {
            throw new IllegalArgumentException("Severity must be INFO, WARNING, or CRITICAL");
        }
        return severity;
    }

    private static IncidentRecord mapRow(java.sql.ResultSet rs) throws java.sql.SQLException {
        return new IncidentRecord(
                rs.getObject("id", UUID.class),
                rs.getObject("project_id", UUID.class),
                rs.getObject("service_id", UUID.class),
                rs.getString("environment"),
                rs.getString("title"),
                rs.getString("fingerprint"),
                rs.getString("severity"),
                rs.getString("status"),
                rs.getInt("version"),
                rs.getLong("occurrence_count"),
                rs.getTimestamp("first_seen").toInstant(),
                rs.getTimestamp("last_seen").toInstant());
    }
}
