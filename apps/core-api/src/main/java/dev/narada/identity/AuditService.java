package dev.narada.identity;

import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class AuditService {
    private final JdbcTemplate jdbc;

    public AuditService(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    public record AuditEntry(long id, UUID projectId, String actor, String action, UUID resourceId, String createdAt) {}

    public void record(UUID projectId, String actor, String action, UUID resourceId) {
        jdbc.update(
                "INSERT INTO audit_events(project_id, actor, action, resource_id) VALUES (?, ?, ?, ?)",
                projectId, actor, action, resourceId);
    }

    public List<AuditEntry> listForProject(UUID projectId, int limit) {
        int bounded = Math.clamp(limit, 1, 200);
        return jdbc.query(
                "SELECT id, project_id, actor, action, resource_id, created_at FROM audit_events WHERE project_id=? ORDER BY id DESC LIMIT ?",
                (rs, row) -> new AuditEntry(
                        rs.getLong("id"),
                        rs.getObject("project_id", UUID.class),
                        rs.getString("actor"),
                        rs.getString("action"),
                        rs.getObject("resource_id", UUID.class),
                        rs.getTimestamp("created_at").toInstant().toString()),
                projectId, bounded);
    }
}
