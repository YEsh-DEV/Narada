package dev.narada.registry;

import dev.narada.identity.AuditService;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class RegistryStore {
    private final JdbcTemplate jdbc;
    private final AuditService audit;

    public RegistryStore(JdbcTemplate jdbc, AuditService audit) {
        this.jdbc = jdbc;
        this.audit = audit;
    }

    public record ProjectSummary(UUID id, String name) {}
    public record ServiceSummary(UUID id, UUID projectId, String environment, String name) {}
    public record DeploymentRecord(
            UUID id, UUID projectId, UUID serviceId, String environment,
            String deliveryId, String repoId, String commitSha, String provenance, Instant observedAt) {}
    public record DependencyEdge(
            UUID projectId, UUID sourceServiceId, String sourceEnvironment,
            UUID targetServiceId, String targetEnvironment, String relationKind, String provenance, Instant lastSeen) {}

    public List<ProjectSummary> listProjectsForUser(String username) {
        return jdbc.query(
                """
                SELECT p.id, p.name
                FROM projects p
                JOIN memberships m ON m.project_id = p.id
                WHERE m.username = ?
                ORDER BY p.name, p.id
                """,
                (rs, row) -> new ProjectSummary(rs.getObject("id", UUID.class), rs.getString("name")),
                username);
    }

    @Transactional
    public ProjectSummary createProject(String username, String name) {
        UUID projectId = UUID.randomUUID();
        String trimmed = name.trim();
        jdbc.update("INSERT INTO projects(id, name) VALUES (?, ?)", projectId, trimmed);
        jdbc.update(
                "INSERT INTO memberships(project_id, username, role) VALUES (?, ?, 'OWNER')",
                projectId, username);
        jdbc.update(
                "INSERT INTO model_policies(project_id, provider) VALUES (?, 'none')",
                projectId);
        audit.record(projectId, username, "PROJECT_CREATED", projectId);
        return new ProjectSummary(projectId, trimmed);
    }

    public List<ServiceSummary> listServices(UUID projectId) {
        return jdbc.query(
                "SELECT id, project_id, environment, name FROM services WHERE project_id=? ORDER BY name, environment",
                (rs, row) -> new ServiceSummary(
                        rs.getObject("id", UUID.class),
                        rs.getObject("project_id", UUID.class),
                        rs.getString("environment"),
                        rs.getString("name")),
                projectId);
    }

    @Transactional
    public ServiceSummary createService(UUID projectId, String actor, String name, String environment) {
        UUID serviceId = UUID.randomUUID();
        String cleanName = name.trim();
        String cleanEnv = environment.trim();
        jdbc.update(
                "INSERT INTO services(project_id, id, environment, name) VALUES (?, ?, ?, ?)",
                projectId, serviceId, cleanEnv, cleanName);
        audit.record(projectId, actor, "SERVICE_CREATED", serviceId);
        return new ServiceSummary(serviceId, projectId, cleanEnv, cleanName);
    }

    public void requireServiceExists(UUID projectId, UUID serviceId, String environment) {
        Integer count = jdbc.queryForObject(
                "SELECT COUNT(*) FROM services WHERE project_id=? AND id=? AND environment=?",
                Integer.class, projectId, serviceId, environment);
        if (count == null || count == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }

    @Transactional
    public DeploymentRecord recordDeployment(
            UUID projectId, UUID serviceId, String environment, String deliveryId,
            String repoId, String commitSha, String provenance, Instant observedAt, String actor) {
        requireServiceExists(projectId, serviceId, environment);
        UUID newId = UUID.randomUUID();
        Instant ts = observedAt == null ? Instant.now() : observedAt;
        String normalizedSha = (commitSha == null || commitSha.isBlank()) ? null : commitSha.trim();
        String normalizedRepo = (repoId == null || repoId.isBlank()) ? null : repoId.trim();

        int inserted = jdbc.update(
                """
                INSERT INTO deployments(id, project_id, service_id, environment, delivery_id, repo_id, commit_sha, provenance, observed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (project_id, delivery_id) DO NOTHING
                """,
                newId, projectId, serviceId, environment, deliveryId.trim(),
                normalizedRepo, normalizedSha, provenance.trim(), Timestamp.from(ts));
        if (inserted == 1) {
            audit.record(projectId, actor, "DEPLOYMENT_RECORDED", newId);
        }
        return jdbc.queryForObject(
                """
                SELECT id, project_id, service_id, environment, delivery_id, repo_id, commit_sha, provenance, observed_at
                FROM deployments WHERE project_id=? AND delivery_id=?
                """,
                (rs, row) -> new DeploymentRecord(
                        rs.getObject("id", UUID.class),
                        rs.getObject("project_id", UUID.class),
                        rs.getObject("service_id", UUID.class),
                        rs.getString("environment"),
                        rs.getString("delivery_id"),
                        rs.getString("repo_id"),
                        rs.getString("commit_sha"),
                        rs.getString("provenance"),
                        rs.getTimestamp("observed_at").toInstant()),
                projectId, deliveryId.trim());
    }

    public List<DeploymentRecord> listDeployments(UUID projectId, UUID serviceId, String environment) {
        if (serviceId != null && environment != null) {
            return jdbc.query(
                    """
                    SELECT id, project_id, service_id, environment, delivery_id, repo_id, commit_sha, provenance, observed_at
                    FROM deployments WHERE project_id=? AND service_id=? AND environment=?
                    ORDER BY observed_at DESC LIMIT 50
                    """,
                    (rs, row) -> new DeploymentRecord(
                            rs.getObject("id", UUID.class), rs.getObject("project_id", UUID.class),
                            rs.getObject("service_id", UUID.class), rs.getString("environment"),
                            rs.getString("delivery_id"), rs.getString("repo_id"),
                            rs.getString("commit_sha"), rs.getString("provenance"),
                            rs.getTimestamp("observed_at").toInstant()),
                    projectId, serviceId, environment);
        }
        return jdbc.query(
                """
                SELECT id, project_id, service_id, environment, delivery_id, repo_id, commit_sha, provenance, observed_at
                FROM deployments WHERE project_id=? ORDER BY observed_at DESC LIMIT 50
                """,
                (rs, row) -> new DeploymentRecord(
                        rs.getObject("id", UUID.class), rs.getObject("project_id", UUID.class),
                        rs.getObject("service_id", UUID.class), rs.getString("environment"),
                        rs.getString("delivery_id"), rs.getString("repo_id"),
                        rs.getString("commit_sha"), rs.getString("provenance"),
                        rs.getTimestamp("observed_at").toInstant()),
                projectId);
    }

    @Transactional
    public void upsertDependency(
            UUID projectId, UUID sourceServiceId, String sourceEnv,
            UUID targetServiceId, String targetEnv, String relationKind, String provenance, String actor) {
        requireServiceExists(projectId, sourceServiceId, sourceEnv);
        requireServiceExists(projectId, targetServiceId, targetEnv);
        if (!"DECLARED".equals(relationKind) && !"OBSERVED".equals(relationKind)) {
            throw new IllegalArgumentException("Invalid dependency relation kind");
        }
        jdbc.update(
                """
                INSERT INTO service_dependencies(
                    project_id, source_service_id, source_environment,
                    target_service_id, target_environment, relation_kind, provenance)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (project_id, source_service_id, source_environment, target_service_id, target_environment, relation_kind)
                DO UPDATE SET provenance = EXCLUDED.provenance, last_seen = clock_timestamp()
                """,
                projectId, sourceServiceId, sourceEnv, targetServiceId, targetEnv, relationKind, provenance);
        audit.record(projectId, actor, "DEPENDENCY_UPSERTED", sourceServiceId);
    }

    public List<DependencyEdge> listDependencies(UUID projectId) {
        return jdbc.query(
                """
                SELECT project_id, source_service_id, source_environment, target_service_id, target_environment,
                       relation_kind, provenance, last_seen
                FROM service_dependencies WHERE project_id=? ORDER BY last_seen DESC LIMIT 100
                """,
                (rs, row) -> new DependencyEdge(
                        rs.getObject("project_id", UUID.class),
                        rs.getObject("source_service_id", UUID.class),
                        rs.getString("source_environment"),
                        rs.getObject("target_service_id", UUID.class),
                        rs.getString("target_environment"),
                        rs.getString("relation_kind"),
                        rs.getString("provenance"),
                        rs.getTimestamp("last_seen").toInstant()),
                projectId);
    }
}
