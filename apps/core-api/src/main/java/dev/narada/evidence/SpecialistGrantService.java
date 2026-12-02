package dev.narada.evidence;

import dev.narada.connectors.PinnedGitReader;
import dev.narada.identity.AuditService;
import dev.narada.identity.ProjectAccessService;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/** Opaque, revocable capabilities; the database, never Python, owns their permissions. */
@Service
public final class SpecialistGrantService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final JdbcTemplate jdbc;
    private final AuditService audit;
    private final PinnedGitReader gitReader;
    private final TransactionTemplate transaction;

    public SpecialistGrantService(JdbcTemplate jdbc, AuditService audit) {
        this(jdbc, audit, new PinnedGitReader(""));
    }

    @Autowired
    public SpecialistGrantService(JdbcTemplate jdbc, AuditService audit, PinnedGitReader gitReader) {
        this.jdbc = jdbc;
        this.audit = audit;
        this.gitReader = gitReader;
        this.transaction = new TransactionTemplate(new DataSourceTransactionManager(jdbc.getDataSource()));
    }

    public record IssueRequest(@NotNull UUID projectId, @NotNull UUID jobId, @Positive long leaseEpoch,
                               @NotNull UUID taskId,
                               @Pattern(regexp = "[A-Za-z0-9._/-]{1,200}") @NotNull String path) {}
    public record IssuedGrant(String token, UUID taskId, Instant expiresAt) {
        @Override public String toString() { return "IssuedGrant[taskId=" + taskId + ", token=REDACTED]"; }
    }
    public record Grant(UUID projectId, UUID jobId, UUID serviceId, String environment, UUID taskId,
                        long leaseEpoch, String path, Instant expiresAt) {}

    public IssuedGrant issue(IssueRequest request) {
        try {
            gitReader.validateSourcePathPolicy(request.path());
        } catch (IllegalArgumentException | SecurityException ex) {
            audit.record(null, "internal-intelligence", "SPECIALIST_GRANT_DENIED", request.taskId());
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Source path denied by policy");
        }
        try {
            return transaction.execute(status -> {
                var scopes = jdbc.query("""
                        SELECT service_id, environment, lease_owner FROM jobs
                        WHERE project_id=? AND id=? AND state='RUNNING' AND lease_epoch=?
                          AND lease_until > clock_timestamp() FOR UPDATE
                        """, (rs, n) -> new Object[] {rs.getObject(1, UUID.class), rs.getString(2), rs.getObject(3, UUID.class)},
                        request.projectId(), request.jobId(), request.leaseEpoch());
                if (scopes.isEmpty()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
                Boolean allowed = jdbc.query("SELECT permitted_classes @> '[\"source\"]'::jsonb FROM model_policies WHERE project_id=?",
                        (rs, n) -> rs.getBoolean(1), request.projectId()).stream().findFirst().orElse(false);
                if (!allowed) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
                Integer count = jdbc.queryForObject(
                        "SELECT count(*) FROM specialist_grants WHERE project_id=? AND job_id=? AND lease_epoch=?",
                        Integer.class, request.projectId(), request.jobId(), request.leaseEpoch());
                if (count != null && count >= 16) throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS);
                byte[] bytes = new byte[32];
                RANDOM.nextBytes(bytes);
                String token = "als_" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
                Object[] scope = scopes.getFirst();
                Instant expiry = jdbc.queryForObject("""
                        INSERT INTO specialist_grants(token_hash,project_id,job_id,service_id,environment,task_id,
                            lease_epoch,lease_owner,evidence_class,source_path,expires_at)
                        VALUES (?,?,?,?,?,?,?,?,'source',?,clock_timestamp()+interval '2 minutes') RETURNING expires_at
                        """, (rs, n) -> rs.getTimestamp(1).toInstant(), ProjectAccessService.sha256Hex(token),
                        request.projectId(), request.jobId(), scope[0], scope[1], request.taskId(), request.leaseEpoch(),
                        scope[2], request.path());
                audit.record(request.projectId(), "internal-intelligence", "SPECIALIST_GRANT_ISSUED", request.taskId());
                return new IssuedGrant(token, request.taskId(), expiry);
            });
        } catch (org.springframework.dao.DuplicateKeyException ex) {
            audit.record(null, "internal-intelligence", "SPECIALIST_GRANT_DENIED", request.taskId());
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Task grant already exists");
        } catch (ResponseStatusException ex) {
            // Outside the issuance transaction so a denied decision is not rolled back.
            audit.record(null, "internal-intelligence", "SPECIALIST_GRANT_DENIED", request.taskId());
            throw ex;
        }
    }

    public Optional<Grant> authenticate(String token) {
        if (token == null || !token.matches("als_[A-Za-z0-9_-]{43}")) {
            audit.record(null, "specialist", "SPECIALIST_AUTH_DENIED", null);
            return Optional.empty();
        }
        var grants = jdbc.query("""
                SELECT g.project_id,g.job_id,g.service_id,g.environment,g.task_id,g.lease_epoch,g.source_path,g.expires_at
                FROM specialist_grants g JOIN jobs j ON j.project_id=g.project_id AND j.id=g.job_id
                JOIN model_policies p ON p.project_id=g.project_id
                WHERE g.token_hash=? AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp()
                  AND j.state='RUNNING' AND j.lease_epoch=g.lease_epoch AND j.lease_owner=g.lease_owner
                  AND j.lease_until>clock_timestamp() AND j.service_id=g.service_id AND j.environment=g.environment
                  AND p.permitted_classes @> '["source"]'::jsonb
                """, (rs, n) -> new Grant(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class),
                        rs.getObject(3, UUID.class), rs.getString(4), rs.getObject(5, UUID.class), rs.getLong(6),
                        rs.getString(7), rs.getTimestamp(8).toInstant()), ProjectAccessService.sha256Hex(token));
        if (grants.isEmpty()) audit.record(null, "specialist", "SPECIALIST_AUTH_DENIED", null);
        return grants.stream().findFirst();
    }

    public void auditWrongEndpoint() {
        audit.record(null, "specialist", "SPECIALIST_ENDPOINT_DENIED", null);
    }

    public void requireTask(Grant grant, UUID taskId) {
        requireCurrent(grant);
        if (!grant.taskId().equals(taskId)) deny(grant);
        audit.record(grant.projectId(), "specialist", "SPECIALIST_TASK_ALLOWED", grant.taskId());
    }

    public void requireEvidence(Grant grant, UUID projectId, UUID jobId, long epoch, UUID taskId,
                                String tool, Map<String, Object> args) {
        requireCurrent(grant);
        if (!grant.projectId().equals(projectId) || !grant.jobId().equals(jobId)
                || grant.leaseEpoch() != epoch || !grant.taskId().equals(taskId)
                || !"read_revision_file".equals(tool) || args == null || args.size() != 1
                || !grant.path().equals(args.get("path"))) deny(grant);
        audit.record(grant.projectId(), "specialist", "SPECIALIST_EVIDENCE_ALLOWED", grant.taskId());
    }

    public void revoke(UUID projectId, UUID jobId, UUID taskId) {
        jdbc.update("UPDATE specialist_grants SET revoked_at=clock_timestamp() WHERE project_id=? AND job_id=? AND task_id=?",
                projectId, jobId, taskId);
        audit.record(projectId, "internal-intelligence", "SPECIALIST_GRANT_REVOKED", taskId);
    }

    public void requireCurrent(Grant grant) {
        Integer current = jdbc.queryForObject("""
                SELECT count(*) FROM specialist_grants g
                JOIN jobs j ON j.project_id=g.project_id AND j.id=g.job_id
                JOIN model_policies p ON p.project_id=g.project_id
                WHERE g.task_id=? AND g.project_id=? AND g.job_id=? AND g.lease_epoch=?
                  AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp()
                  AND j.state='RUNNING' AND j.lease_epoch=g.lease_epoch AND j.lease_owner=g.lease_owner
                  AND j.lease_until>clock_timestamp() AND j.service_id=g.service_id AND j.environment=g.environment
                  AND p.permitted_classes @> '["source"]'::jsonb
                """, Integer.class, grant.taskId(), grant.projectId(), grant.jobId(), grant.leaseEpoch());
        if (current == null || current != 1) deny(grant);
    }

    private void deny(Grant grant) {
        audit.record(grant.projectId(), "specialist", "SPECIALIST_SCOPE_DENIED", grant.taskId());
        throw new ResponseStatusException(HttpStatus.FORBIDDEN);
    }
}
