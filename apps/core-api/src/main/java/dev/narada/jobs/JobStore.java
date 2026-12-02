package dev.narada.jobs;

import java.sql.SQLException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import javax.sql.DataSource;

/** PostgreSQL owns job state; callers must authenticate and authorize the supplied scope. */
public final class JobStore {
    private final DataSource dataSource;
    private final JdbcTemplate jdbc;

    public JobStore(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource);
        this.jdbc = new JdbcTemplate(dataSource);
    }

    public record Scope(UUID projectId, UUID serviceId, String environment) {
        public Scope {
            Objects.requireNonNull(projectId);
            Objects.requireNonNull(serviceId);
            if (environment == null || environment.isBlank() || environment.length() > 64) {
                throw new IllegalArgumentException("Invalid environment");
            }
        }
    }

    public record Lease(UUID jobId, UUID projectId, UUID owner, long epoch) {
        public Lease {
            Objects.requireNonNull(jobId); Objects.requireNonNull(projectId); Objects.requireNonNull(owner);
            if (epoch < 1) throw new IllegalArgumentException("Invalid lease epoch");
        }
    }
    public record Notification(int schemaVersion, UUID eventId, UUID projectId, UUID jobId) {}
    public record Pending(Notification notification, UUID owner) {}
    public record Job(UUID id, UUID projectId, UUID serviceId, String environment,
                      String state, int attempt, long leaseEpoch, String result, Instant createdAt, UUID incidentId) {}
    public record ProgressEvent(long seq, String eventType, String payloadJson, Instant createdAt) {}
    public record ReportRecord(UUID jobId, UUID projectId, int schemaVersion, String outcome, String reportJson, boolean referenceVerified, Instant createdAt) {}

    public Optional<Job> find(UUID project, UUID job) {
        return jdbc.query("SELECT * FROM jobs WHERE project_id=? AND id=?", (rows, index) -> mapJob(rows), project, job)
                .stream().findFirst();
    }

    public List<Job> listJobs(UUID projectId, UUID incidentId, String state, int limit) {
        int pageSize = Math.clamp(limit, 1, 100);
        StringBuilder sql = new StringBuilder("SELECT * FROM jobs WHERE project_id=?");
        var params = new java.util.ArrayList<Object>();
        params.add(projectId);
        if (incidentId != null) {
            sql.append(" AND incident_id=?");
            params.add(incidentId);
        }
        if (state != null && !state.isBlank()) {
            String cleanState = state.trim();
            if (!List.of("QUEUED", "RUNNING", "SUCCEEDED", "INCONCLUSIVE", "FAILED", "CANCELLED").contains(cleanState)) {
                throw new IllegalArgumentException("Invalid job state filter");
            }
            sql.append(" AND state=?");
            params.add(cleanState);
        }
        sql.append(" ORDER BY created_at DESC, id DESC LIMIT ?");
        params.add(pageSize);
        return jdbc.query(sql.toString(), (rows, index) -> mapJob(rows), params.toArray());
    }

    private static Job mapJob(java.sql.ResultSet rows) throws java.sql.SQLException {
        return new Job(rows.getObject("id", UUID.class), rows.getObject("project_id", UUID.class),
                rows.getObject("service_id", UUID.class), rows.getString("environment"),
                rows.getString("state"), rows.getInt("attempt"), rows.getLong("lease_epoch"),
                rows.getString("result"), rows.getTimestamp("created_at").toInstant(),
                rows.getObject("incident_id", UUID.class));
    }

    public Optional<Pending> reserveOutbox(UUID owner) {
        jdbc.update("""
                UPDATE outbox SET published_at=clock_timestamp(),publish_owner=NULL,publish_until=NULL
                WHERE published_at IS NULL
                  AND EXISTS (SELECT 1 FROM jobs j WHERE j.project_id=outbox.project_id AND j.id=outbox.job_id AND j.state<>'QUEUED')
                """);
        return jdbc.query("""
                UPDATE outbox SET publish_owner=?, publish_until=clock_timestamp()+interval '30 seconds'
                WHERE id IN (SELECT o.id FROM outbox o JOIN jobs j ON j.project_id=o.project_id AND j.id=o.job_id
                  WHERE o.published_at IS NULL AND o.due_at<=clock_timestamp()
                    AND j.state='QUEUED'
                    AND (o.publish_until IS NULL OR o.publish_until<=clock_timestamp())
                  ORDER BY o.due_at,o.id LIMIT 1 FOR UPDATE OF o SKIP LOCKED)
                RETURNING id,project_id,job_id
                """, (rows, index) -> new Pending(new Notification(1, rows.getObject(1, UUID.class),
                        rows.getObject(2, UUID.class), rows.getObject(3, UUID.class)), owner), owner)
                .stream().findFirst();
    }

    public Optional<Notification> findNextQueuedNotification() {
        return jdbc.query("""
                SELECT project_id, id FROM jobs
                WHERE state='QUEUED' AND attempt < max_attempts AND due_at <= clock_timestamp()
                ORDER BY due_at, created_at LIMIT 1
                """, (rows, index) -> new Notification(1, UUID.randomUUID(),
                        rows.getObject(1, UUID.class), rows.getObject(2, UUID.class)))
                .stream().findFirst();
    }

    public boolean published(Pending pending) {
        return jdbc.update("""
                UPDATE outbox SET published_at=clock_timestamp(),publish_owner=NULL,publish_until=NULL
                WHERE id=? AND publish_owner=? AND publish_until>clock_timestamp() AND published_at IS NULL
                """, pending.notification().eventId(), pending.owner()) == 1;
    }

    public boolean renew(Lease lease, int seconds) {
        if (seconds < 1 || seconds > 300) throw new IllegalArgumentException("Invalid lease duration");
        return jdbc.update("""
                UPDATE jobs SET lease_until=clock_timestamp()+(? * interval '1 second')
                WHERE project_id=? AND id=? AND state='RUNNING' AND lease_owner=? AND lease_epoch=?
                  AND lease_until>clock_timestamp()
                """, seconds, lease.projectId(), lease.jobId(), lease.owner(), lease.epoch()) == 1;
    }

    public boolean fail(Lease lease, boolean retryable) {
        return fail(lease, retryable, null);
    }

    public boolean fail(Lease lease, boolean retryable, String failureResultJson) {
        if (failureResultJson != null && failureResultJson.getBytes(StandardCharsets.UTF_8).length > 32768) {
            failureResultJson = null;
        }
        return jdbc.update("""
                UPDATE jobs SET state=CASE WHEN ? AND attempt<max_attempts THEN 'RETRY_WAIT' ELSE 'FAILED' END,
                  due_at=clock_timestamp()+(least(60, power(2,attempt)::integer) * interval '1 second'),
                  result=COALESCE(?::jsonb, result),
                  lease_owner=NULL,lease_until=NULL
                WHERE project_id=? AND id=? AND state='RUNNING' AND lease_owner=? AND lease_epoch=?
                  AND lease_until>clock_timestamp()
                """, retryable, failureResultJson, lease.projectId(), lease.jobId(), lease.owner(), lease.epoch()) == 1;
    }

    public OptionalLong appendLeasedProgress(
            UUID projectId, UUID jobId, long leaseEpoch, String eventType, String payloadJson) {
        if (payloadJson == null || payloadJson.getBytes(StandardCharsets.UTF_8).length > 4096) {
            throw new IllegalArgumentException("Progress payload exceeds 4096 byte limit");
        }
        List<Long> seqs = jdbc.query(
                """
                WITH valid_job AS (
                    SELECT 1 FROM jobs
                    WHERE project_id=? AND id=? AND state='RUNNING' AND lease_epoch=? AND lease_until > clock_timestamp()
                    FOR SHARE
                ), next_seq AS (
                    SELECT COALESCE(MAX(seq), 0) + 1 AS s FROM job_progress_events WHERE project_id=? AND job_id=?
                )
                INSERT INTO job_progress_events(project_id, job_id, seq, event_type, payload_json)
                SELECT ?, ?, next_seq.s, ?, ?::jsonb
                FROM valid_job, next_seq
                RETURNING seq
                """,
                (rs, row) -> rs.getLong(1),
                projectId, jobId, leaseEpoch, projectId, jobId, projectId, jobId, eventType, payloadJson);
        return seqs.isEmpty() ? OptionalLong.empty() : OptionalLong.of(seqs.getFirst());
    }

    /** The row locks and outbox insertion share one database statement/transaction. */
    public int recover() {
        jdbc.update("""
                UPDATE jobs SET state=CASE WHEN attempt<max_attempts THEN 'RETRY_WAIT' ELSE 'FAILED' END,
                  due_at=clock_timestamp()+interval '2 seconds',lease_owner=NULL,lease_until=NULL
                WHERE id IN (SELECT id FROM jobs WHERE state='RUNNING' AND lease_until<=clock_timestamp()
                  ORDER BY lease_until LIMIT 100 FOR UPDATE SKIP LOCKED)
                """);
        return jdbc.update("""
                WITH ready AS (
                  UPDATE jobs SET state='QUEUED' WHERE id IN (
                    SELECT id FROM jobs WHERE state='RETRY_WAIT' AND due_at<=clock_timestamp()
                    ORDER BY due_at LIMIT 100 FOR UPDATE SKIP LOCKED)
                  RETURNING id,project_id)
                INSERT INTO outbox(id,project_id,job_id)
                SELECT gen_random_uuid(),project_id,id FROM ready
                """);
    }

    public boolean cancel(UUID project, UUID job) {
        return jdbc.update("""
                UPDATE jobs SET state='CANCELLED',lease_owner=NULL,lease_until=NULL
                WHERE project_id=? AND id=? AND state IN ('QUEUED','RUNNING','RETRY_WAIT')
                """, project, job) == 1;
    }

    /** A failed outbox insert rolls back job creation. Duplicate requests reuse the original job. */
    public UUID create(Scope scope, UUID requestKey) throws SQLException {
        return create(scope, null, requestKey);
    }

    public UUID create(Scope scope, UUID incidentId, UUID requestKey) throws SQLException {
        Objects.requireNonNull(requestKey);
        try (var connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            try {
                UUID jobId = UUID.randomUUID();
                boolean created;
                try (var statement = connection.prepareStatement("""
                        INSERT INTO jobs(id, project_id, service_id, environment, incident_id, request_key)
                        VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING RETURNING id
                        """)) {
                    statement.setObject(1, jobId);
                    statement.setObject(2, scope.projectId());
                    statement.setObject(3, scope.serviceId());
                    statement.setString(4, scope.environment());
                    statement.setObject(5, incidentId);
                    statement.setObject(6, requestKey);
                    try (var rows = statement.executeQuery()) { created = rows.next(); }
                }
                if (created) {
                    try (var statement = connection.prepareStatement(
                            "INSERT INTO outbox(id, project_id, job_id) VALUES (?, ?, ?)")) {
                        statement.setObject(1, UUID.randomUUID());
                        statement.setObject(2, scope.projectId());
                        statement.setObject(3, jobId);
                        statement.executeUpdate();
                    }
                } else {
                    try (var statement = connection.prepareStatement("""
                            SELECT id FROM jobs WHERE project_id=? AND service_id=?
                            AND environment=? AND request_key=?
                            """)) {
                        statement.setObject(1, scope.projectId());
                        statement.setObject(2, scope.serviceId());
                        statement.setString(3, scope.environment());
                        statement.setObject(4, requestKey);
                        try (var rows = statement.executeQuery()) {
                            if (!rows.next()) throw new SQLException("Job conflict could not be resolved");
                            jobId = rows.getObject(1, UUID.class);
                        }
                    }
                }
                connection.commit();
                return jobId;
            } catch (SQLException | RuntimeException failure) {
                try { connection.rollback(); } catch (SQLException rollback) { failure.addSuppressed(rollback); }
                throw failure;
            }
        }
    }

    public Optional<Lease> claim(UUID projectId, UUID jobId, UUID owner, int seconds) throws SQLException {
        Objects.requireNonNull(owner);
        if (seconds < 1 || seconds > 300) throw new IllegalArgumentException("Lease must be 1..300 seconds");
        try (var connection = dataSource.getConnection(); var statement = connection.prepareStatement("""
                UPDATE jobs SET state='RUNNING', attempt=attempt+1, lease_epoch=lease_epoch+1,
                lease_owner=?, lease_until=clock_timestamp() + (? * interval '1 second')
                WHERE project_id=? AND id=? AND state='QUEUED' AND attempt < max_attempts
                AND due_at <= clock_timestamp() RETURNING lease_epoch
                """)) {
            statement.setObject(1, owner);
            statement.setInt(2, seconds);
            statement.setObject(3, projectId);
            statement.setObject(4, jobId);
            try (var rows = statement.executeQuery()) {
                return rows.next() ? Optional.of(new Lease(jobId, projectId, owner, rows.getLong(1))) : Optional.empty();
            }
        }
    }

    /** Compatibility entry point for transport fixtures; all successful completion paths are atomic. */
    public boolean complete(Lease lease, String resultJson) throws SQLException {
        return complete(lease, "INCONCLUSIVE", resultJson);
    }

    public boolean complete(Lease lease, String finalState, String resultJson) throws SQLException {
        return finalizeInvestigation(lease, finalState,
                "SUCCEEDED".equals(finalState) ? "HYPOTHESIS" : "INCONCLUSIVE", resultJson, false);
    }

    /**
     * The fenced terminal state, report and terminal event commit together. A duplicate or stale
     * completion writes nothing. No external calls may execute inside this transaction.
     */
    public boolean finalizeInvestigation(Lease lease, String finalState, String outcome,
                                         String resultJson, boolean referenceVerified) throws SQLException {
        Objects.requireNonNull(lease);
        Objects.requireNonNull(resultJson);
        if (!List.of("SUCCEEDED", "INCONCLUSIVE", "FAILED").contains(finalState)) {
            throw new IllegalArgumentException("Invalid terminal job state");
        }
        if (!List.of("HYPOTHESIS", "INCONCLUSIVE", "FIXTURE").contains(outcome)) {
            throw new IllegalArgumentException("Invalid report outcome");
        }
        if (resultJson.getBytes(StandardCharsets.UTF_8).length > 32768) {
            throw new IllegalArgumentException("Result exceeds size limit");
        }
        try (var connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            try {
                // The update locks the job against concurrent completion, cancellation and recovery.
                try (var statement = connection.prepareStatement("""
                        UPDATE jobs SET state=?, result=?::jsonb, lease_owner=NULL, lease_until=NULL
                        WHERE project_id=? AND id=? AND state='RUNNING' AND lease_owner=?
                          AND lease_epoch=? AND lease_until > clock_timestamp()
                        """)) {
                    statement.setString(1, finalState);
                    statement.setString(2, resultJson);
                    statement.setObject(3, lease.projectId());
                    statement.setObject(4, lease.jobId());
                    statement.setObject(5, lease.owner());
                    statement.setLong(6, lease.epoch());
                    if (statement.executeUpdate() != 1) {
                        connection.rollback();
                        return false;
                    }
                }
                try (var statement = connection.prepareStatement("""
                        INSERT INTO investigation_reports
                          (job_id, project_id, schema_version, outcome, report_json, reference_verified)
                        VALUES (?, ?, 1, ?, ?::jsonb, ?)
                        """)) {
                    statement.setObject(1, lease.jobId());
                    statement.setObject(2, lease.projectId());
                    statement.setString(3, outcome);
                    statement.setString(4, resultJson);
                    statement.setBoolean(5, referenceVerified);
                    statement.executeUpdate();
                }
                try (var statement = connection.prepareStatement("""
                        INSERT INTO job_progress_events(project_id, job_id, seq, event_type, payload_json)
                        SELECT ?, ?, COALESCE(MAX(seq), 0) + 1, 'RUN_FINISHED',
                          jsonb_build_object(
                            'type', 'RUN_FINISHED',
                            'threadId', ?::text,
                            'runId', ?::text,
                            'result', jsonb_build_object('state', ?::text, 'outcome', ?::text))
                        FROM job_progress_events WHERE project_id=? AND job_id=?
                        """)) {
                    statement.setObject(1, lease.projectId());
                    statement.setObject(2, lease.jobId());
                    statement.setString(3, lease.projectId().toString());
                    statement.setString(4, lease.jobId().toString());
                    statement.setString(5, finalState);
                    statement.setString(6, outcome);
                    statement.setObject(7, lease.projectId());
                    statement.setObject(8, lease.jobId());
                    statement.executeUpdate();
                }
                connection.commit();
                return true;
            } catch (SQLException | RuntimeException failure) {
                try { connection.rollback(); } catch (SQLException rollback) { failure.addSuppressed(rollback); }
                throw failure;
            }
        }
    }

    public boolean isCancelled(UUID projectId, UUID jobId) {
        String state = jdbc.query(
                "SELECT state FROM jobs WHERE project_id=? AND id=?",
                (rs, row) -> rs.getString(1),
                projectId, jobId).stream().findFirst().orElse("CANCELLED");
        return "CANCELLED".equals(state);
    }

    public long appendProgress(UUID projectId, UUID jobId, String eventType, String payloadJson) {
        return jdbc.queryForObject(
                """
                INSERT INTO job_progress_events(project_id, job_id, seq, event_type, payload_json)
                SELECT ?, ?, COALESCE(MAX(seq), 0) + 1, ?, ?::jsonb
                FROM job_progress_events WHERE project_id=? AND job_id=?
                RETURNING seq
                """,
                Long.class, projectId, jobId, eventType, payloadJson, projectId, jobId);
    }

    public List<ProgressEvent> listProgress(UUID projectId, UUID jobId, long afterSeq) {
        return jdbc.query(
                """
                SELECT seq, event_type, payload_json::text, created_at
                FROM job_progress_events
                WHERE project_id=? AND job_id=? AND seq > ?
                ORDER BY seq ASC LIMIT 500
                """,
                (rs, row) -> new ProgressEvent(
                        rs.getLong("seq"),
                        rs.getString("event_type"),
                        rs.getString(3),
                        rs.getTimestamp("created_at").toInstant()),
                projectId, jobId, afterSeq);
    }

    public Optional<ReportRecord> findReport(UUID projectId, UUID jobId) {
        return jdbc.query(
                        """
                        SELECT job_id, project_id, schema_version, outcome, report_json::text, reference_verified, created_at
                        FROM investigation_reports WHERE project_id=? AND job_id=?
                        """,
                        (rs, row) -> new ReportRecord(
                                rs.getObject("job_id", UUID.class),
                                rs.getObject("project_id", UUID.class),
                                rs.getInt("schema_version"),
                                rs.getString("outcome"),
                                rs.getString(5),
                                rs.getBoolean("reference_verified"),
                                rs.getTimestamp("created_at").toInstant()),
                        projectId, jobId)
                .stream()
                .findFirst();
    }
}
