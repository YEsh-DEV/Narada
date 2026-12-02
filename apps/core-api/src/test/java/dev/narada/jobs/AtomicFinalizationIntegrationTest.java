package dev.narada.jobs;

import dev.narada.identity.AuditService;
import java.sql.SQLException;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.*;

@Tag("integration")
@Testcontainers
class AtomicFinalizationIntegrationTest {
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:18.7-bookworm");
    private static JobStore jobs;
    private static JdbcTemplate jdbc;
    private UUID project;
    private UUID job;
    private JobStore.Lease lease;

    @BeforeAll
    static void migrate() {
        var ds = new PGSimpleDataSource();
        ds.setUrl(POSTGRES.getJdbcUrl());
        ds.setUser(POSTGRES.getUsername());
        ds.setPassword(POSTGRES.getPassword());
        Flyway.configure().dataSource(ds).locations("classpath:db/migration").load().migrate();
        jobs = new JobStore(ds);
        jdbc = new JdbcTemplate(ds);
    }

    @BeforeEach
    void runningJob() throws SQLException {
        project = UUID.randomUUID();
        UUID service = UUID.randomUUID();
        jdbc.update("INSERT INTO projects(id) VALUES (?)", project);
        jdbc.update("INSERT INTO services(project_id,id,environment) VALUES (?,?,'test')", project, service);
        job = jobs.create(new JobStore.Scope(project, service, "test"), UUID.randomUUID());
        lease = jobs.claim(project, job, UUID.randomUUID(), 60).orElseThrow();
    }

    @Test
    void commitsJobReportAndTerminalEventTogether() throws Exception {
        jobs.appendProgress(project, job, "RUN_STARTED", "{}");
        assertThat(finish(lease)).isTrue();
        assertCompleted();
        assertThat(jobs.listProgress(project, job, 0)).extracting(JobStore.ProgressEvent::seq)
                .containsExactly(1L, 2L);
    }

    @Test
    void reportInsertFailureRollsBackAndSameLeaseCanRecover() throws Exception {
        assertRollbackAndRecovery("investigation_reports");
    }

    @Test
    void terminalEventInsertFailureRollsBackReportAndCompletion() throws Exception {
        assertRollbackAndRecovery("job_progress_events");
    }

    @Test
    void staleAndForgedLeasesWriteNeitherReportNorTerminalEvent() throws Exception {
        assertThat(finish(new JobStore.Lease(job, project, lease.owner(), lease.epoch() + 1))).isFalse();
        assertThat(finish(new JobStore.Lease(job, project, UUID.randomUUID(), lease.epoch()))).isFalse();
        assertThat(finish(new JobStore.Lease(job, UUID.randomUUID(), lease.owner(), lease.epoch()))).isFalse();
        assertUntouched("RUNNING");
        jdbc.update("UPDATE jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE id=?", job);
        assertThat(finish(lease)).isFalse();
        assertUntouched("RUNNING");
    }

    @Test
    void cancelledJobRejectsWorkerResult() throws Exception {
        assertThat(jobs.cancel(project, job)).isTrue();
        assertThat(finish(lease)).isFalse();
        assertUntouched("CANCELLED");
    }

    @Test
    void concurrentCompletionsCommitExactlyOneReportAndEvent() throws Exception {
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var first = pool.submit(() -> { start.await(); return finish(lease); });
            var second = pool.submit(() -> { start.await(); return finish(lease); });
            start.countDown();
            assertThat(List.of(first.get(), second.get())).containsExactlyInAnyOrder(true, false);
        }
        assertCompleted();
    }

    @Test
    void cancellationAndCompletionRaceHasOneDurableWinner() throws Exception {
        var start = new CountDownLatch(1);
        boolean completed;
        try (var pool = Executors.newFixedThreadPool(2)) {
            var completion = pool.submit(() -> { start.await(); return finish(lease); });
            var cancellation = pool.submit(() -> { start.await(); return jobs.cancel(project, job); });
            start.countDown();
            completed = completion.get();
            assertThat(List.of(completed, cancellation.get())).containsExactlyInAnyOrder(true, false);
        }
        if (completed) {
            assertCompleted();
        } else {
            assertUntouched("CANCELLED");
        }
    }

    @Test
    void duplicateNotificationAfterCommitDoesNotExecuteOrOverwrite() throws Exception {
        assertThat(finish(lease)).isTrue();
        assertThat(finish(lease)).isFalse();
        var calls = new AtomicInteger();
        var dispatcher = new InvestigationDispatcher(jobs, (l, j) -> {
            calls.incrementAndGet();
            throw new AssertionError("Terminal delivery must not invoke Python");
        }, new AuditService(jdbc), null, null, false);
        try {
            assertThat(dispatcher.processNotification(new JobStore.Notification(1, UUID.randomUUID(), project, job))).isTrue();
            assertThat(calls.get()).isZero();
            assertCompleted();
        } finally {
            dispatcher.stop();
        }
    }

    private boolean finish(JobStore.Lease currentLease) throws SQLException {
        return jobs.finalizeInvestigation(currentLease, "SUCCEEDED", "HYPOTHESIS",
                "{\"outcome\":\"HYPOTHESIS\"}", true);
    }

    private void assertRollbackAndRecovery(String table) throws Exception {
        // PostgreSQL itself rejects the write after earlier statements executed in the transaction.
        jdbc.execute("""
                CREATE OR REPLACE FUNCTION reject_finalization_test() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'injected finalization write failure'; END $$
                """);
        jdbc.execute("CREATE TRIGGER reject_finalization_test BEFORE INSERT ON " + table
                + " FOR EACH ROW EXECUTE FUNCTION reject_finalization_test()");
        try {
            assertThatThrownBy(() -> finish(lease)).isInstanceOf(SQLException.class)
                    .hasMessageContaining("injected finalization write failure");
            assertUntouched("RUNNING");
            assertThat(jobs.renew(lease, 60)).isTrue();
        } finally {
            jdbc.execute("DROP TRIGGER reject_finalization_test ON " + table);
            jdbc.execute("DROP FUNCTION reject_finalization_test()");
        }
        assertThat(finish(lease)).isTrue();
        assertCompleted();
    }

    private void assertUntouched(String state) {
        var stored = jobs.find(project, job).orElseThrow();
        assertThat(stored.state()).isEqualTo(state);
        assertThat(stored.result()).isNull();
        assertThat(jobs.findReport(project, job)).isEmpty();
        assertThat(jobs.listProgress(project, job, 0)).isEmpty();
    }

    private void assertCompleted() {
        assertThat(jobs.find(project, job).orElseThrow().state()).isEqualTo("SUCCEEDED");
        var report = jobs.findReport(project, job).orElseThrow();
        assertThat(report.outcome()).isEqualTo("HYPOTHESIS");
        assertThat(report.referenceVerified()).isTrue();
        assertThat(jobs.listProgress(project, job, 0)).filteredOn(e -> e.eventType().equals("RUN_FINISHED"))
                .hasSize(1);
    }
}
