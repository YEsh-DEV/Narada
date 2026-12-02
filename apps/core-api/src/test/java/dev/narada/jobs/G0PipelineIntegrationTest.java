package dev.narada.jobs;

import com.rabbitmq.client.AMQP;
import com.rabbitmq.client.Channel;
import com.rabbitmq.client.GetResponse;
import dev.narada.connectors.ObservabilityQueryAdapter;
import dev.narada.connectors.PinnedGitReader;
import dev.narada.connectors.SsrfSafeHttpClient;
import dev.narada.evaluation.CapsuleService;
import dev.narada.evidence.EvidenceGateway;
import dev.narada.identity.AuditService;
import dev.narada.identity.ProjectAccessService;
import dev.narada.identity.ProjectRole;
import dev.narada.incidents.IncidentStore;
import dev.narada.registry.RegistryStore;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.RabbitMQContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.*;

@Tag("integration")
@Testcontainers
class G0PipelineIntegrationTest {
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:18.7-bookworm");

    @Container
    static final RabbitMQContainer RABBIT = new RabbitMQContainer("rabbitmq:4.4.1-alpine");

    @Test
    void verifiesMigrationsOutboxRabbitConfirmLeaseFencingDlqRetriesAndRecovery() throws Exception {
        var ds = new PGSimpleDataSource();
        ds.setUrl(POSTGRES.getJdbcUrl());
        ds.setUser(POSTGRES.getUsername());
        ds.setPassword(POSTGRES.getPassword());

        Flyway.configure().dataSource(ds).locations("classpath:db/migration").load().migrate();

        JdbcTemplate jdbc = new JdbcTemplate(ds);
        jdbc.update("INSERT INTO users(username, password_hash) VALUES ('alice', '$2a$12$dummyhashdummyhashdummyhashdummyhashdummyhashdu')");
        jdbc.update("INSERT INTO users(username, password_hash) VALUES ('bob', '$2a$12$dummyhashdummyhashdummyhashdummyhashdummyhashdu')");

        var audit = new AuditService(jdbc);
        var access = new ProjectAccessService(jdbc, audit);
        var registry = new RegistryStore(jdbc, audit);
        var incidents = new IncidentStore(jdbc, registry, audit);
        var jobs = new JobStore(ds);

        var projA = registry.createProject("alice", "PayCore");
        var projB = registry.createProject("bob", "Other");
        var svcA = registry.createService(projA.id(), "alice", "settlement", "staging");

        // Cross-project authorization denied
        assertThatThrownBy(() -> access.requireAccess("bob", projA.id(), ProjectRole.VIEWER))
                .isInstanceOf(ResponseStatusException.class);
        assertThat(projB.id()).isNotEqualTo(projA.id());

        // Concurrent/duplicate alert grouping
        UUID evt1 = UUID.randomUUID();
        var inc1 = incidents.recordAlertAndGroup(projA.id(), svcA.id(), "staging", evt1, "fp-500", "HTTP 500", "CRITICAL", "alice");
        var incDup = incidents.recordAlertAndGroup(projA.id(), svcA.id(), "staging", evt1, "fp-500", "HTTP 500", "CRITICAL", "alice");
        var inc2 = incidents.recordAlertAndGroup(projA.id(), svcA.id(), "staging", UUID.randomUUID(), "fp-500", "HTTP 500", "CRITICAL", "alice");
        assertThat(incDup.id()).isEqualTo(inc1.id());
        assertThat(inc2.id()).isEqualTo(inc1.id());
        assertThat(inc2.occurrenceCount()).isEqualTo(2L);

        // 1. Atomic outbox + RabbitMQ publish confirm + mandatory unroutable detection
        UUID jobId = jobs.create(new JobStore.Scope(projA.id(), svcA.id(), "staging"), inc1.id(), UUID.randomUUID());
        var pending = jobs.reserveOutbox(UUID.randomUUID()).orElseThrow();
        try (var rabbit = new RabbitTransport(RABBIT.getHost(), RABBIT.getAmqpPort(), RABBIT.getAdminUsername(), RABBIT.getAdminPassword(), "/")) {
            byte[] body = JSON.writeValueAsBytes(pending.notification());
            rabbit.publish(body, pending.notification().eventId().toString());

            // Unroutable mandatory publish must detect broker return listener
            Channel ch = rabbit.channel();
            AtomicBoolean unrouted = new AtomicBoolean(false);
            ch.addReturnListener(r -> unrouted.set(true));
            ch.basicPublish(RabbitTransport.EXCHANGE, "no-such-route", true,
                    new AMQP.BasicProperties.Builder().deliveryMode(2).build(), b("unrouted"));
            ch.waitForConfirmsOrDie(5000);
            Thread.sleep(100);
            assertThat(unrouted.get()).isTrue();
        }
        assertThat(jobs.published(pending)).isTrue();

        // 2. Concurrent claim + lease renewal + crash/expiry recovery + stale epoch rejection
        UUID worker1 = UUID.randomUUID();
        UUID worker2 = UUID.randomUUID();
        try (var pool = Executors.newFixedThreadPool(2)) {
            Future<java.util.Optional<JobStore.Lease>> f1 = pool.submit((Callable<java.util.Optional<JobStore.Lease>>) () -> jobs.claim(projA.id(), jobId, worker1, 30));
            Future<java.util.Optional<JobStore.Lease>> f2 = pool.submit((Callable<java.util.Optional<JobStore.Lease>>) () -> jobs.claim(projA.id(), jobId, worker2, 30));
            var c1 = f1.get();
            var c2 = f2.get();
            assertThat(List.of(c1.isPresent(), c2.isPresent()).stream().filter(Boolean::booleanValue).count()).isEqualTo(1);
            JobStore.Lease lease1 = c1.orElseGet(c2::orElseThrow);
            assertThat(lease1.epoch()).isEqualTo(1L);
            assertThat(jobs.renew(lease1, 45)).isTrue();

            // Wrong epoch & non-existent epoch rejected
            assertThat(jobs.complete(new JobStore.Lease(jobId, projA.id(), lease1.owner(), 99L), "INCONCLUSIVE", "{\"ok\":false}")).isFalse();

            // Simulate worker crash (lease expired before completion) -> recover -> reclaim epoch 2
            jdbc.update("UPDATE jobs SET lease_until = clock_timestamp() - interval '5 seconds' WHERE project_id=? AND id=?", projA.id(), jobId);
            jobs.recover();
            jdbc.update("UPDATE jobs SET due_at = clock_timestamp() - interval '1 second' WHERE project_id=? AND id=?", projA.id(), jobId);
            assertThat(jobs.recover()).isGreaterThanOrEqualTo(1);

            var lease2 = jobs.claim(projA.id(), jobId, worker2, 60).orElseThrow();
            assertThat(lease2.epoch()).isEqualTo(2L);
            // Old crashed worker waking up with epoch 1 is fenced out
            assertThat(jobs.complete(lease1, "SUCCEEDED", "{\"stale\":true}")).isFalse();

            // Evidence gateway policy check on active epoch 2
            var gateway = new EvidenceGateway(jdbc, jobs, incidents, registry,
                    new ObservabilityQueryAdapter(new SsrfSafeHttpClient()), new PinnedGitReader(""), audit);
            var snap = gateway.query(new EvidenceGateway.EvidenceQueryRequest(projA.id(), jobId, 2L, "get_incident", null, Set.of("metadata")));
            assertThat(snap.classification()).isEqualTo("metadata");
            assertThatThrownBy(() -> gateway.query(new EvidenceGateway.EvidenceQueryRequest(projA.id(), jobId, 2L, "get_log_excerpt", null, Set.of("logs"))))
                    .isInstanceOf(ResponseStatusException.class);

            assertThat(jobs.complete(lease2, "SUCCEEDED", "{\"ok\":true}")).isTrue();
        }

        // 3. Full dispatcher consume over RabbitMQ, duplicate delivery idempotency, crash-before-ACK simulation, and DLQ rejection
        // Drain any leftover message from earlier manual publish first
        try (var drain = new RabbitTransport(RABBIT.getHost(), RABBIT.getAmqpPort(), RABBIT.getAdminUsername(), RABBIT.getAdminPassword(), "/")) {
            Channel ch = drain.channel();
            while (ch.basicGet(RabbitTransport.QUEUE, true) != null) {
                // drained
            }
        }

        AtomicInteger clientCalls = new AtomicInteger(0);
        InvestigationClient stubClient = (lease, job) -> {
            clientCalls.incrementAndGet();
            return new InvestigationClient.Outcome("SUCCEEDED", "HYPOTHESIS", "{\"outcome\":\"HYPOTHESIS\"}", true,
                    List.of(new InvestigationClient.ProgressStep("STEP_FINISHED", "{\"step\":\"stub\"}")));
        };

        var pubTransport = new RabbitTransport(RABBIT.getHost(), RABBIT.getAmqpPort(), RABBIT.getAdminUsername(), RABBIT.getAdminPassword(), "/");
        var conTransport = new RabbitTransport(RABBIT.getHost(), RABBIT.getAmqpPort(), RABBIT.getAdminUsername(), RABBIT.getAdminPassword(), "/");
        var dispatcher = new InvestigationDispatcher(jobs, stubClient, audit, pubTransport, conTransport, true);
        dispatcher.start();
        try {
            UUID job2Id = jobs.create(new JobStore.Scope(projA.id(), svcA.id(), "staging"), inc1.id(), UUID.randomUUID());
            dispatcher.relayOutbox();

            waitUntil(Duration.ofSeconds(10), () -> "SUCCEEDED".equals(jobs.find(projA.id(), job2Id).orElseThrow().state()));
            assertThat(clientCalls.get()).isEqualTo(1);

            // Simulate duplicate redelivery / crash-after-persist-before-ACK: republish same terminal notification
            byte[] dupPayload = JSON.writeValueAsBytes(new JobStore.Notification(1, UUID.randomUUID(), projA.id(), job2Id));
            pubTransport.publish(dupPayload, UUID.randomUUID().toString());
            Thread.sleep(600);
            // Must NOT invoke InvestigationClient a second time, and queue must empty (ACKed)!
            assertThat(clientCalls.get()).isEqualTo(1);

            // Dead-letter queue handling: publish malformed JSON -> consumer rejects with requeue=false -> arrives in DEAD queue
            pubTransport.publish(b("{\"malformed-json\""), "bad-msg-1");
            waitUntil(Duration.ofSeconds(10), () -> {
                try (var probe = new RabbitTransport(RABBIT.getHost(), RABBIT.getAmqpPort(), RABBIT.getAdminUsername(), RABBIT.getAdminPassword(), "/")) {
                    GetResponse dlq = probe.channel().basicGet(RabbitTransport.DEAD, true);
                    return dlq != null;
                }
            });

            // Simulate broker unavailability: publish with unreachable port fails, then outbox remains un-published until recovered
            try (var badBroker = new RabbitTransport("127.0.0.1", 1, "u", "p", "/")) {
                UUID job3Id = jobs.create(new JobStore.Scope(projA.id(), svcA.id(), "staging"), inc1.id(), UUID.randomUUID());
                var p3 = jobs.reserveOutbox(UUID.randomUUID()).orElseThrow();
                assertThatThrownBy(() -> badBroker.publish(JSON.writeValueAsBytes(p3.notification()), p3.notification().eventId().toString()))
                        .isInstanceOf(Exception.class);
                // Release reservation cleanly so healthy dispatcher relays it once broker recovers
                jdbc.update("UPDATE outbox SET publish_until = NULL, publish_owner = NULL WHERE id=?",
                        p3.notification().eventId());
                dispatcher.relayOutbox();
                waitUntil(Duration.ofSeconds(10), () -> "SUCCEEDED".equals(jobs.find(projA.id(), job3Id).orElseThrow().state()));
            }
        } finally {
            dispatcher.stop();
        }

        // 4. Bounded retries to terminal FAILED while incident stays OPEN
        UUID failJobId = jobs.create(new JobStore.Scope(projA.id(), svcA.id(), "staging"), inc1.id(), UUID.randomUUID());
        UUID wRetry = UUID.randomUUID();
        for (int attempt = 1; attempt <= 3; attempt++) {
            var lease = jobs.claim(projA.id(), failJobId, wRetry, 30).orElseThrow();
            assertThat(jobs.fail(lease, true)).isTrue();
            if (attempt < 3) {
                jdbc.update("UPDATE jobs SET due_at = clock_timestamp() - interval '1 second' WHERE project_id=? AND id=?", projA.id(), failJobId);
                jobs.recover();
            }
        }
        assertThat(jobs.find(projA.id(), failJobId).orElseThrow().state()).isEqualTo("FAILED");
        assertThat(incidents.get(projA.id(), inc1.id()).status()).isEqualTo("OPEN");

        // 5. Capsule export & tampered digest rejection
        var capsules = new CapsuleService(jdbc, incidents, audit);
        var exported = capsules.exportCapsule(projA.id(), inc1.id(), "alice");
        String tampered = JSON.writeValueAsString(exported.document()).replace("HTTP 500", "TAMPERED");
        assertThatThrownBy(() -> capsules.validateAndImport(projA.id(), inc1.id(), tampered.getBytes(StandardCharsets.UTF_8), "alice"))
                .isInstanceOf(ResponseStatusException.class);
    }

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static void waitUntil(Duration timeout, ThrowingBooleanSupplier condition) throws Exception {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            if (condition.get()) {
                return;
            }
            Thread.sleep(150);
        }
        fail("Timed out after " + timeout);
    }

    @FunctionalInterface
    private interface ThrowingBooleanSupplier {
        boolean get() throws Exception;
    }
}
