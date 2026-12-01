package dev.narada.jobs;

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
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.UUID;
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

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:18.7-bookworm");

    @Container
    static final RabbitMQContainer RABBIT = new RabbitMQContainer("rabbitmq:4.4.1-alpine");

    @Test
    void verifiesMigrationsOutboxRabbitConfirmLeaseFencingAndCrossScopeIsolation() throws Exception {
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

        // Concurrent/duplicate alert grouping
        UUID evt1 = UUID.randomUUID();
        var inc1 = incidents.recordAlertAndGroup(projA.id(), svcA.id(), "staging", evt1, "fp-500", "HTTP 500", "CRITICAL", "alice");
        var incDup = incidents.recordAlertAndGroup(projA.id(), svcA.id(), "staging", evt1, "fp-500", "HTTP 500", "CRITICAL", "alice");
        var inc2 = incidents.recordAlertAndGroup(projA.id(), svcA.id(), "staging", UUID.randomUUID(), "fp-500", "HTTP 500", "CRITICAL", "alice");
        assertThat(incDup.id()).isEqualTo(inc1.id());
        assertThat(inc2.id()).isEqualTo(inc1.id());
        assertThat(inc2.occurrenceCount()).isEqualTo(2L);

        // Job + outbox atomic creation & RabbitMQ publish confirm
        UUID jobId = jobs.create(new JobStore.Scope(projA.id(), svcA.id(), "staging"), inc1.id(), UUID.randomUUID());
        var pending = jobs.reserveOutbox(UUID.randomUUID()).orElseThrow();
        try (var rabbit = new RabbitTransport(RABBIT.getHost(), RABBIT.getAmqpPort(), RABBIT.getAdminUsername(), RABBIT.getAdminPassword(), "/")) {
            byte[] body = JsonMapper.builder().build().writeValueAsBytes(pending.notification());
            rabbit.publish(body, pending.notification().eventId().toString());
        }
        assertThat(jobs.published(pending)).isTrue();

        // Claim + lease fencing + stale epoch rejection
        UUID worker1 = UUID.randomUUID();
        var lease1 = jobs.claim(projA.id(), jobId, worker1, 60).orElseThrow();
        assertThat(lease1.epoch()).isEqualTo(1L);
        assertThat(jobs.claim(projA.id(), jobId, UUID.randomUUID(), 60)).isEmpty();

        var staleLease = new JobStore.Lease(jobId, projA.id(), worker1, 0L);
        assertThat(jobs.complete(staleLease, "INCONCLUSIVE", "{\"ok\":false}")).isFalse();

        // Evidence gateway policy check (metadata allowed, logs denied by default)
        var gateway = new EvidenceGateway(jdbc, jobs, incidents, registry,
                new ObservabilityQueryAdapter(new SsrfSafeHttpClient()), new PinnedGitReader(""), audit);
        var snap = gateway.query(new EvidenceGateway.EvidenceQueryRequest(projA.id(), jobId, 1L, "get_incident", null, Set.of("metadata")));
        assertThat(snap.classification()).isEqualTo("metadata");
        assertThatThrownBy(() -> gateway.query(new EvidenceGateway.EvidenceQueryRequest(projA.id(), jobId, 1L, "get_log_excerpt", null, Set.of("logs"))))
                .isInstanceOf(ResponseStatusException.class);

        assertThat(jobs.complete(lease1, "INCONCLUSIVE", "{\"ok\":true}")).isTrue();

        // Capsule export & tampered digest rejection
        var capsules = new CapsuleService(jdbc, incidents, audit);
        var exported = capsules.exportCapsule(projA.id(), inc1.id(), "alice");
        String tampered = JsonMapper.builder().build().writeValueAsString(exported.document()).replace("HTTP 500", "TAMPERED");
        assertThatThrownBy(() -> capsules.validateAndImport(projA.id(), inc1.id(), tampered.getBytes(StandardCharsets.UTF_8), "alice"))
                .isInstanceOf(ResponseStatusException.class);
    }
}
