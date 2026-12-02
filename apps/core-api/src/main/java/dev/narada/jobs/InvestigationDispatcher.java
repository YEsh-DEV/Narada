package dev.narada.jobs;

import com.rabbitmq.client.AMQP;
import com.rabbitmq.client.Channel;
import com.rabbitmq.client.DefaultConsumer;
import com.rabbitmq.client.Envelope;
import dev.narada.evidence.EvidenceGateway;
import dev.narada.identity.AuditService;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;
import org.springframework.scheduling.annotation.Scheduled;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Coordinates outbox publishing, RabbitMQ manual-ACK consumption, lease heartbeat, and recovery. */
public class InvestigationDispatcher implements SmartLifecycle {
    private static final Logger log = LoggerFactory.getLogger(InvestigationDispatcher.class);
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Set<String> TERMINAL_STATES = Set.of("SUCCEEDED", "INCONCLUSIVE", "FAILED", "CANCELLED");

    private final JobStore jobs;
    private final InvestigationClient client;
    private final AuditService audit;
    private final EvidenceGateway gateway;
    private final RabbitTransport publisherTransport;
    private final RabbitTransport consumerTransport;
    private final boolean rabbitEnabled;
    private final UUID workerId = UUID.randomUUID();
    private final ScheduledExecutorService leaseHeartbeat = Executors.newSingleThreadScheduledExecutor();
    private volatile boolean running = false;

    public InvestigationDispatcher(
            JobStore jobs,
            InvestigationClient client,
            AuditService audit,
            RabbitTransport publisherTransport,
            RabbitTransport consumerTransport,
            boolean rabbitEnabled) {
        this(jobs, client, audit, null, publisherTransport, consumerTransport, rabbitEnabled);
    }

    public InvestigationDispatcher(
            JobStore jobs,
            InvestigationClient client,
            AuditService audit,
            EvidenceGateway gateway,
            RabbitTransport publisherTransport,
            RabbitTransport consumerTransport,
            boolean rabbitEnabled) {
        this.jobs = jobs;
        this.client = client;
        this.audit = audit;
        this.gateway = gateway;
        this.publisherTransport = publisherTransport;
        this.consumerTransport = consumerTransport;
        this.rabbitEnabled = rabbitEnabled;
    }

    @Scheduled(fixedDelay = 1000)
    public void relayOutbox() {
        if (!rabbitEnabled || publisherTransport == null) {
            return;
        }
        for (int i = 0; i < 10; i++) {
            Optional<JobStore.Pending> maybePending = jobs.reserveOutbox(workerId);
            if (maybePending.isEmpty()) {
                return;
            }
            JobStore.Pending pending = maybePending.get();
            JobStore.Notification n = pending.notification();
            try {
                byte[] body = JSON.writeValueAsBytes(n);
                publisherTransport.publish(body, n.eventId().toString());
                jobs.published(pending);
            } catch (Exception ex) {
                log.warn("Outbox publish failed for eventId={} jobId={}", n.eventId(), n.jobId(), ex);
                return;
            }
        }
    }

    @Scheduled(fixedDelay = 5000)
    public void recoverExpiredLeases() {
        try {
            jobs.recover();
        } catch (RuntimeException ex) {
            log.warn("Job recovery scan failed", ex);
        }
    }

    /** PostgreSQL-only dispatch fallback active only when RabbitMQ is disabled (no competing schedulers). */
    @Scheduled(fixedDelay = 1000)
    public void pollQueuedFallback() {
        if (rabbitEnabled) {
            return;
        }
        try {
            for (int i = 0; i < 5; i++) {
                Optional<JobStore.Notification> next = jobs.findNextQueuedNotification();
                if (next.isEmpty()) {
                    return;
                }
                processNotification(next.get());
            }
        } catch (RuntimeException ex) {
            log.warn("PostgreSQL fallback poll failed", ex);
        }
    }

    /** Processes one notification deterministically; returns true if message can be ACKed, false for DLQ reject. */
    public boolean processNotification(JobStore.Notification notification) {
        Optional<JobStore.Job> maybeJob = jobs.find(notification.projectId(), notification.jobId());
        if (maybeJob.isEmpty()) {
            return true;
        }
        JobStore.Job job = maybeJob.get();
        if (TERMINAL_STATES.contains(job.state())) {
            return true;
        }
        Optional<JobStore.Lease> maybeLease;
        try {
            maybeLease = jobs.claim(notification.projectId(), notification.jobId(), workerId, 60);
        } catch (SQLException ex) {
            log.warn("Failed claiming job {}", notification.jobId(), ex);
            return false;
        }
        if (maybeLease.isEmpty()) {
            return true;
        }

        JobStore.Lease lease = maybeLease.get();
        appendProgressSafe(lease, "RUN_STARTED", Map.of(
                "type", "RUN_STARTED",
                "threadId", lease.projectId().toString(),
                "runId", lease.jobId().toString(),
                "metadata", Map.of("attempt", job.attempt() + 1, "leaseEpoch", lease.epoch())));
        ScheduledFuture<?> renewer = leaseHeartbeat.scheduleAtFixedRate(() -> {
            try {
                if (!jobs.isCancelled(lease.projectId(), lease.jobId())) {
                    jobs.renew(lease, 60);
                }
            } catch (RuntimeException ignored) {
            }
        }, 20, 20, TimeUnit.SECONDS);

        try {
            if (jobs.isCancelled(lease.projectId(), lease.jobId())) {
                return true;
            }
            InvestigationClient.Outcome outcome = client.execute(lease, job);
            if (!outcome.streamedLive()) {
                for (InvestigationClient.ProgressStep step : outcome.progressSteps()) {
                    String evType = step.eventType();
                    if ("RUN_STARTED".equals(evType) || "RUN_FINISHED".equals(evType)) {
                        continue;
                    }
                    appendProgressSafe(lease, evType, step.payloadJson());
                }
            }
            if (jobs.isCancelled(lease.projectId(), lease.jobId()) || "CANCELLED".equals(outcome.finalJobState())) {
                jobs.cancel(lease.projectId(), lease.jobId());
                return true;
            }
            // Re-verify project authorization before finalizing so a mid-run policy switch cannot commit stale live results.
            if (gateway != null && outcome.policyFingerprint() != null && !"none".equals(outcome.policyFingerprint())) {
                var currentPolicy = gateway.loadAuthorizedPolicy(lease.projectId());
                if (!currentPolicy.isQualified()
                        || !outcome.policyFingerprint().equals(currentPolicy.qualificationFingerprint())) {
                    audit.record(lease.projectId(), "worker:" + workerId, "MODEL_POLICY_REVOKED_MID_RUN", lease.jobId());
                    String revokedJson = JSON.writeValueAsString(Map.of(
                            "schema_version", 1,
                            "ai_status", "MODEL_UNAVAILABLE",
                            "is_ai_investigation", false,
                            "error", "Project model policy changed or was revoked while job ran"));
                    jobs.finalizeInvestigation(lease, "FAILED", "INCONCLUSIVE", revokedJson, false);
                    return true;
                }
            }
            boolean finalized = jobs.finalizeInvestigation(lease, outcome.finalJobState(),
                    outcome.reportOutcome(), outcome.resultJson(), outcome.referenceVerified());
            if (finalized) {
                audit.record(lease.projectId(), "worker:" + workerId, "JOB_" + outcome.finalJobState(), lease.jobId());
            }
            return true;
        } catch (PythonFixtureClient.ExecutionFailure ex) {
            if (jobs.fail(lease, ex.retryable(), ex.failureResultJson())) {
                appendProgressSafe(lease, "RUN_ERROR", Map.of(
                        "type", "RUN_ERROR",
                        "message", ex.retryable() ? "Retryable provider error" : "Investigation execution failed",
                        "code", ex.retryable() ? "RETRY_WAIT" : "EXECUTION_FAILED"));
            }
            return true;
        } catch (Exception ex) {
            log.warn("Investigation execution error for job {}", lease.jobId(), ex);
            if (jobs.fail(lease, true, null)) {
                appendProgressSafe(lease, "RUN_ERROR", Map.of(
                        "type", "RUN_ERROR",
                        "message", "Investigation worker error",
                        "code", "WORKER_ERROR"));
            }
            return true;
        } finally {
            renewer.cancel(false);
        }
    }

    private void appendProgressSafe(JobStore.Lease lease, String eventType, Object payload) {
        try {
            String jsonPayload = payload instanceof String str ? str : JSON.writeValueAsString(payload);
            jobs.appendProgress(lease.projectId(), lease.jobId(), eventType, jsonPayload);
        } catch (RuntimeException ignored) {
        }
    }

    @Override
    public void start() {
        running = true;
        if (!rabbitEnabled || consumerTransport == null) {
            return;
        }
        Thread.ofVirtual().name("rabbit-job-consumer").start(() -> {
            while (running) {
                try {
                    Channel channel = consumerTransport.channel();
                    channel.basicConsume(RabbitTransport.QUEUE, false, new DefaultConsumer(channel) {
                        @Override
                        public void handleDelivery(String consumerTag, Envelope envelope, AMQP.BasicProperties props, byte[] body)
                                throws IOException {
                            long tag = envelope.getDeliveryTag();
                            JobStore.Notification notification;
                            try {
                                JsonNode node = JSON.readTree(new String(body, StandardCharsets.UTF_8));
                                notification = new JobStore.Notification(
                                        node.path("schemaVersion").asInt(),
                                        UUID.fromString(node.path("eventId").asText()),
                                        UUID.fromString(node.path("projectId").asText()),
                                        UUID.fromString(node.path("jobId").asText()));
                            } catch (RuntimeException parseFailure) {
                                channel.basicReject(tag, false);
                                return;
                            }
                            if (processNotification(notification)) {
                                channel.basicAck(tag, false);
                            } else {
                                channel.basicReject(tag, false);
                            }
                        }
                    });
                    while (running && channel.isOpen()) {
                        Thread.sleep(500);
                    }
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (Exception ex) {
                    log.warn("RabbitMQ consumer loop interrupted, retrying", ex);
                    try { Thread.sleep(2000); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); break; }
                }
            }
        });
    }

    @Override
    public void stop() {
        running = false;
        if (consumerTransport != null) consumerTransport.close();
        if (publisherTransport != null) publisherTransport.close();
        leaseHeartbeat.shutdownNow();
    }

    @Override
    public boolean isRunning() {
        return running;
    }
}
