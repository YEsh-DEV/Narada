package dev.narada.jobs;

import dev.narada.identity.AuditService;
import dev.narada.identity.ProjectAccessService;
import dev.narada.identity.ProjectRole;
import dev.narada.incidents.IncidentStore;
import java.io.IOException;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;
import tools.jackson.databind.json.JsonMapper;

@RestController
public class JobController {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Set<String> TERMINAL_STATES = Set.of("SUCCEEDED", "INCONCLUSIVE", "FAILED", "CANCELLED");
    private static final Set<String> ALLOWED_LIVE_EVENTS = Set.of(
            "RUN_STARTED",
            "STEP_STARTED",
            "STEP_FINISHED",
            "TOOL_CALL_START",
            "TOOL_CALL_ARGS",
            "TOOL_CALL_END",
            "TOOL_CALL_RESULT",
            "STATE_SNAPSHOT",
            "RUN_ERROR");
    private final JobStore jobs;
    private final IncidentStore incidents;
    private final ProjectAccessService access;
    private final AuditService audit;

    public JobController(JobStore jobs, IncidentStore incidents, ProjectAccessService access, AuditService audit) {
        this.jobs = jobs;
        this.incidents = incidents;
        this.access = access;
        this.audit = audit;
    }

    public record JobView(
            UUID id, UUID projectId, UUID serviceId, String environment, UUID incidentId,
            String state, int attempt, long leaseEpoch, Object result, Object report,
            boolean referenceVerified, String createdAt) {}

    public record ReportView(
            UUID jobId, UUID projectId, int schemaVersion, String outcome,
            Object report, boolean referenceVerified, String createdAt) {}

    public record LiveProgressRequest(
            @jakarta.validation.constraints.NotNull UUID projectId,
            @jakarta.validation.constraints.Positive long leaseEpoch,
            @jakarta.validation.constraints.NotBlank String eventType,
            @jakarta.validation.constraints.NotNull Map<String, Object> payload) {}

    @PostMapping("/internal/v1/jobs/{jobId}/progress")
    Map<String, Object> appendLiveProgress(
            @PathVariable UUID jobId,
            @jakarta.validation.Valid @RequestBody LiveProgressRequest req) {
        if (!ALLOWED_LIVE_EVENTS.contains(req.eventType())) {
            throw new IllegalArgumentException("Unsupported AG-UI live event type");
        }
        String payloadJson = JSON.writeValueAsString(req.payload());
        OptionalLong seq = jobs.appendLeasedProgress(req.projectId(), jobId, req.leaseEpoch(), req.eventType(), payloadJson);
        if (seq.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Job not running at supplied lease epoch");
        }
        return Map.of("seq", seq.getAsLong());
    }

    @GetMapping("/api/v1/projects/{projectId}/jobs")
    List<JobView> listJobs(
            @PathVariable UUID projectId,
            @RequestParam(required = false) UUID incidentId,
            @RequestParam(required = false) String state,
            @RequestParam(defaultValue = "50") int limit,
            java.security.Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return jobs.listJobs(projectId, incidentId, state, limit).stream()
                .map(job -> toJobView(job, jobs.findReport(projectId, job.id())))
                .toList();
    }

    @PostMapping("/api/v1/projects/{projectId}/incidents/{incidentId}/investigations")
    @ResponseStatus(HttpStatus.ACCEPTED)
    Map<String, Object> createInvestigation(
            @PathVariable UUID projectId,
            @PathVariable UUID incidentId,
            @RequestHeader(value = "Idempotency-Key", required = false) String idempotencyKey,
            java.security.Principal principal) throws SQLException {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        IncidentStore.IncidentRecord incident = incidents.get(projectId, incidentId);
        UUID requestKey = idempotencyKey == null || idempotencyKey.isBlank()
                ? UUID.randomUUID()
                : UUID.fromString(idempotencyKey.trim());
        UUID jobId = jobs.create(
                new JobStore.Scope(projectId, incident.serviceId(), incident.environment()),
                incidentId,
                requestKey);
        String queuedPayload = JSON.writeValueAsString(Map.of(
                "type", "CUSTOM",
                "name", "RUN_QUEUED",
                "value", Map.of("state", "QUEUED")));
        jobs.appendProgress(projectId, jobId, "RUN_QUEUED", queuedPayload);
        audit.record(projectId, principal.getName(), "INVESTIGATION_REQUESTED", jobId);
        return Map.of("id", jobId, "jobId", jobId, "state", "QUEUED");
    }

    @GetMapping("/api/v1/projects/{projectId}/jobs/{jobId}")
    JobView getJob(@PathVariable UUID projectId, @PathVariable UUID jobId, java.security.Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        JobStore.Job job = jobs.find(projectId, jobId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        return toJobView(job, jobs.findReport(projectId, jobId));
    }

    @GetMapping("/api/v1/projects/{projectId}/jobs/{jobId}/report")
    ReportView getJobReport(@PathVariable UUID projectId, @PathVariable UUID jobId, java.security.Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        JobStore.ReportRecord report = jobs.findReport(projectId, jobId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        return new ReportView(
                report.jobId(), report.projectId(), report.schemaVersion(), report.outcome(),
                parseRawJson(report.reportJson()), report.referenceVerified(), report.createdAt().toString());
    }

    private static JobView toJobView(JobStore.Job job, java.util.Optional<JobStore.ReportRecord> report) {
        return new JobView(
                job.id(), job.projectId(), job.serviceId(), job.environment(), job.incidentId(),
                job.state(), job.attempt(), job.leaseEpoch(),
                parseRawJson(job.result()),
                report.map(r -> parseRawJson(r.reportJson())).orElse(null),
                report.map(JobStore.ReportRecord::referenceVerified).orElse(false),
                job.createdAt().toString());
    }

    @PostMapping("/api/v1/projects/{projectId}/jobs/{jobId}/cancel")
    Map<String, Object> cancelJob(@PathVariable UUID projectId, @PathVariable UUID jobId, java.security.Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        boolean cancelled = jobs.cancel(projectId, jobId);
        if (!cancelled) {
            throw new ResponseStatusException(HttpStatus.CONFLICT);
        }
        String cancelPayload = JSON.writeValueAsString(Map.of(
                "type", "CUSTOM",
                "name", "RUN_CANCELLED",
                "value", Map.of("state", "CANCELLED")));
        jobs.appendProgress(projectId, jobId, "RUN_CANCELLED", cancelPayload);
        audit.record(projectId, principal.getName(), "JOB_CANCELLED", jobId);
        return Map.of("id", jobId, "state", "CANCELLED");
    }

    @GetMapping(path = "/api/v1/projects/{projectId}/jobs/{jobId}/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    SseEmitter streamEvents(
            @PathVariable UUID projectId,
            @PathVariable UUID jobId,
            @RequestParam(defaultValue = "0") long afterSeq,
            @RequestParam(defaultValue = "25000") long waitMs,
            @RequestHeader(value = "Last-Event-ID", required = false) String lastEventId,
            java.security.Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        jobs.find(projectId, jobId).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));

        long initialCursor = afterSeq;
        if (lastEventId != null && !lastEventId.isBlank()) {
            initialCursor = Math.max(initialCursor, Long.parseLong(lastEventId.trim()));
        }
        long clampedWaitMs = Math.clamp(waitMs, 0L, 30_000L);
        SseEmitter emitter = new SseEmitter(clampedWaitMs + 5_000L);
        AtomicBoolean closed = new AtomicBoolean(false);
        emitter.onCompletion(() -> closed.set(true));
        emitter.onTimeout(() -> closed.set(true));
        emitter.onError(err -> closed.set(true));

        final long startCursor = initialCursor;
        Thread.ofVirtual().name("agui-sse-" + jobId).start(() -> {
            long cursor = startCursor;
            long deadline = System.nanoTime() + clampedWaitMs * 1_000_000L;
            try {
                while (!closed.get()) {
                    List<JobStore.ProgressEvent> batch = jobs.listProgress(projectId, jobId, cursor);
                    for (JobStore.ProgressEvent event : batch) {
                        emitter.send(SseEmitter.event()
                                .id(Long.toString(event.seq()))
                                .name(event.eventType())
                                .data(event.payloadJson(), MediaType.TEXT_PLAIN));
                        cursor = event.seq();
                    }
                    JobStore.Job current = jobs.find(projectId, jobId).orElse(null);
                    if (current == null || TERMINAL_STATES.contains(current.state())) {
                        List<JobStore.ProgressEvent> tail = jobs.listProgress(projectId, jobId, cursor);
                        for (JobStore.ProgressEvent event : tail) {
                            emitter.send(SseEmitter.event()
                                    .id(Long.toString(event.seq()))
                                    .name(event.eventType())
                                    .data(event.payloadJson(), MediaType.TEXT_PLAIN));
                            cursor = event.seq();
                        }
                        String snapshotJson = JSON.writeValueAsString(Map.of(
                                "type", "STATE_SNAPSHOT",
                                "snapshot", Map.of(
                                        "jobId", jobId.toString(),
                                        "state", current == null ? "UNKNOWN" : current.state(),
                                        "lastSeq", cursor)));
                        emitter.send(SseEmitter.event().name("SNAPSHOT").data(snapshotJson, MediaType.TEXT_PLAIN));
                        emitter.complete();
                        return;
                    }
                    if (System.nanoTime() >= deadline) {
                        String snapshotJson = JSON.writeValueAsString(Map.of(
                                "type", "STATE_SNAPSHOT",
                                "snapshot", Map.of(
                                        "jobId", jobId.toString(),
                                        "state", current.state(),
                                        "lastSeq", cursor)));
                        emitter.send(SseEmitter.event().name("SNAPSHOT").data(snapshotJson, MediaType.TEXT_PLAIN));
                        emitter.complete();
                        return;
                    }
                    Thread.sleep(60);
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                emitter.complete();
            } catch (IOException | RuntimeException ex) {
                if (!closed.get()) {
                    emitter.completeWithError(ex);
                }
            }
        });
        return emitter;
    }

    private static Object parseRawJson(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return tools.jackson.databind.json.JsonMapper.builder().build().readValue(raw, Object.class);
        } catch (RuntimeException ex) {
            return raw;
        }
    }
}
