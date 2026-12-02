package dev.narada.jobs;

import dev.narada.identity.AuditService;
import dev.narada.identity.ProjectAccessService;
import dev.narada.identity.ProjectRole;
import dev.narada.incidents.IncidentStore;
import java.io.IOException;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
public class JobController {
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
        jobs.appendProgress(projectId, jobId, "RUN_QUEUED", "{\"state\":\"QUEUED\"}");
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
        jobs.appendProgress(projectId, jobId, "RUN_CANCELLED", "{\"state\":\"CANCELLED\"}");
        audit.record(projectId, principal.getName(), "JOB_CANCELLED", jobId);
        return Map.of("id", jobId, "state", "CANCELLED");
    }

    @GetMapping(path = "/api/v1/projects/{projectId}/jobs/{jobId}/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    SseEmitter streamEvents(
            @PathVariable UUID projectId,
            @PathVariable UUID jobId,
            @RequestParam(defaultValue = "0") long afterSeq,
            @RequestHeader(value = "Last-Event-ID", required = false) String lastEventId,
            java.security.Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        JobStore.Job job = jobs.find(projectId, jobId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));

        long cursor = afterSeq;
        if (lastEventId != null && !lastEventId.isBlank()) {
            cursor = Math.max(cursor, Long.parseLong(lastEventId.trim()));
        }

        SseEmitter emitter = new SseEmitter(15_000L);
        List<JobStore.ProgressEvent> events = jobs.listProgress(projectId, jobId, cursor);
        try {
            for (JobStore.ProgressEvent event : events) {
                emitter.send(SseEmitter.event()
                        .id(Long.toString(event.seq()))
                        .name(event.eventType())
                        .data(Map.of(
                                "seq", event.seq(),
                                "type", event.eventType(),
                                "payload", parseRawJson(event.payloadJson()),
                                "createdAt", event.createdAt().toString())));
            }
            emitter.send(SseEmitter.event()
                    .name("SNAPSHOT")
                    .data(Map.of("jobId", job.id(), "state", job.state(), "lastSeq",
                            events.isEmpty() ? cursor : events.getLast().seq())));
            emitter.complete();
        } catch (IOException ex) {
            emitter.completeWithError(ex);
        }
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
