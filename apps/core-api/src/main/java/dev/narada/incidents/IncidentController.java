package dev.narada.incidents;

import dev.narada.detection.DetectionRule;
import dev.narada.detection.DetectionService;
import dev.narada.detection.RuleDecision;
import dev.narada.identity.ProjectAccessService;
import dev.narada.identity.ProjectRole;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.security.Principal;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
public class IncidentController {
    private final IncidentStore incidents;
    private final DetectionService detection;
    private final ProjectAccessService access;

    public IncidentController(IncidentStore incidents, DetectionService detection, ProjectAccessService access) {
        this.incidents = incidents;
        this.detection = detection;
        this.access = access;
    }

    public record CreateIncidentRequest(
            @NotNull UUID serviceId,
            @NotBlank @Size(max = 64) @Pattern(regexp = "[A-Za-z0-9._-]+") String environment,
            @NotBlank @Size(max = 200) String title,
            @NotBlank @Pattern(regexp = "INFO|WARNING|CRITICAL") String severity,
            @NotBlank @Size(max = 128) String fingerprint,
            @NotNull UUID eventId) {}

    public record UpdateIncidentStatusRequest(
            @NotBlank @Pattern(regexp = "OPEN|ACKNOWLEDGED|RESOLVED") String status,
            @Min(0) int version) {}

    public record CreateRuleRequest(
            @NotNull UUID serviceId,
            @NotBlank @Size(max = 64) @Pattern(regexp = "[A-Za-z0-9._-]+") String environment,
            @NotBlank @Pattern(regexp = "HEALTH_CONSECUTIVE|HTTP_ERROR_RATE|LATENCY_P95|AGENT_RETRY_LOOP") String kind,
            Map<String, Object> config,
            @Min(10) @Max(86400) int cooldownSeconds) {}

    public record UpdateRuleRequest(
            Map<String, Object> config,
            Boolean enabled,
            @Min(10) @Max(86400) Integer cooldownSeconds) {}

    @GetMapping("/api/v1/projects/{projectId}/incidents")
    IncidentStore.IncidentPage listIncidents(
            @PathVariable UUID projectId,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) UUID serviceId,
            @RequestParam(required = false) String environment,
            @RequestParam(required = false) String q,
            @RequestParam(required = false) String cursor,
            @RequestParam(defaultValue = "50") int limit,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return incidents.list(projectId, status, severity, serviceId, environment, q, cursor, limit);
    }

    @PostMapping("/api/v1/projects/{projectId}/incidents")
    @ResponseStatus(HttpStatus.CREATED)
    IncidentStore.IncidentRecord createIncident(
            @PathVariable UUID projectId,
            @Valid @RequestBody CreateIncidentRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        return incidents.recordAlertAndGroup(
                projectId, req.serviceId(), req.environment(), req.eventId(),
                req.fingerprint(), req.title(), req.severity(), principal.getName());
    }

    @GetMapping("/api/v1/projects/{projectId}/incidents/{incidentId}")
    IncidentStore.IncidentRecord getIncident(
            @PathVariable UUID projectId,
            @PathVariable UUID incidentId,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return incidents.get(projectId, incidentId);
    }

    @PatchMapping("/api/v1/projects/{projectId}/incidents/{incidentId}")
    IncidentStore.IncidentRecord updateStatus(
            @PathVariable UUID projectId,
            @PathVariable UUID incidentId,
            @Valid @RequestBody UpdateIncidentStatusRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        return incidents.transitionStatus(projectId, incidentId, req.status(), req.version(), principal.getName());
    }

    @GetMapping("/api/v1/projects/{projectId}/rules")
    List<DetectionService.RuleRecord> listRules(
            @PathVariable UUID projectId,
            @RequestParam(required = false) UUID serviceId,
            @RequestParam(required = false) String environment,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return detection.listRules(projectId, serviceId, environment);
    }

    @PostMapping("/api/v1/projects/{projectId}/rules")
    @ResponseStatus(HttpStatus.CREATED)
    DetectionService.RuleRecord createRule(
            @PathVariable UUID projectId,
            @Valid @RequestBody CreateRuleRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        return detection.upsertRule(
                projectId, req.serviceId(), req.environment(), req.kind(),
                req.config(), req.cooldownSeconds(), principal.getName());
    }

    @PatchMapping("/api/v1/projects/{projectId}/rules/{ruleId}")
    DetectionService.RuleRecord updateRule(
            @PathVariable UUID projectId,
            @PathVariable UUID ruleId,
            @Valid @RequestBody UpdateRuleRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        return detection.updateRule(projectId, ruleId, req.config(), req.enabled(), req.cooldownSeconds(), principal.getName());
    }

    @DeleteMapping("/api/v1/projects/{projectId}/rules/{ruleId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void deleteRule(@PathVariable UUID projectId, @PathVariable UUID ruleId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        detection.deleteRule(projectId, ruleId, principal.getName());
    }

    @PostMapping("/api/v1/projects/{projectId}/services/{serviceId}/evaluate")
    List<RuleDecision> evaluateService(
            @PathVariable UUID projectId,
            @PathVariable UUID serviceId,
            @RequestParam @NotBlank @Pattern(regexp = "[A-Za-z0-9._-]+") String environment,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        return detection.evaluateService(projectId, serviceId, environment, principal.getName());
    }
}
