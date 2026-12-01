package dev.narada.incidents;

import dev.narada.detection.DetectionService;
import dev.narada.identity.ProjectAccessService;
import dev.narada.identity.ProjectRole;
import jakarta.validation.Valid;
import jakarta.validation.Validator;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Principal;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.json.JsonMapper;

@RestController
public class MachineIntakeController {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private final IncidentStore incidents;
    private final DetectionService detection;
    private final ProjectAccessService access;
    private final Validator validator;
    private final String webhookHmacSecret;

    public MachineIntakeController(
            IncidentStore incidents,
            DetectionService detection,
            ProjectAccessService access,
            Validator validator,
            @Value("${agentlens.webhook.hmac-secret:}") String webhookHmacSecret) {
        this.incidents = incidents;
        this.detection = detection;
        this.access = access;
        this.validator = validator;
        this.webhookHmacSecret = webhookHmacSecret == null ? "" : webhookHmacSecret.trim();
    }

    public record AlertWebhookRequest(
            @NotNull UUID serviceId,
            @NotBlank @Size(max = 64) @Pattern(regexp = "[A-Za-z0-9._-]+") String environment,
            @NotNull UUID eventId,
            @NotBlank @Size(max = 128) String fingerprint,
            @NotBlank @Size(max = 200) String title,
            @NotBlank @Pattern(regexp = "INFO|WARNING|CRITICAL") String severity) {}

    public record AgentRunSummaryRequest(
            @NotNull UUID serviceId,
            @NotBlank @Size(max = 64) @Pattern(regexp = "[A-Za-z0-9._-]+") String environment,
            @NotBlank @Size(max = 128) @Pattern(regexp = "[A-Za-z0-9._:-]+") String runId,
            @NotBlank @Pattern(regexp = "SUCCEEDED|FAILED|INCOMPLETE|TIMEOUT") String status,
            boolean complete,
            @Min(0) @Max(1000) int totalToolCalls,
            @Min(0) @Max(1000) int failedToolCalls,
            @Min(0) @Max(3_600_000) long durationMs,
            @Size(max = 50) List<Map<String, Object>> events) {}

    @PostMapping("/api/v1/webhooks/alerts")
    @ResponseStatus(HttpStatus.ACCEPTED)
    IncidentStore.IncidentRecord receiveAlertWebhook(
            @RequestBody byte[] rawBody,
            @RequestHeader(value = "X-AgentLens-Signature", required = false) String signature,
            Authentication authentication) {
        if (!webhookHmacSecret.isEmpty()) {
            verifySignature(rawBody, signature);
        }
        AlertWebhookRequest payload;
        try {
            payload = JSON.readValue(rawBody, AlertWebhookRequest.class);
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException("Invalid alert webhook JSON");
        }
        if (!validator.validate(payload).isEmpty()) {
            throw new IllegalArgumentException("Invalid alert webhook payload");
        }
        var key = (ProjectAccessService.AuthenticatedKey) authentication.getPrincipal();
        return incidents.recordAlertAndGroup(
                key.projectId(), payload.serviceId(), payload.environment(), payload.eventId(),
                payload.fingerprint(), payload.title(), payload.severity(), "webhook:" + key.id());
    }

    @PostMapping("/api/v1/agent-runs")
    @ResponseStatus(HttpStatus.ACCEPTED)
    Map<String, UUID> ingestMachineAgentRun(
            @Valid @RequestBody AgentRunSummaryRequest req,
            Authentication authentication) {
        var key = (ProjectAccessService.AuthenticatedKey) authentication.getPrincipal();
        UUID id = detection.recordAgentRunAndEvaluate(
                key.projectId(),
                new DetectionService.AgentRunInput(
                        req.serviceId(), req.environment(), req.runId(), req.status(),
                        req.complete(), req.totalToolCalls(), req.failedToolCalls(),
                        req.durationMs(), req.events()),
                "apikey:" + key.id());
        return Map.of("id", id);
    }

    @PostMapping("/api/v1/projects/{projectId}/agent-runs")
    @ResponseStatus(HttpStatus.CREATED)
    Map<String, UUID> ingestProjectAgentRun(
            @PathVariable UUID projectId,
            @Valid @RequestBody AgentRunSummaryRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        UUID id = detection.recordAgentRunAndEvaluate(
                projectId,
                new DetectionService.AgentRunInput(
                        req.serviceId(), req.environment(), req.runId(), req.status(),
                        req.complete(), req.totalToolCalls(), req.failedToolCalls(),
                        req.durationMs(), req.events()),
                principal.getName());
        return Map.of("id", id);
    }

    private void verifySignature(byte[] rawBody, String signatureHeader) {
        if (signatureHeader == null || !signatureHeader.startsWith("sha256=")) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
        String providedHex = signatureHeader.substring(7).trim();
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(webhookHmacSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            String expectedHex = HexFormat.of().formatHex(mac.doFinal(rawBody));
            if (!MessageDigest.isEqual(
                    providedHex.getBytes(StandardCharsets.UTF_8),
                    expectedHex.getBytes(StandardCharsets.UTF_8))) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
            }
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC verification failure", ex);
        }
    }
}
