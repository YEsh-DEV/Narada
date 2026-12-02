package dev.narada.evidence;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
public final class SpecialistGrantController {
    private final SpecialistGrantService grants;
    private final EvidenceGateway gateway;

    public SpecialistGrantController(SpecialistGrantService grants, EvidenceGateway gateway) {
        this.grants = grants;
        this.gateway = gateway;
    }

    public record TaskRequest(@NotNull UUID taskId) {}
    public record RevokeRequest(@NotNull UUID projectId, @NotNull UUID jobId, @NotNull UUID taskId) {}
    public record QueryRequest(@NotNull UUID projectId, @NotNull UUID jobId, @Positive long leaseEpoch,
                               @NotNull UUID taskId, @NotNull String tool, Map<String, Object> args) {}

    @PostMapping("/internal/v1/specialist-grants")
    SpecialistGrantService.IssuedGrant issue(@Valid @RequestBody SpecialistGrantService.IssueRequest request) {
        return grants.issue(request);
    }

    @PostMapping("/internal/v1/specialist-grants/revoke")
    void revoke(@Valid @RequestBody RevokeRequest request) {
        grants.revoke(request.projectId(), request.jobId(), request.taskId());
    }

    @PostMapping("/internal/v1/specialist-grants/validate")
    SpecialistGrantService.Grant validate(@Valid @RequestBody TaskRequest request, Authentication authentication) {
        var grant = (SpecialistGrantService.Grant) authentication.getPrincipal();
        grants.requireTask(grant, request.taskId());
        return grant;
    }

    @PostMapping("/internal/v1/specialist-evidence/query")
    EvidenceGateway.EvidenceSnapshot query(@Valid @RequestBody QueryRequest request, Authentication authentication) {
        var grant = (SpecialistGrantService.Grant) authentication.getPrincipal();
        grants.requireEvidence(grant, request.projectId(), request.jobId(), request.leaseEpoch(), request.taskId(),
                request.tool(), request.args());
        var snapshot = gateway.query(new EvidenceGateway.EvidenceQueryRequest(grant.projectId(), grant.jobId(),
                grant.leaseEpoch(), request.tool(), request.args(), Set.of("source")));
        // Source IO may outlast cancellation/revocation: recheck before releasing content.
        grants.requireCurrent(grant);
        return snapshot;
    }
}
