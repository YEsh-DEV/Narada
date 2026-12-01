package dev.narada.evidence;

import dev.narada.identity.ProjectAccessService;
import dev.narada.identity.ProjectRole;
import jakarta.validation.Valid;
import java.security.Principal;
import java.util.List;
import java.util.UUID;
import org.springframework.web.bind.annotation.*;

@RestController
public class EvidenceController {
    private final EvidenceGateway gateway;
    private final ProjectAccessService access;

    public EvidenceController(EvidenceGateway gateway, ProjectAccessService access) {
        this.gateway = gateway;
        this.access = access;
    }

    @PostMapping("/internal/v1/evidence/query")
    EvidenceGateway.EvidenceSnapshot queryInternal(@Valid @RequestBody EvidenceGateway.EvidenceQueryRequest req) {
        return gateway.query(req);
    }

    @GetMapping("/api/v1/projects/{projectId}/jobs/{jobId}/evidence")
    List<EvidenceGateway.EvidenceSnapshot> listJobEvidence(
            @PathVariable UUID projectId,
            @PathVariable UUID jobId,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return gateway.listForJob(projectId, jobId);
    }
}
