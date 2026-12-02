package dev.narada.registry;

import dev.narada.identity.AuditService;
import dev.narada.identity.ProjectAccessService;
import dev.narada.identity.ProjectRole;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.security.Principal;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
public class RegistryController {
    private final RegistryStore registry;
    private final ProjectAccessService access;
    private final AuditService audit;

    public RegistryController(RegistryStore registry, ProjectAccessService access, AuditService audit) {
        this.registry = registry;
        this.access = access;
        this.audit = audit;
    }

    public record CreateProjectRequest(@NotBlank @Size(max = 100) String name) {}
    public record CreateServiceRequest(
            @NotBlank @Size(max = 100) String name,
            @NotBlank @Size(max = 64) @Pattern(regexp = "[A-Za-z0-9._-]+") String environment) {}
    public record CreateDeploymentRequest(
            @NotNull UUID serviceId,
            @NotBlank @Size(max = 64) @Pattern(regexp = "[A-Za-z0-9._-]+") String environment,
            @NotBlank @Size(max = 128) @Pattern(regexp = "[A-Za-z0-9._:-]+") String deliveryId,
            @Size(max = 128) @Pattern(regexp = "[A-Za-z0-9._/-]*") String repoId,
            @Size(max = 64) @Pattern(regexp = "^([0-9a-f]{7,64})?$") String commitSha,
            @NotBlank @Size(max = 64) String provenance,
            Instant observedAt) {}
    public record CreateDependencyRequest(
            @NotNull UUID sourceServiceId,
            @NotBlank @Size(max = 64) @Pattern(regexp = "[A-Za-z0-9._-]+") String sourceEnvironment,
            @NotNull UUID targetServiceId,
            @NotBlank @Size(max = 64) @Pattern(regexp = "[A-Za-z0-9._-]+") String targetEnvironment,
            @NotBlank @Pattern(regexp = "DECLARED|OBSERVED") String relationKind,
            @NotBlank @Size(max = 64) String provenance) {}
    public record CreateApiKeyRequest(
            @NotBlank @Size(max = 120) String name,
            @NotBlank @Pattern(regexp = "INGEST|DEPLOY|READ") String scope) {}
    public record UpsertMemberRequest(
            @NotBlank @Size(max = 80) @Pattern(regexp = "[a-zA-Z0-9._-]+") String username,
            @NotBlank @Pattern(regexp = "OWNER|EDITOR|VIEWER") String role) {}

    @GetMapping("/api/v1/projects")
    List<RegistryStore.ProjectSummary> listProjects(Principal principal) {
        return registry.listProjectsForUser(principal.getName());
    }

    @PostMapping("/api/v1/projects")
    @ResponseStatus(HttpStatus.CREATED)
    RegistryStore.ProjectSummary createProject(@Valid @RequestBody CreateProjectRequest req, Principal principal) {
        return registry.createProject(principal.getName(), req.name());
    }

    @GetMapping("/api/v1/projects/{projectId}/services")
    List<RegistryStore.ServiceSummary> listServices(@PathVariable UUID projectId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return registry.listServices(projectId);
    }

    @PostMapping("/api/v1/projects/{projectId}/services")
    @ResponseStatus(HttpStatus.CREATED)
    RegistryStore.ServiceSummary createService(
            @PathVariable UUID projectId,
            @Valid @RequestBody CreateServiceRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        return registry.createService(projectId, principal.getName(), req.name(), req.environment());
    }

    @GetMapping("/api/v1/projects/{projectId}/deployments")
    List<RegistryStore.DeploymentRecord> listDeployments(
            @PathVariable UUID projectId,
            @RequestParam(required = false) UUID serviceId,
            @RequestParam(required = false) String environment,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return registry.listDeployments(projectId, serviceId, environment);
    }

    @PostMapping("/api/v1/projects/{projectId}/deployments")
    @ResponseStatus(HttpStatus.CREATED)
    RegistryStore.DeploymentRecord recordProjectDeployment(
            @PathVariable UUID projectId,
            @Valid @RequestBody CreateDeploymentRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        return registry.recordDeployment(
                projectId, req.serviceId(), req.environment(), req.deliveryId(),
                req.repoId(), req.commitSha(), req.provenance(), req.observedAt(), principal.getName());
    }

    @PostMapping("/api/v1/deployments")
    @ResponseStatus(HttpStatus.CREATED)
    RegistryStore.DeploymentRecord recordMachineDeployment(
            @Valid @RequestBody CreateDeploymentRequest req,
            Authentication authentication) {
        var key = (ProjectAccessService.AuthenticatedKey) authentication.getPrincipal();
        return registry.recordDeployment(
                key.projectId(), req.serviceId(), req.environment(), req.deliveryId(),
                req.repoId(), req.commitSha(), req.provenance(), req.observedAt(), "apikey:" + key.id());
    }

    @GetMapping("/api/v1/projects/{projectId}/dependencies")
    List<RegistryStore.DependencyEdge> listDependencies(@PathVariable UUID projectId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return registry.listDependencies(projectId);
    }

    @PostMapping("/api/v1/projects/{projectId}/dependencies")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void upsertDependency(
            @PathVariable UUID projectId,
            @Valid @RequestBody CreateDependencyRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        registry.upsertDependency(
                projectId, req.sourceServiceId(), req.sourceEnvironment(),
                req.targetServiceId(), req.targetEnvironment(),
                req.relationKind(), req.provenance(), principal.getName());
    }

    @GetMapping("/api/v1/projects/{projectId}/api-keys")
    List<ProjectAccessService.ApiKeyRecord> listApiKeys(@PathVariable UUID projectId, Principal principal) {
        return access.listApiKeys(projectId, principal.getName());
    }

    @PostMapping("/api/v1/projects/{projectId}/api-keys")
    @ResponseStatus(HttpStatus.CREATED)
    ProjectAccessService.CreatedApiKey createApiKey(
            @PathVariable UUID projectId,
            @Valid @RequestBody CreateApiKeyRequest req,
            Principal principal) {
        return access.createApiKey(projectId, principal.getName(), req.name(), req.scope());
    }

    @DeleteMapping("/api/v1/projects/{projectId}/api-keys/{keyId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void revokeApiKey(@PathVariable UUID projectId, @PathVariable UUID keyId, Principal principal) {
        access.revokeApiKey(projectId, keyId, principal.getName());
    }

    @GetMapping("/api/v1/projects/{projectId}/members")
    List<ProjectAccessService.MemberRecord> listMembers(@PathVariable UUID projectId, Principal principal) {
        return access.listMembers(projectId, principal.getName());
    }

    @PutMapping("/api/v1/projects/{projectId}/members")
    ProjectAccessService.MemberRecord upsertMember(
            @PathVariable UUID projectId,
            @Valid @RequestBody UpsertMemberRequest req,
            Principal principal) {
        return access.upsertMember(projectId, principal.getName(), req.username(), req.role());
    }

    @DeleteMapping("/api/v1/projects/{projectId}/members/{username}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void removeMember(
            @PathVariable UUID projectId,
            @PathVariable String username,
            Principal principal) {
        access.removeMember(projectId, principal.getName(), username);
    }

    @GetMapping("/api/v1/projects/{projectId}/audit")
    List<AuditService.AuditEntry> listAudit(
            @PathVariable UUID projectId,
            @RequestParam(defaultValue = "50") int limit,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return audit.listForProject(projectId, limit);
    }
}
