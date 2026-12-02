package dev.narada.ops;

import dev.narada.connectors.SsrfSafeHttpClient;
import dev.narada.identity.AuditService;
import dev.narada.identity.ProjectAccessService;
import dev.narada.identity.ProjectRole;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.Principal;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@RestController
public class ModelPolicyController {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Set<String> VALID_CLASSES = Set.of("metadata", "logs", "source");
    private final JdbcTemplate jdbc;
    private final ProjectAccessService access;
    private final AuditService audit;
    private final SsrfSafeHttpClient httpClient;
    private final String qualifyUrl;
    private final String internalSecret;

    public ModelPolicyController(
            JdbcTemplate jdbc,
            ProjectAccessService access,
            AuditService audit,
            SsrfSafeHttpClient httpClient) {
        this(jdbc, access, audit, httpClient, "", "");
    }

    @Autowired
    public ModelPolicyController(
            JdbcTemplate jdbc,
            ProjectAccessService access,
            AuditService audit,
            SsrfSafeHttpClient httpClient,
            @Value("${agentlens.internal.intelligence-url:}") String intelligenceUrl,
            @Value("${agentlens.internal.bearer-secret:}") String internalSecret) {
        this.jdbc = jdbc;
        this.access = access;
        this.audit = audit;
        this.httpClient = httpClient;
        this.internalSecret = internalSecret == null ? "" : internalSecret.trim();
        this.qualifyUrl = (intelligenceUrl == null || intelligenceUrl.isBlank())
                ? ""
                : intelligenceUrl.trim().replaceFirst("/internal/v1/.*$", "/internal/v1/providers/qualify");
    }

    private static final Map<String, String> HOSTED_ENDPOINTS = Map.of(
            "openai", "https://api.openai.com/v1",
            "gemini", "https://generativelanguage.googleapis.com");
    private static final Map<String, String> HOSTED_PROBE_URLS = Map.of(
            "openai", "https://api.openai.com/v1/models",
            "gemini", "https://generativelanguage.googleapis.com/v1beta/models");

    public record UpdateModelPolicyRequest(
            @NotBlank @Pattern(regexp = "none|ollama|openai|gemini") String provider,
            @Size(max = 128) String model,
            @Size(max = 256) String endpoint,
            boolean hostedEgressApproved,
            List<String> permittedClasses) {}

    public record ModelPolicyView(
            UUID projectId, String provider, String model, String endpoint,
            boolean hostedEgressApproved, List<String> permittedClasses,
            String qualificationFingerprint, Instant qualifiedAt, Instant updatedAt) {}

    @GetMapping("/api/v1/projects/{projectId}/model-policy")
    ModelPolicyView getPolicy(@PathVariable UUID projectId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return loadOrDefault(projectId);
    }

    @PutMapping("/api/v1/projects/{projectId}/model-policy")
    ModelPolicyView updatePolicy(
            @PathVariable UUID projectId,
            @Valid @RequestBody UpdateModelPolicyRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.OWNER);
        List<String> classes = (req.permittedClasses() == null || req.permittedClasses().isEmpty())
                ? List.of("metadata")
                : req.permittedClasses().stream().distinct().sorted().toList();
        if (!VALID_CLASSES.containsAll(classes)) {
            throw new IllegalArgumentException("Invalid permitted data class");
        }
        validatePolicyDestination(req.provider(), req.endpoint(), req.hostedEgressApproved());

        jdbc.update(
                """
                INSERT INTO model_policies(
                    project_id, provider, model, endpoint, hosted_egress_approved,
                    permitted_classes, qualification_fingerprint, qualified_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?::jsonb, NULL, NULL, clock_timestamp())
                ON CONFLICT (project_id) DO UPDATE SET
                    provider = EXCLUDED.provider,
                    model = EXCLUDED.model,
                    endpoint = EXCLUDED.endpoint,
                    hosted_egress_approved = EXCLUDED.hosted_egress_approved,
                    permitted_classes = EXCLUDED.permitted_classes,
                    qualification_fingerprint = NULL,
                    qualified_at = NULL,
                    updated_at = clock_timestamp()
                """,
                projectId, req.provider(), req.model(), req.endpoint(), req.hostedEgressApproved(),
                JSON.writeValueAsString(classes));
        audit.record(projectId, principal.getName(), "MODEL_POLICY_UPDATED", projectId);
        return loadOrDefault(projectId);
    }

    public static String computeFingerprint(
            String provider, String model, String endpoint, boolean hostedEgressApproved, List<String> permittedClasses) {
        List<String> sorted = permittedClasses == null
                ? List.of("metadata")
                : permittedClasses.stream().distinct().sorted().toList();
        return ProjectAccessService.sha256Hex(
                (provider == null ? "" : provider)
                        + "|" + (model == null ? "" : model)
                        + "|" + (endpoint == null ? "" : endpoint)
                        + "|" + hostedEgressApproved
                        + "|" + String.join(",", sorted));
    }

    @PostMapping("/api/v1/projects/{projectId}/model-policy/qualify")
    ModelPolicyView qualifyPolicy(@PathVariable UUID projectId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.OWNER);
        ModelPolicyView current = loadOrDefault(projectId);
        if ("none".equals(current.provider()) || current.model() == null || current.model().isBlank()) {
            throw new IllegalArgumentException("Configure a model provider before qualification");
        }
        String fingerprint = computeFingerprint(
                current.provider(), current.model(), current.endpoint(),
                current.hostedEgressApproved(), current.permittedClasses());
        verifyLiveModelEndpoint(projectId, principal.getName(), current, fingerprint);
        jdbc.update(
                "UPDATE model_policies SET qualification_fingerprint=?, qualified_at=clock_timestamp() WHERE project_id=?",
                fingerprint, projectId);
        audit.record(projectId, principal.getName(), "MODEL_POLICY_QUALIFIED", projectId);
        return loadOrDefault(projectId);
    }

    private void verifyLiveModelEndpoint(UUID projectId, String actor, ModelPolicyView current, String expectedFingerprint) {
        if ("ollama".equals(current.provider())) {
            String base = current.endpoint().endsWith("/")
                    ? current.endpoint().substring(0, current.endpoint().length() - 1)
                    : current.endpoint();
            try {
                SsrfSafeHttpClient.HttpResult res = httpClient.fetch(base + "/api/tags", false, true, 65_536);
                if (res.statusCode() < 200 || res.statusCode() >= 300) {
                    audit.record(projectId, actor, "MODEL_POLICY_QUALIFICATION_FAILED", projectId);
                    throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Ollama endpoint unhealthy");
                }
                JsonNode root = JSON.readTree(res.body());
                JsonNode models = root.path("models");
                if (!models.isArray() || !hasMatchingModel(models, current.model())) {
                    audit.record(projectId, actor, "MODEL_POLICY_QUALIFICATION_FAILED", projectId);
                    throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Configured model unavailable");
                }
            } catch (IOException | RuntimeException ex) {
                if (ex instanceof ResponseStatusException rse) {
                    throw rse;
                }
                audit.record(projectId, actor, "MODEL_POLICY_QUALIFICATION_FAILED", projectId);
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Ollama endpoint unreachable");
            }
        } else if (HOSTED_PROBE_URLS.containsKey(current.provider())) {
            if (!current.hostedEgressApproved()) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Hosted egress not approved");
            }
            try {
                SsrfSafeHttpClient.HttpResult res = httpClient.fetch(
                        HOSTED_PROBE_URLS.get(current.provider()), true, false, 4096);
                if (res.statusCode() >= 500) {
                    audit.record(projectId, actor, "MODEL_POLICY_QUALIFICATION_FAILED", projectId);
                    throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Hosted endpoint returned error");
                }
            } catch (IOException ex) {
                audit.record(projectId, actor, "MODEL_POLICY_QUALIFICATION_FAILED", projectId);
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Hosted endpoint unreachable");
            }
        }
        if (!qualifyUrl.isEmpty() && !internalSecret.isEmpty()) {
            try {
                HttpClient internalHttp = HttpClient.newBuilder()
                        .connectTimeout(Duration.ofSeconds(3))
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build();
                String qualifyBody = JSON.writeValueAsString(Map.of(
                        "provider", current.provider(),
                        "model", current.model(),
                        "endpoint", current.endpoint(),
                        "hosted_egress_approved", current.hostedEgressApproved(),
                        "permitted_classes", current.permittedClasses()));
                HttpRequest req = HttpRequest.newBuilder(URI.create(qualifyUrl))
                        .timeout(Duration.ofSeconds(30))
                        .header("Authorization", "Bearer " + internalSecret)
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(qualifyBody))
                        .build();
                HttpResponse<String> resp = internalHttp.send(req, HttpResponse.BodyHandlers.ofString());
                JsonNode doc = JSON.readTree(resp.body());
                if (resp.statusCode() != 200
                        || !doc.path("qualified").asBoolean(false)
                        || !expectedFingerprint.equals(doc.path("fingerprint").asText(""))) {
                    audit.record(projectId, actor, "MODEL_POLICY_QUALIFICATION_FAILED", projectId);
                    throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Capability qualification failed");
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Capability qualification interrupted");
            } catch (IOException | RuntimeException ex) {
                if (ex instanceof ResponseStatusException rse) {
                    throw rse;
                }
                audit.record(projectId, actor, "MODEL_POLICY_QUALIFICATION_FAILED", projectId);
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Intelligence qualification service unavailable");
            }
        }
    }

    private static boolean hasMatchingModel(JsonNode models, String expected) {
        for (JsonNode entry : models) {
            String name = entry.path("name").asText("");
            if (name.equals(expected) || name.equals(expected + ":latest")) {
                return true;
            }
        }
        return false;
    }

    private static void validatePolicyDestination(String provider, String endpoint, boolean hostedApproved) {
        if ("none".equals(provider)) {
            return;
        }
        String requiredOrigin = HOSTED_ENDPOINTS.get(provider);
        if (requiredOrigin != null) {
            if (!requiredOrigin.equals(endpoint) || !hostedApproved) {
                throw new IllegalArgumentException(
                        "Hosted provider " + provider + " requires approved " + requiredOrigin + " endpoint and egress approval");
            }
            return;
        }
        URI uri = SsrfSafeHttpClient.validateUri(endpoint);
        if (!"http".equals(uri.getScheme()) || uri.getPort() == -1) {
            throw new IllegalArgumentException("Local Ollama requires pinned http://<ip>:<port> endpoint");
        }
        try {
            InetAddress addr = InetAddress.getByName(uri.getHost());
            if (!(addr.isLoopbackAddress() || addr.isSiteLocalAddress()) || addr.isLinkLocalAddress() || addr.isMulticastAddress()) {
                throw new IllegalArgumentException("Local Ollama requires a private unicast IP");
            }
        } catch (Exception ex) {
            throw new IllegalArgumentException("Invalid Ollama host");
        }
    }

    private ModelPolicyView loadOrDefault(UUID projectId) {
        return jdbc.query(
                        """
                        SELECT project_id, provider, model, endpoint, hosted_egress_approved,
                               permitted_classes::text, qualification_fingerprint, qualified_at, updated_at
                        FROM model_policies WHERE project_id=?
                        """,
                        (rs, n) -> new ModelPolicyView(
                                rs.getObject("project_id", UUID.class),
                                rs.getString("provider"),
                                rs.getString("model"),
                                rs.getString("endpoint"),
                                rs.getBoolean("hosted_egress_approved"),
                                readClasses(rs.getString(6)),
                                rs.getString("qualification_fingerprint"),
                                rs.getTimestamp("qualified_at") == null ? null : rs.getTimestamp("qualified_at").toInstant(),
                                rs.getTimestamp("updated_at").toInstant()),
                        projectId)
                .stream()
                .findFirst()
                .orElse(new ModelPolicyView(projectId, "none", null, null, false, List.of("metadata"), null, null, Instant.now()));
    }

    private static List<String> readClasses(String raw) {
        return JSON.readValue(raw, new TypeReference<>() {});
    }
}
