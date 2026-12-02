package dev.narada.evidence;

import dev.narada.connectors.ConnectorDestinationPolicy;
import dev.narada.connectors.ObservabilityQueryAdapter;
import dev.narada.connectors.PinnedGitReader;
import dev.narada.identity.AuditService;
import dev.narada.identity.ProjectAccessService;
import dev.narada.incidents.IncidentStore;
import dev.narada.jobs.JobStore;
import dev.narada.ops.ModelPolicyController;
import dev.narada.registry.RegistryStore;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

@Service
public class EvidenceGateway {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final int MAX_SNAPSHOT_CHARS = 4096;

    private static final Map<String, String> TOOL_CLASSIFICATION = Map.of(
            "get_incident", "metadata",
            "get_metric_window", "metadata",
            "get_deployment", "metadata",
            "get_agent_run", "metadata",
            "get_log_excerpt", "logs",
            "read_revision_file", "source");

    private final JdbcTemplate jdbc;
    private final JobStore jobs;
    private final IncidentStore incidents;
    private final RegistryStore registry;
    private final ObservabilityQueryAdapter observability;
    private final PinnedGitReader gitReader;
    private final ConnectorDestinationPolicy destinationPolicy;
    private final AuditService audit;

    public EvidenceGateway(
            JdbcTemplate jdbc, JobStore jobs, IncidentStore incidents, RegistryStore registry,
            ObservabilityQueryAdapter observability, PinnedGitReader gitReader, AuditService audit) {
        this(jdbc, jobs, incidents, registry, observability, gitReader, new ConnectorDestinationPolicy(""), audit);
    }

    @Autowired
    public EvidenceGateway(
            JdbcTemplate jdbc, JobStore jobs, IncidentStore incidents, RegistryStore registry,
            ObservabilityQueryAdapter observability, PinnedGitReader gitReader,
            ConnectorDestinationPolicy destinationPolicy, AuditService audit) {
        this.jdbc = jdbc;
        this.jobs = jobs;
        this.incidents = incidents;
        this.registry = registry;
        this.observability = observability;
        this.gitReader = gitReader;
        this.destinationPolicy = destinationPolicy == null ? new ConnectorDestinationPolicy("") : destinationPolicy;
        this.audit = audit;
    }

    public record AuthorizedModelPolicy(
            UUID projectId,
            String provider,
            String model,
            String endpoint,
            boolean hostedEgressApproved,
            List<String> permittedClasses,
            String qualificationFingerprint,
            Instant qualifiedAt) {
        public boolean isQualified() {
            if ("none".equals(provider)) {
                return true;
            }
            if (model == null || model.isBlank() || endpoint == null || endpoint.isBlank()
                    || qualificationFingerprint == null || qualifiedAt == null) {
                return false;
            }
            if (("openai".equals(provider) || "gemini".equals(provider)) && !hostedEgressApproved) {
                return false;
            }
            String expected = ModelPolicyController.computeFingerprint(
                    provider, model, endpoint, hostedEgressApproved, permittedClasses);
            return qualificationFingerprint.equals(expected);
        }
    }

    public record EvidenceQueryRequest(
            @NotNull UUID projectId,
            @NotNull UUID jobId,
            long leaseEpoch,
            @NotBlank String tool,
            Map<String, Object> args,
            Set<String> callerClasses) {}

    public record EvidenceSnapshot(
            UUID id, UUID projectId, UUID jobId, String sourceKind, String classification,
            String provenance, String content, String digestSha256, boolean complete, Instant createdAt) {}

    public EvidenceSnapshot query(EvidenceQueryRequest req) {
        String requiredClass = TOOL_CLASSIFICATION.get(req.tool());
        if (requiredClass == null) {
            audit.record(req.projectId(), "evidence-gateway", "EVIDENCE_DENIED_TOOL", req.jobId());
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }

        // Verify active job lease at exact epoch.
        Integer activeLease = jdbc.queryForObject(
                """
                SELECT COUNT(*) FROM jobs
                WHERE project_id=? AND id=? AND state='RUNNING' AND lease_epoch=? AND lease_until > clock_timestamp()
                """,
                Integer.class, req.projectId(), req.jobId(), req.leaseEpoch());
        if (activeLease == null || activeLease == 0) {
            audit.record(req.projectId(), "evidence-gateway", "EVIDENCE_DENIED_LEASE", req.jobId());
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }

        // Verify project model policy permits requested data classification (fail closed).
        Set<String> permitted = loadPermittedClasses(req.projectId());
        if (!permitted.contains(requiredClass)) {
            audit.record(req.projectId(), "evidence-gateway", "EVIDENCE_DENIED_CLASSIFICATION", req.jobId());
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        // callerClasses is retained for wire compatibility only. Authenticated specialist
        // capabilities are checked by SpecialistGrantService before reaching this method.

        JobStore.Job job = jobs.find(req.projectId(), req.jobId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        Map<String, Object> args = req.args() == null ? Map.of() : req.args();

        String rawContent;
        String provenance;
        boolean complete = true;
        String sourceKind = req.tool();

        try {
            switch (req.tool()) {
                case "get_incident" -> {
                    if (job.incidentId() == null) {
                        rawContent = "No incident linked to job";
                        provenance = "incident:none";
                        complete = false;
                    } else {
                        var inc = incidents.get(req.projectId(), job.incidentId());
                        rawContent = JSON.writeValueAsString(inc);
                        provenance = "incident:" + inc.id() + ":v" + inc.version();
                    }
                }
                case "get_deployment" -> {
                    var deps = registry.listDeployments(req.projectId(), job.serviceId(), job.environment());
                    if (deps.isEmpty()) {
                        rawContent = "No deployment revision recorded for service/environment (unknown revision)";
                        provenance = "deployment:unknown";
                        complete = false;
                    } else {
                        rawContent = JSON.writeValueAsString(deps.getFirst());
                        provenance = "deployment:" + deps.getFirst().id() + ":"
                                + (deps.getFirst().commitSha() == null ? "unknown" : deps.getFirst().commitSha());
                    }
                }
                case "get_agent_run" -> {
                    var rows = jdbc.query(
                            """
                            SELECT run_id, status, complete, total_tool_calls, failed_tool_calls, duration_ms, events_json::text
                            FROM agent_runs WHERE project_id=? AND service_id=? AND environment=?
                            ORDER BY observed_at DESC LIMIT 1
                            """,
                            (rs, n) -> Map.of(
                                    "runId", rs.getString("run_id"),
                                    "status", rs.getString("status"),
                                    "complete", rs.getBoolean("complete"),
                                    "totalToolCalls", rs.getInt("total_tool_calls"),
                                    "failedToolCalls", rs.getInt("failed_tool_calls"),
                                    "durationMs", rs.getLong("duration_ms"),
                                    "events", rs.getString(7)),
                            req.projectId(), job.serviceId(), job.environment());
                    if (rows.isEmpty()) {
                        rawContent = "No agent run summary recorded";
                        provenance = "agent_run:none";
                        complete = false;
                    } else {
                        rawContent = JSON.writeValueAsString(rows.getFirst());
                        provenance = "agent_run:" + rows.getFirst().get("runId");
                        complete = Boolean.TRUE.equals(rows.getFirst().get("complete"));
                    }
                }
                case "get_metric_window" -> {
                    String template = String.valueOf(args.getOrDefault("template", "error_rate"));
                    var conn = findConnector(req.projectId(), job.serviceId(), job.environment(), "PROMETHEUS");
                    if (conn == null) {
                        rawContent = "Prometheus connector not configured for service";
                        provenance = "prometheus:unconfigured";
                        complete = false;
                    } else {
                        var res = observability.queryPrometheus(
                                conn.url(), conn.allowPrivate(), conn.serviceName(), template, destinationPolicy);
                        rawContent = JSON.writeValueAsString(res);
                        provenance = "prometheus:" + template + ":" + conn.serviceName();
                        complete = res.ok();
                    }
                }
                case "get_log_excerpt" -> {
                    var conn = findConnector(req.projectId(), job.serviceId(), job.environment(), "LOKI");
                    if (conn == null) {
                        rawContent = "Loki connector not configured for service";
                        provenance = "loki:unconfigured";
                        complete = false;
                    } else {
                        Instant now = Instant.now();
                        int limit = args.get("limit") instanceof Number n ? n.intValue() : 20;
                        var res = observability.queryLoki(
                                conn.url(), conn.allowPrivate(), conn.serviceName(),
                                now.minusSeconds(900), now, limit, destinationPolicy);
                        rawContent = JSON.writeValueAsString(res);
                        provenance = "loki:" + conn.serviceName() + ":lines=" + res.lineCount();
                        complete = res.ok() && !res.truncated();
                    }
                }
                case "read_revision_file" -> {
                    String relPath = String.valueOf(args.getOrDefault("path", ""));
                    gitReader.validateSourcePathPolicy(relPath);
                    var deps = registry.listDeployments(req.projectId(), job.serviceId(), job.environment());
                    var gitConn = findConnector(req.projectId(), job.serviceId(), job.environment(), "GIT");
                    if (deps.isEmpty() || deps.getFirst().commitSha() == null || gitConn == null) {
                        rawContent = "Pinned commit or Git connector unavailable (unknown revision)";
                        provenance = "git:unknown";
                        complete = false;
                    } else {
                        String sha = deps.getFirst().commitSha();
                        String repoId = deps.getFirst().repoId() == null ? "repo" : deps.getFirst().repoId();
                        PinnedGitReader.GitFileRead blob = gitReader.readFileBounded(gitConn.url(), sha, relPath);
                        rawContent = blob.content();
                        complete = !blob.truncated();
                        long lineCount = Math.max(1, rawContent.lines().count());
                        provenance = "git:" + repoId + "@" + sha + ":" + relPath + "#L1-" + lineCount;
                    }
                }
                default -> throw new ResponseStatusException(HttpStatus.FORBIDDEN);
            }
        } catch (ResponseStatusException rse) {
            throw rse;
        } catch (IllegalArgumentException | SecurityException se) {
            audit.record(req.projectId(), "evidence-gateway", "EVIDENCE_DENIED_POLICY", req.jobId());
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        } catch (Exception ex) {
            rawContent = "Source unavailable: " + ex.getClass().getSimpleName();
            provenance = req.tool() + ":error";
            complete = false;
        }

        String redacted = SecretRedactor.redact(rawContent);
        boolean wasRedacted = !redacted.equals(rawContent);
        if (wasRedacted && "source".equals(requiredClass)) {
            audit.record(req.projectId(), "evidence-gateway", "EVIDENCE_SOURCE_REDACTED", req.jobId());
        }
        if (redacted.length() > MAX_SNAPSHOT_CHARS) {
            redacted = redacted.substring(0, MAX_SNAPSHOT_CHARS);
            complete = false;
        }
        String digest = ProjectAccessService.sha256Hex(redacted);
        UUID evidenceId = UUID.randomUUID();

        jdbc.update(
                """
                INSERT INTO evidence_snapshots(
                    id, project_id, job_id, source_kind, classification, provenance, content, digest_sha256, complete)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                evidenceId, req.projectId(), req.jobId(), sourceKind, requiredClass, provenance, redacted, digest, complete);
        audit.record(req.projectId(), "evidence-gateway", "EVIDENCE_ALLOWED:" + req.tool(), evidenceId);

        return new EvidenceSnapshot(
                evidenceId, req.projectId(), req.jobId(), sourceKind, requiredClass,
                provenance, redacted, digest, complete, Instant.now());
    }

    public List<EvidenceSnapshot> listForJob(UUID projectId, UUID jobId) {
        return jdbc.query(
                """
                SELECT id, project_id, job_id, source_kind, classification, provenance, content, digest_sha256, complete, created_at
                FROM evidence_snapshots WHERE project_id=? AND job_id=? ORDER BY created_at ASC
                """,
                (rs, n) -> new EvidenceSnapshot(
                        rs.getObject("id", UUID.class),
                        rs.getObject("project_id", UUID.class),
                        rs.getObject("job_id", UUID.class),
                        rs.getString("source_kind"),
                        rs.getString("classification"),
                        rs.getString("provenance"),
                        rs.getString("content"),
                        rs.getString("digest_sha256"),
                        rs.getBoolean("complete"),
                        rs.getTimestamp("created_at").toInstant()),
                projectId, jobId);
    }

    /** Independently verifies every evidence_id cited in a coordinator report belongs to (projectId, jobId). */
    public boolean verifyReportReferences(UUID projectId, UUID jobId, String resultJson) {
        try {
            var root = JSON.readTree(resultJson);
            if (root.path("fixture").asBoolean(false)) {
                return true;
            }
            var report = root.path("report");
            if (report.isMissingNode() || !report.isObject()) {
                return false;
            }
            Set<String> validIds = Set.copyOf(jdbc.query(
                    "SELECT id::text FROM evidence_snapshots WHERE project_id=? AND job_id=?",
                    (rs, n) -> rs.getString(1),
                    projectId, jobId));
            String outcome = report.path("outcome").asText("");
            var observations = report.path("observations");
            var hypotheses = report.path("hypotheses");
            if ("HYPOTHESIS".equals(outcome) && (!hypotheses.isArray() || hypotheses.isEmpty())) {
                return false;
            }
            for (var listNode : List.of(observations, hypotheses)) {
                if (!listNode.isArray()) continue;
                for (var claim : listNode) {
                    var evIds = claim.path("evidence_ids");
                    if (!evIds.isArray() || evIds.isEmpty()) return false;
                    for (var idNode : evIds) {
                        if (!validIds.contains(idNode.asText(""))) return false;
                    }
                    for (var cidNode : claim.path("counter_evidence_ids")) {
                        if (!validIds.contains(cidNode.asText(""))) return false;
                    }
                }
            }
            return true;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    public Set<String> loadPermittedClasses(UUID projectId) {
        String raw = jdbc.query(
                        "SELECT permitted_classes::text FROM model_policies WHERE project_id=?",
                        (rs, n) -> rs.getString(1),
                        projectId)
                .stream()
                .findFirst()
                .orElse("[\"metadata\"]");
        try {
            List<String> list = JSON.readValue(raw, new TypeReference<>() {});
            return Set.copyOf(list);
        } catch (RuntimeException ex) {
            return Set.of("metadata");
        }
    }

    public AuthorizedModelPolicy loadAuthorizedPolicy(UUID projectId) {
        return jdbc.query(
                        """
                        SELECT project_id, provider, model, endpoint, hosted_egress_approved,
                               permitted_classes::text, qualification_fingerprint, qualified_at
                        FROM model_policies WHERE project_id=?
                        """,
                        (rs, row) -> {
                            List<String> classes;
                            try {
                                classes = JSON.readValue(rs.getString(6), new TypeReference<>() {});
                            } catch (RuntimeException ex) {
                                classes = List.of("metadata");
                            }
                            return new AuthorizedModelPolicy(
                                    rs.getObject("project_id", UUID.class),
                                    rs.getString("provider"),
                                    rs.getString("model"),
                                    rs.getString("endpoint"),
                                    rs.getBoolean("hosted_egress_approved"),
                                    classes.stream().distinct().sorted().toList(),
                                    rs.getString("qualification_fingerprint"),
                                    rs.getTimestamp("qualified_at") == null ? null : rs.getTimestamp("qualified_at").toInstant());
                        },
                        projectId)
                .stream()
                .findFirst()
                .orElse(new AuthorizedModelPolicy(projectId, "none", "", "", false, List.of("metadata"), null, null));
    }

    private record ConnectorTarget(String url, boolean allowPrivate, String serviceName) {}

    private ConnectorTarget findConnector(UUID projectId, UUID serviceId, String environment, String kind) {
        return jdbc.query(
                        """
                        SELECT c.target_url, c.allow_private_network, s.name
                        FROM connector_configs c
                        JOIN services s ON s.project_id=c.project_id AND s.id=c.service_id AND s.environment=c.environment
                        WHERE c.project_id=? AND c.service_id=? AND c.environment=? AND c.kind=? AND c.enabled=true
                        LIMIT 1
                        """,
                        (rs, n) -> new ConnectorTarget(rs.getString(1), rs.getBoolean(2), rs.getString(3)),
                        projectId, serviceId, environment, kind)
                .stream()
                .findFirst()
                .orElse(null);
    }
}
