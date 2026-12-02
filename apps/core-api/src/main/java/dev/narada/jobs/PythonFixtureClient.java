package dev.narada.jobs;

import dev.narada.evidence.EvidenceGateway;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Calls either the Python G0 fixture or the live Python coordinator over authenticated internal HTTP. */
public final class PythonFixtureClient implements InvestigationClient {
    private static final Set<String> FAILURE_AI_STATUSES = Set.of(
            "MODEL_TIMEOUT",
            "RATE_LIMITED",
            "QUOTA_EXHAUSTED",
            "INVALID_CREDENTIALS",
            "UNSUPPORTED_MODEL",
            "MODEL_UNAVAILABLE",
            "INVALID_MODEL_RESPONSE");

    private final URI endpoint;
    private final String secret;
    private final EvidenceGateway gateway;
    private final HttpClient http;
    private final JsonMapper json = JsonMapper.builder().build();

    public PythonFixtureClient(URI endpoint, String secret) {
        this(endpoint, secret, null);
    }

    public PythonFixtureClient(URI endpoint, String secret, EvidenceGateway gateway) {
        if (secret == null || secret.length() < 32 || secret.length() > 512) {
            throw new IllegalArgumentException("Internal credential must be 32..512 characters");
        }
        if (endpoint.getUserInfo() != null || endpoint.getFragment() != null || endpoint.getQuery() != null
                || !("http".equals(endpoint.getScheme()) || "https".equals(endpoint.getScheme()))) {
            throw new IllegalArgumentException("Invalid internal endpoint");
        }
        this.endpoint = endpoint;
        this.secret = secret;
        this.gateway = gateway;
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(3))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @Override
    public Outcome execute(JobStore.Lease lease, JobStore.Job job) throws IOException, InterruptedException {
        boolean coordinatorMode = endpoint.getPath() != null && endpoint.getPath().contains("/coordinator/");
        EvidenceGateway.AuthorizedModelPolicy policy = null;
        String policyFingerprint = null;

        Map<String, Object> bodyMap = new java.util.LinkedHashMap<>();
        bodyMap.put("schema_version", 1);
        bodyMap.put("job_id", lease.jobId().toString());
        bodyMap.put("project_id", lease.projectId().toString());
        bodyMap.put("service_id", job.serviceId().toString());
        bodyMap.put("lease_epoch", lease.epoch());
        if (job.incidentId() != null) {
            bodyMap.put("incident_id", job.incidentId().toString());
        }
        if (coordinatorMode) {
            bodyMap.put("environment", job.environment());
            policy = gateway == null
                    ? new EvidenceGateway.AuthorizedModelPolicy(
                            lease.projectId(), "none", "", "", false, List.of("metadata"), null, null)
                    : gateway.loadAuthorizedPolicy(lease.projectId());
            List<String> classes = policy.permittedClasses() == null
                    ? List.of("metadata")
                    : policy.permittedClasses().stream().distinct().sorted().toList();
            bodyMap.put("permitted_classes", classes);

            if ("none".equals(policy.provider())) {
                bodyMap.put("mode", "deterministic");
                policyFingerprint = "none";
            } else {
                if (!policy.isQualified()) {
                    String failureJson = json.writeValueAsString(Map.of(
                            "schema_version", 1,
                            "job_id", lease.jobId().toString(),
                            "project_id", lease.projectId().toString(),
                            "lease_epoch", lease.epoch(),
                            "ai_status", "MODEL_UNAVAILABLE",
                            "is_ai_investigation", false,
                            "reference_verified", false,
                            "report", Map.of(
                                    "schema_version", 1,
                                    "outcome", "INCONCLUSIVE",
                                    "observations", List.of(),
                                    "hypotheses", List.of(),
                                    "unknowns", List.of("Project model policy is unqualified or unapproved")),
                            "evidence_ids", List.of()));
                    return new Outcome("FAILED", "INCONCLUSIVE", failureJson, false, List.of(), false, null);
                }
                policyFingerprint = policy.qualificationFingerprint();
                bodyMap.put("mode", classes.contains("source") ? "multi_agent" : "single_agent");
                Map<String, Object> policyDto = new java.util.LinkedHashMap<>();
                policyDto.put("provider", policy.provider());
                policyDto.put("model", policy.model());
                policyDto.put("endpoint", policy.endpoint());
                policyDto.put("hosted_egress_approved", policy.hostedEgressApproved());
                policyDto.put("permitted_classes", classes);
                policyDto.put("qualification_fingerprint", policy.qualificationFingerprint());
                bodyMap.put("provider_policy", policyDto);
            }
            if (classes.contains("source")) {
                bodyMap.put("revision_file_path", "config.yaml");
            }
        }
        String body = json.writeValueAsString(bodyMap);

        HttpRequest request = HttpRequest.newBuilder(endpoint)
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + secret)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();

        HttpResponse<byte[]> response = http.send(request, ignored -> new BoundedBodySubscriber(32_768));
        if (response.statusCode() != 200) {
            boolean retryable = response.statusCode() >= 500 || response.statusCode() == 429;
            String errJson = buildErrorResultJson(lease, response.statusCode() == 429 ? "RATE_LIMITED" : "MODEL_UNAVAILABLE",
                    "Intelligence returned HTTP " + response.statusCode());
            throw new ExecutionFailure(retryable, errJson);
        }

        JsonNode result;
        try {
            result = json.readTree(response.body());
        } catch (RuntimeException invalid) {
            throw new ExecutionFailure(false, buildErrorResultJson(lease, "INVALID_MODEL_RESPONSE", "Malformed coordinator JSON"));
        }
        if (result == null || result.path("schema_version").asInt() != 1
                || !lease.jobId().toString().equals(result.path("job_id").asText())
                || !lease.projectId().toString().equals(result.path("project_id").asText())
                || result.path("lease_epoch").asLong() != lease.epoch()) {
            throw new ExecutionFailure(false, buildErrorResultJson(lease, "INVALID_MODEL_RESPONSE", "Mismatched coordinator envelope"));
        }

        String rawJson = new String(response.body(), StandardCharsets.UTF_8);
        if (result.path("fixture").asBoolean(false)) {
            if (!"G0_DETERMINISTIC_STUB_NOT_AI_INVESTIGATION".equals(result.path("fixture_label").asText())
                    || !"FIXTURE_COMPLETED".equals(result.path("status").asText())
                    || result.path("result").path("is_ai_investigation").asBoolean(true)
                    || !"INCONCLUSIVE_FIXTURE".equals(result.path("result").path("outcome").asText())) {
                throw new ExecutionFailure(false);
            }
            return new Outcome("INCONCLUSIVE", "FIXTURE", rawJson, true, List.of());
        }

        boolean streamedLive = result.path("streamed_live").asBoolean(false);
        List<ProgressStep> steps = new java.util.ArrayList<>();
        for (JsonNode step : result.path("progress_events")) {
            steps.add(new ProgressStep(step.path("event_type").asText("STEP_STARTED"), step.path("payload").toString()));
        }

        String aiStatus = result.path("ai_status").asText("COMPLETED");
        if ("CANCELLED".equals(aiStatus)) {
            return new Outcome("CANCELLED", "INCONCLUSIVE", rawJson, false, steps, streamedLive, policyFingerprint);
        }
        if (FAILURE_AI_STATUSES.contains(aiStatus)) {
            if ("RATE_LIMITED".equals(aiStatus) && job.attempt() < 3) {
                throw new ExecutionFailure(true, rawJson);
            }
            return new Outcome("FAILED", "INCONCLUSIVE", rawJson, false, steps, streamedLive, policyFingerprint);
        }

        // Java verifies evidence references independently rather than trusting Python's boolean.
        boolean verified = gateway != null && gateway.verifyReportReferences(lease.projectId(), lease.jobId(), rawJson);
        String reportOutcome = result.path("report").path("outcome").asText("INCONCLUSIVE");
        if (!verified && "HYPOTHESIS".equals(reportOutcome)) {
            reportOutcome = "INCONCLUSIVE";
        }
        if ("DETERMINISTIC_FIXTURE".equals(aiStatus)) {
            String finalJobState = ("HYPOTHESIS".equals(reportOutcome) && verified) ? "SUCCEEDED" : "INCONCLUSIVE";
            String persistedOutcome = "HYPOTHESIS".equals(reportOutcome) ? "HYPOTHESIS" : "INCONCLUSIVE";
            return new Outcome(finalJobState, persistedOutcome, rawJson, verified, steps, streamedLive, policyFingerprint);
        }
        String finalJobState = ("HYPOTHESIS".equals(reportOutcome) && verified) ? "SUCCEEDED" : "INCONCLUSIVE";
        return new Outcome(finalJobState, reportOutcome, rawJson, verified, steps, streamedLive, policyFingerprint);
    }

    private String buildErrorResultJson(JobStore.Lease lease, String aiStatus, String message) {
        return json.writeValueAsString(Map.of(
                "schema_version", 1,
                "job_id", lease.jobId().toString(),
                "project_id", lease.projectId().toString(),
                "lease_epoch", lease.epoch(),
                "ai_status", aiStatus,
                "is_ai_investigation", false,
                "reference_verified", false,
                "error", message));
    }

    public static final class ExecutionFailure extends IOException {
        private final boolean retryable;
        private final String failureResultJson;

        public ExecutionFailure(boolean retryable) {
            this(retryable, null);
        }

        public ExecutionFailure(boolean retryable, String failureResultJson) {
            super("Intelligence execution failed");
            this.retryable = retryable;
            this.failureResultJson = failureResultJson;
        }

        public boolean retryable() { return retryable; }
        public String failureResultJson() { return failureResultJson; }
    }
}
