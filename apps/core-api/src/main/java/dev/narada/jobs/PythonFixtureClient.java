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
            Set<String> classes = gateway == null
                    ? Set.of("metadata")
                    : gateway.loadPermittedClasses(lease.projectId());
            bodyMap.put("permitted_classes", classes.stream().sorted().toList());
            bodyMap.put("mode", classes.contains("source") ? "multi_agent" : "single_agent");
            if (classes.contains("source")) {
                bodyMap.put("revision_file_path", "config.yaml");
            }
        }
        String body = json.writeValueAsString(bodyMap);

        HttpRequest request = HttpRequest.newBuilder(endpoint)
                .timeout(Duration.ofSeconds(25))
                .header("Authorization", "Bearer " + secret)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();

        HttpResponse<byte[]> response = http.send(request, ignored -> new BoundedBodySubscriber(32_768));
        if (response.statusCode() != 200) {
            throw new ExecutionFailure(response.statusCode() >= 500 || response.statusCode() == 429);
        }

        JsonNode result;
        try {
            result = json.readTree(response.body());
        } catch (RuntimeException invalid) {
            throw new ExecutionFailure(false);
        }
        if (result == null || result.path("schema_version").asInt() != 1
                || !lease.jobId().toString().equals(result.path("job_id").asText())
                || !lease.projectId().toString().equals(result.path("project_id").asText())
                || result.path("lease_epoch").asLong() != lease.epoch()) {
            throw new ExecutionFailure(false);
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

        // Java verifies evidence references independently rather than trusting Python's boolean.
        boolean verified = gateway != null && gateway.verifyReportReferences(lease.projectId(), lease.jobId(), rawJson);
        String reportOutcome = result.path("report").path("outcome").asText("INCONCLUSIVE");
        if (!verified && "HYPOTHESIS".equals(reportOutcome)) {
            reportOutcome = "INCONCLUSIVE";
        }
        String finalJobState = ("HYPOTHESIS".equals(reportOutcome) && verified) ? "SUCCEEDED" : "INCONCLUSIVE";
        List<ProgressStep> steps = new java.util.ArrayList<>();
        for (JsonNode step : result.path("progress_events")) {
            steps.add(new ProgressStep(step.path("event_type").asText("STEP"), step.path("payload").toString()));
        }
        return new Outcome(finalJobState, reportOutcome, rawJson, verified, steps);
    }

    public static final class ExecutionFailure extends IOException {
        private final boolean retryable;
        public ExecutionFailure(boolean retryable) {
            super("Intelligence execution failed");
            this.retryable = retryable;
        }
        public boolean retryable() { return retryable; }
    }
}
