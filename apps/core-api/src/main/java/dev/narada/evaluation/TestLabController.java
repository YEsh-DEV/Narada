package dev.narada.evaluation;

import dev.narada.identity.AuditService;
import dev.narada.identity.ProjectAccessService;
import dev.narada.identity.ProjectRole;
import dev.narada.incidents.IncidentStore;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.security.Principal;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

@RestController
public class TestLabController {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private final JdbcTemplate jdbc;
    private final AssertionEngine engine;
    private final CapsuleService capsules;
    private final IncidentStore incidents;
    private final ProjectAccessService access;
    private final AuditService audit;

    public TestLabController(
            JdbcTemplate jdbc, AssertionEngine engine, CapsuleService capsules,
            IncidentStore incidents, ProjectAccessService access, AuditService audit) {
        this.jdbc = jdbc;
        this.engine = engine;
        this.capsules = capsules;
        this.incidents = incidents;
        this.access = access;
        this.audit = audit;
    }

    public record CreateTestSpecRequest(
            UUID incidentId,
            @NotBlank @Size(max = 200) String title,
            @NotEmpty @Size(max = 20) List<AssertionEngine.AssertionSpec> assertions) {}

    public record RunTestRequest(
            @NotBlank @Size(max = 120) String fixtureName,
            @NotNull Map<String, Object> fixture) {}

    public record TestSpecView(
            UUID id, UUID projectId, UUID incidentId, String title,
            List<AssertionEngine.AssertionSpec> assertions, String approvedBy, Instant approvedAt, Instant createdAt) {}

    public record TestRunView(
            UUID id, UUID projectId, UUID specId, String fixtureName,
            AssertionEngine.EvaluationReport report, Instant executedAt) {}

    @GetMapping("/api/v1/projects/{projectId}/tests")
    List<TestSpecView> listSpecs(@PathVariable UUID projectId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return jdbc.query(
                "SELECT id, project_id, incident_id, title, spec_json::text, approved_by, approved_at, created_at FROM test_specs WHERE project_id=? ORDER BY created_at DESC",
                (rs, n) -> new TestSpecView(
                        rs.getObject("id", UUID.class),
                        rs.getObject("project_id", UUID.class),
                        rs.getObject("incident_id", UUID.class),
                        rs.getString("title"),
                        readAssertions(rs.getString(5)),
                        rs.getString("approved_by"),
                        rs.getTimestamp("approved_at") == null ? null : rs.getTimestamp("approved_at").toInstant(),
                        rs.getTimestamp("created_at").toInstant()),
                projectId);
    }

    @PostMapping("/api/v1/projects/{projectId}/tests")
    @ResponseStatus(HttpStatus.CREATED)
    TestSpecView createSpec(
            @PathVariable UUID projectId,
            @Valid @RequestBody CreateTestSpecRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        if (req.incidentId() != null) {
            incidents.get(projectId, req.incidentId());
        }
        UUID id = UUID.randomUUID();
        String specJson = JSON.writeValueAsString(req.assertions());
        jdbc.update(
                "INSERT INTO test_specs(id, project_id, incident_id, title, spec_json) VALUES (?, ?, ?, ?, ?::jsonb)",
                id, projectId, req.incidentId(), req.title().trim(), specJson);
        audit.record(projectId, principal.getName(), "TEST_SPEC_CREATED", id);
        return new TestSpecView(id, projectId, req.incidentId(), req.title().trim(), req.assertions(), null, null, Instant.now());
    }

    @PostMapping("/api/v1/projects/{projectId}/tests/{specId}/approve")
    TestSpecView approveSpec(@PathVariable UUID projectId, @PathVariable UUID specId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        int updated = jdbc.update(
                "UPDATE test_specs SET approved_by=?, approved_at=clock_timestamp() WHERE project_id=? AND id=?",
                principal.getName(), projectId, specId);
        if (updated == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        audit.record(projectId, principal.getName(), "TEST_SPEC_APPROVED", specId);
        return listSpecs(projectId, principal).stream().filter(s -> s.id().equals(specId)).findFirst().orElseThrow();
    }

    @PostMapping("/api/v1/projects/{projectId}/tests/{specId}/runs")
    @ResponseStatus(HttpStatus.CREATED)
    TestRunView runSpec(
            @PathVariable UUID projectId,
            @PathVariable UUID specId,
            @Valid @RequestBody RunTestRequest req,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        TestSpecView spec = jdbc.query(
                        "SELECT id, project_id, incident_id, title, spec_json::text, approved_by, approved_at, created_at FROM test_specs WHERE project_id=? AND id=?",
                        (rs, n) -> new TestSpecView(
                                rs.getObject("id", UUID.class), rs.getObject("project_id", UUID.class),
                                rs.getObject("incident_id", UUID.class), rs.getString("title"),
                                readAssertions(rs.getString(5)), rs.getString("approved_by"),
                                rs.getTimestamp("approved_at") == null ? null : rs.getTimestamp("approved_at").toInstant(),
                                rs.getTimestamp("created_at").toInstant()),
                        projectId, specId)
                .stream()
                .findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        if (spec.approvedAt() == null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Test specification must be approved before execution");
        }

        AssertionEngine.EvaluationReport report = engine.evaluate(spec.assertions(), req.fixture());
        UUID runId = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO test_runs(id, project_id, spec_id, fixture_name, overall_result, results_json) VALUES (?, ?, ?, ?, ?, ?::jsonb)",
                runId, projectId, specId, req.fixtureName().trim(), report.overall().name(), JSON.writeValueAsString(report));
        audit.record(projectId, principal.getName(), "TEST_RUN_" + report.overall().name(), runId);
        return new TestRunView(runId, projectId, specId, req.fixtureName().trim(), report, Instant.now());
    }

    @GetMapping("/api/v1/projects/{projectId}/tests/{specId}/runs")
    List<TestRunView> listRuns(@PathVariable UUID projectId, @PathVariable UUID specId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return jdbc.query(
                "SELECT id, project_id, spec_id, fixture_name, results_json::text, executed_at FROM test_runs WHERE project_id=? AND spec_id=? ORDER BY executed_at DESC LIMIT 20",
                (rs, n) -> new TestRunView(
                        rs.getObject("id", UUID.class),
                        rs.getObject("project_id", UUID.class),
                        rs.getObject("spec_id", UUID.class),
                        rs.getString("fixture_name"),
                        JSON.readValue(rs.getString(5), AssertionEngine.EvaluationReport.class),
                        rs.getTimestamp("executed_at").toInstant()),
                projectId, specId);
    }

    @GetMapping("/api/v1/projects/{projectId}/capsules")
    List<CapsuleService.CapsuleRecord> listCapsules(@PathVariable UUID projectId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.VIEWER);
        return capsules.list(projectId);
    }

    @PostMapping("/api/v1/projects/{projectId}/incidents/{incidentId}/capsules")
    @ResponseStatus(HttpStatus.CREATED)
    CapsuleService.CapsuleRecord exportCapsule(
            @PathVariable UUID projectId, @PathVariable UUID incidentId, Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        return capsules.exportCapsule(projectId, incidentId, principal.getName());
    }

    @PostMapping("/api/v1/projects/{projectId}/incidents/{incidentId}/capsules/import")
    @ResponseStatus(HttpStatus.CREATED)
    Map<String, Object> importCapsule(
            @PathVariable UUID projectId,
            @PathVariable UUID incidentId,
            @RequestBody byte[] rawBody,
            Principal principal) {
        access.requireAccess(principal.getName(), projectId, ProjectRole.EDITOR);
        return capsules.validateAndImport(projectId, incidentId, rawBody, principal.getName());
    }

    private static List<AssertionEngine.AssertionSpec> readAssertions(String raw) {
        return JSON.readValue(raw, new TypeReference<>() {});
    }
}
