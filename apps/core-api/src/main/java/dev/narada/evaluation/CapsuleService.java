package dev.narada.evaluation;

import dev.narada.evidence.SecretRedactor;
import dev.narada.identity.AuditService;
import dev.narada.identity.ProjectAccessService;
import dev.narada.incidents.IncidentStore;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Builds and validates sanitized, digest-checked JSON incident capsules (V1-F16, no execution). */
@Service
public class CapsuleService {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final int MAX_CAPSULE_BYTES = 262_144;
    private static final int MAX_NESTING_DEPTH = 16;
    private static final Set<String> PROHIBITED_KEYS = Set.of("script", "command", "shell", "eval", "exec", "hook", "code");

    private final JdbcTemplate jdbc;
    private final IncidentStore incidents;
    private final AuditService audit;

    public CapsuleService(JdbcTemplate jdbc, IncidentStore incidents, AuditService audit) {
        this.jdbc = jdbc;
        this.incidents = incidents;
        this.audit = audit;
    }

    public record CapsuleRecord(UUID id, UUID projectId, UUID incidentId, String sha256Digest, Map<String, Object> document, Instant createdAt) {}

    public CapsuleRecord exportCapsule(UUID projectId, UUID incidentId, String actor) {
        IncidentStore.IncidentRecord inc = incidents.get(projectId, incidentId);
        List<Map<String, Object>> evidence = jdbc.query(
                """
                SELECT e.id, e.source_kind, e.classification, e.provenance, e.content, e.digest_sha256, e.complete
                FROM evidence_snapshots e
                JOIN jobs j ON j.project_id = e.project_id AND j.id = e.job_id
                WHERE e.project_id = ? AND j.incident_id = ?
                ORDER BY e.created_at ASC LIMIT 20
                """,
                (rs, n) -> {
                    var item = new TreeMap<String, Object>();
                    item.put("classification", rs.getString("classification"));
                    item.put("complete", rs.getBoolean("complete"));
                    item.put("content", SecretRedactor.redact(rs.getString("content")));
                    item.put("digestSha256", rs.getString("digest_sha256"));
                    item.put("id", rs.getObject("id", UUID.class).toString());
                    item.put("provenance", rs.getString("provenance"));
                    item.put("sourceKind", rs.getString("source_kind"));
                    return item;
                },
                projectId, incidentId);

        List<Map<String, Object>> specs = jdbc.query(
                "SELECT id, title, spec_json::text, approved_by FROM test_specs WHERE project_id=? AND incident_id=? ORDER BY created_at DESC LIMIT 5",
                (rs, n) -> {
                    var item = new TreeMap<String, Object>();
                    item.put("approvedBy", rs.getString("approved_by") == null ? "" : rs.getString("approved_by"));
                    item.put("id", rs.getObject("id", UUID.class).toString());
                    item.put("spec", rs.getString(3));
                    item.put("title", rs.getString("title"));
                    return item;
                },
                projectId, incidentId);

        var incidentMap = new TreeMap<String, Object>();
        incidentMap.put("environment", inc.environment());
        incidentMap.put("id", inc.id().toString());
        incidentMap.put("occurrenceCount", inc.occurrenceCount());
        incidentMap.put("serviceId", inc.serviceId().toString());
        incidentMap.put("severity", inc.severity());
        incidentMap.put("status", inc.status());
        incidentMap.put("title", SecretRedactor.redact(inc.title()));

        var payload = new TreeMap<String, Object>();
        payload.put("evidence", evidence);
        payload.put("exportedAt", Instant.now().toString());
        payload.put("incident", incidentMap);
        payload.put("schemaVersion", 1);
        payload.put("testSpecs", specs);

        String canonicalPayload = canonicalizeJson(JSON.valueToTree(payload));
        String digest = ProjectAccessService.sha256Hex(canonicalPayload);

        Map<String, Object> capsule = new LinkedHashMap<>();
        capsule.put("schemaVersion", 1);
        capsule.put("sha256Digest", digest);
        capsule.put("payload", payload);

        String capsuleJson = JSON.writeValueAsString(capsule);
        if (capsuleJson.getBytes(StandardCharsets.UTF_8).length > MAX_CAPSULE_BYTES) {
            throw new IllegalArgumentException("Capsule exceeds 256 KiB limit");
        }
        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO capsules(id, project_id, incident_id, sha256_digest, capsule_json, approved_by) VALUES (?, ?, ?, ?, ?::jsonb, ?)",
                id, projectId, incidentId, digest, capsuleJson, actor);
        audit.record(projectId, actor, "CAPSULE_EXPORTED", id);
        return new CapsuleRecord(id, projectId, incidentId, digest, capsule, Instant.now());
    }

    public Map<String, Object> validateAndImport(UUID projectId, UUID incidentId, byte[] rawCapsuleBytes, String actor) {
        if (rawCapsuleBytes == null || rawCapsuleBytes.length == 0 || rawCapsuleBytes.length > MAX_CAPSULE_BYTES) {
            throw new IllegalArgumentException("Capsule must be between 1 and 262144 bytes");
        }
        incidents.get(projectId, incidentId);
        JsonNode root;
        try {
            root = JSON.readTree(rawCapsuleBytes);
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException("Malformed capsule JSON");
        }
        if (!root.isObject() || root.path("schemaVersion").asInt() != 1
                || !root.has("payload") || !root.get("payload").isObject()) {
            throw new IllegalArgumentException("Unsupported or invalid capsule schemaVersion");
        }
        validateTree(root, 0);

        String suppliedDigest = root.path("sha256Digest").asText("");
        if (!suppliedDigest.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid SHA-256 digest format");
        }
        String computedDigest = ProjectAccessService.sha256Hex(canonicalizeJson(root.get("payload")));
        if (!suppliedDigest.equals(computedDigest)) {
            audit.record(projectId, actor, "CAPSULE_IMPORT_DIGEST_MISMATCH", incidentId);
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Digest mismatch");
        }

        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO capsules(id, project_id, incident_id, sha256_digest, capsule_json, approved_by) VALUES (?, ?, ?, ?, ?::jsonb, ?)",
                id, projectId, incidentId, computedDigest, new String(rawCapsuleBytes, StandardCharsets.UTF_8), actor);
        audit.record(projectId, actor, "CAPSULE_IMPORTED", id);
        return Map.of("id", id, "digestVerified", true, "sha256Digest", computedDigest, "executed", false);
    }

    public List<CapsuleRecord> list(UUID projectId) {
        return jdbc.query(
                "SELECT id, project_id, incident_id, sha256_digest, capsule_json::text, created_at FROM capsules WHERE project_id=? ORDER BY created_at DESC LIMIT 20",
                (rs, n) -> new CapsuleRecord(
                        rs.getObject("id", UUID.class),
                        rs.getObject("project_id", UUID.class),
                        rs.getObject("incident_id", UUID.class),
                        rs.getString("sha256_digest"),
                        readMap(rs.getString(5)),
                        rs.getTimestamp("created_at").toInstant()),
                projectId);
    }

    public static void validateTree(JsonNode node, int depth) {
        if (depth > MAX_NESTING_DEPTH) {
            throw new IllegalArgumentException("Capsule exceeds maximum nesting depth of " + MAX_NESTING_DEPTH);
        }
        if (node.isObject()) {
            for (String key : node.propertyNames()) {
                if (PROHIBITED_KEYS.contains(key.toLowerCase())) {
                    throw new IllegalArgumentException("Prohibited executable field in capsule: " + key);
                }
                validateTree(node.get(key), depth + 1);
            }
        } else if (node.isArray()) {
            for (JsonNode child : node) {
                validateTree(child, depth + 1);
            }
        }
    }

    /** Produces recursive key-sorted compact JSON matching Python json.dumps(..., sort_keys=True, separators=(",",":")). */
    public static String canonicalizeJson(JsonNode node) {
        return JSON.writeValueAsString(toSortedValue(node));
    }

    private static Object toSortedValue(JsonNode node) {
        if (node.isObject()) {
            var sorted = new TreeMap<String, Object>();
            for (String name : node.propertyNames()) {
                sorted.put(name, toSortedValue(node.get(name)));
            }
            return sorted;
        }
        if (node.isArray()) {
            var list = new ArrayList<Object>(node.size());
            for (JsonNode child : node) {
                list.add(toSortedValue(child));
            }
            return list;
        }
        if (node.isNull()) return null;
        if (node.isBoolean()) return node.asBoolean();
        if (node.isIntegralNumber()) return node.longValue();
        if (node.isFloatingPointNumber()) return node.doubleValue();
        return node.asText();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> readMap(String raw) {
        return JSON.readValue(raw, Map.class);
    }
}
