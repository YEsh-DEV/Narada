package dev.narada.identity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class ProjectAccessService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final JdbcTemplate jdbc;
    private final AuditService audit;

    public ProjectAccessService(JdbcTemplate jdbc, AuditService audit) {
        this.jdbc = jdbc;
        this.audit = audit;
    }

    public record ApiKeyRecord(UUID id, UUID projectId, String name, String keyPrefix, String scope, String createdAt, String revokedAt) {}
    public record CreatedApiKey(ApiKeyRecord metadata, String plaintextKey) {}
    public record AuthenticatedKey(UUID id, UUID projectId, String scope, String name) {}

    public ProjectRole requireAccess(String username, UUID projectId, ProjectRole minimumRole) {
        if (username == null || username.isBlank() || projectId == null) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        ProjectRole role = jdbc.query(
                        "SELECT role FROM memberships WHERE project_id=? AND username=?",
                        (rs, row) -> ProjectRole.valueOf(rs.getString(1)),
                        projectId, username)
                .stream()
                .findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        if (!role.satisfies(minimumRole)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        return role;
    }

    public CreatedApiKey createApiKey(UUID projectId, String username, String name, String scope) {
        requireAccess(username, projectId, ProjectRole.OWNER);
        if (!List.of("INGEST", "DEPLOY", "READ").contains(scope)) {
            throw new IllegalArgumentException("Invalid API key scope");
        }
        byte[] secretBytes = new byte[24];
        RANDOM.nextBytes(secretBytes);
        String plaintext = "al_" + Base64.getUrlEncoder().withoutPadding().encodeToString(secretBytes);
        String prefix = plaintext.substring(0, 12);
        String hash = sha256Hex(plaintext);
        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO api_keys(id, project_id, name, key_prefix, key_hash, scope, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                id, projectId, name.trim(), prefix, hash, scope, username);
        audit.record(projectId, username, "API_KEY_CREATED", id);
        return new CreatedApiKey(
                new ApiKeyRecord(id, projectId, name.trim(), prefix, scope, java.time.Instant.now().toString(), null),
                plaintext);
    }

    public List<ApiKeyRecord> listApiKeys(UUID projectId, String username) {
        requireAccess(username, projectId, ProjectRole.OWNER);
        return jdbc.query(
                "SELECT id, project_id, name, key_prefix, scope, created_at, revoked_at FROM api_keys WHERE project_id=? ORDER BY created_at DESC",
                (rs, row) -> new ApiKeyRecord(
                        rs.getObject("id", UUID.class),
                        rs.getObject("project_id", UUID.class),
                        rs.getString("name"),
                        rs.getString("key_prefix"),
                        rs.getString("scope"),
                        rs.getTimestamp("created_at").toInstant().toString(),
                        rs.getTimestamp("revoked_at") == null ? null : rs.getTimestamp("revoked_at").toInstant().toString()),
                projectId);
    }

    public void revokeApiKey(UUID projectId, UUID keyId, String username) {
        requireAccess(username, projectId, ProjectRole.OWNER);
        int updated = jdbc.update(
                "UPDATE api_keys SET revoked_at=clock_timestamp() WHERE project_id=? AND id=? AND revoked_at IS NULL",
                projectId, keyId);
        if (updated == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        audit.record(projectId, username, "API_KEY_REVOKED", keyId);
    }

    public Optional<AuthenticatedKey> authenticateApiKey(String rawKey) {
        if (rawKey == null || !rawKey.startsWith("al_") || rawKey.length() < 20 || rawKey.length() > 128) {
            return Optional.empty();
        }
        String hash = sha256Hex(rawKey);
        return jdbc.query(
                        "SELECT id, project_id, scope, name FROM api_keys WHERE key_hash=? AND revoked_at IS NULL",
                        (rs, row) -> new AuthenticatedKey(
                                rs.getObject("id", UUID.class),
                                rs.getObject("project_id", UUID.class),
                                rs.getString("scope"),
                                rs.getString("name")),
                        hash)
                .stream()
                .findFirst();
    }

    public static String sha256Hex(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
