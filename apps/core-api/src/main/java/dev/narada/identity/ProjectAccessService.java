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
import org.springframework.transaction.annotation.Transactional;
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
    public record MemberRecord(UUID projectId, String username, String role) {}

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

    public List<MemberRecord> listMembers(UUID projectId, String username) {
        requireAccess(username, projectId, ProjectRole.VIEWER);
        return jdbc.query(
                "SELECT project_id, username, role FROM memberships WHERE project_id=? ORDER BY username ASC",
                (rs, row) -> new MemberRecord(
                        rs.getObject("project_id", UUID.class),
                        rs.getString("username"),
                        rs.getString("role")),
                projectId);
    }

    @Transactional
    public MemberRecord upsertMember(UUID projectId, String actorUsername, String targetUsername, String roleValue) {
        requireAccess(actorUsername, projectId, ProjectRole.OWNER);
        String cleanUser = targetUsername == null ? "" : targetUsername.trim();
        ProjectRole targetRole = ProjectRole.valueOf(roleValue.trim());
        Boolean userExists = jdbc.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM users WHERE username=? AND enabled=true)",
                Boolean.class, cleanUser);
        if (!Boolean.TRUE.equals(userExists)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Target user not found");
        }
        String existingRole = jdbc.query(
                "SELECT role FROM memberships WHERE project_id=? AND username=? FOR UPDATE",
                (rs, row) -> rs.getString(1),
                projectId, cleanUser).stream().findFirst().orElse(null);
        if ("OWNER".equals(existingRole) && targetRole != ProjectRole.OWNER && countLockedOwners(projectId) <= 1) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Project must retain at least one OWNER");
        }
        jdbc.update(
                """
                INSERT INTO memberships(project_id, username, role) VALUES (?, ?, ?)
                ON CONFLICT (project_id, username) DO UPDATE SET role = EXCLUDED.role
                """,
                projectId, cleanUser, targetRole.name());
        audit.record(projectId, actorUsername, "MEMBER_ROLE_UPSERTED", projectId);
        return new MemberRecord(projectId, cleanUser, targetRole.name());
    }

    @Transactional
    public void removeMember(UUID projectId, String actorUsername, String targetUsername) {
        requireAccess(actorUsername, projectId, ProjectRole.OWNER);
        String cleanUser = targetUsername == null ? "" : targetUsername.trim();
        if (!cleanUser.matches("[a-zA-Z0-9._-]{1,80}")) {
            throw new IllegalArgumentException("Invalid username");
        }
        String existingRole = jdbc.query(
                "SELECT role FROM memberships WHERE project_id=? AND username=? FOR UPDATE",
                (rs, row) -> rs.getString(1),
                projectId, cleanUser).stream().findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        if ("OWNER".equals(existingRole) && countLockedOwners(projectId) <= 1) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Project must retain at least one OWNER");
        }
        jdbc.update("DELETE FROM memberships WHERE project_id=? AND username=?", projectId, cleanUser);
        audit.record(projectId, actorUsername, "MEMBER_REMOVED", projectId);
    }

    private int countLockedOwners(UUID projectId) {
        return jdbc.query(
                "SELECT username FROM memberships WHERE project_id=? AND role='OWNER' FOR UPDATE",
                (rs, row) -> rs.getString(1),
                projectId).size();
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
