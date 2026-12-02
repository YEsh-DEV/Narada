package dev.narada.connectors;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Read-only Git object reader at pinned SHA enforcing path traversal, symlink,
 * secret-bearing file policy, bounded read deadline, and explicit overflow detection.
 */
@Component
public class PinnedGitReader {
    public static final int MAX_BYTES = 16_384;
    private static final String DEFAULT_EXTENSIONS =
            ".yaml,.yml,.json,.toml,.ini,.conf,.properties,.md,.txt,.java,.py,.ts,.tsx,.js,.jsx,.go,.rs,.sql,.sh,.xml";

    private static final Set<String> DENIED_EXACT_NAMES = Set.of(
            ".env", ".npmrc", ".pypirc", ".netrc", ".dockercfg", ".htpasswd", ".pgpass",
            "kubeconfig", "authorized_keys", "known_hosts", "id_rsa", "id_ed25519", "id_ecdsa",
            "shadow", "passwd");

    private static final List<String> DENIED_NAME_PREFIXES = List.of(
            ".env.", "credentials", "secret", "keystore", "truststore", "terraform.tfstate",
            "appsettings.secrets", "id_rsa.", "id_ed25519.", "id_ecdsa.");

    private static final Set<String> DENIED_EXTENSIONS = Set.of(
            ".env", ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ovpn", ".der", ".crt");

    public record GitFileRead(String content, boolean truncated) {}

    private final List<Path> allowedRoots;
    private final List<String> allowedPathPrefixes;
    private final Set<String> allowedExtensions;

    public PinnedGitReader(String allowedRootsCsv) {
        this(allowedRootsCsv, "", DEFAULT_EXTENSIONS);
    }

    @Autowired
    public PinnedGitReader(
            @Value("${agentlens.git.allowed-roots:}") String allowedRootsCsv,
            @Value("${agentlens.git.allowed-path-prefixes:}") String allowedPathPrefixesCsv,
            @Value("${agentlens.git.allowed-extensions:" + DEFAULT_EXTENSIONS + "}") String allowedExtensionsCsv) {
        this.allowedRoots = parseRoots(allowedRootsCsv);
        this.allowedPathPrefixes = parseCsvList(allowedPathPrefixesCsv);
        this.allowedExtensions = parseCsvSet(
                allowedExtensionsCsv == null || allowedExtensionsCsv.isBlank() ? DEFAULT_EXTENSIONS : allowedExtensionsCsv);
    }

    public String readFileAtCommit(String repoPath, String commitSha, String relativePath)
            throws IOException, InterruptedException {
        return readFileBounded(repoPath, commitSha, relativePath).content();
    }

    public GitFileRead readFileBounded(String repoPath, String commitSha, String relativePath)
            throws IOException, InterruptedException {
        if (commitSha == null || !commitSha.matches("[0-9a-f]{40}")) {
            throw new IllegalArgumentException("Commit SHA must be an explicit 40-character lowercase hex SHA");
        }
        validateSourcePathPolicy(relativePath);
        Path repo = resolveAllowedRepo(repoPath);

        String treeLine = runGit(repo, 2048, "ls-tree", commitSha, "--", relativePath).content().trim();
        if (treeLine.isEmpty()) {
            throw new IllegalArgumentException("Path does not exist at pinned commit");
        }
        // Reject symlinks (mode 120000), submodules (160000), and non-blob objects.
        if (!treeLine.startsWith("100644 blob ") && !treeLine.startsWith("100755 blob ")) {
            throw new SecurityException("Only regular Git blob files may be read");
        }

        GitFileRead blob = runGit(repo, MAX_BYTES, "cat-file", "-p", commitSha + ":" + relativePath);
        if (blob.content().indexOf('\0') >= 0) {
            throw new SecurityException("Binary repository files are denied by source policy");
        }
        return blob;
    }

    public boolean checkRepository(String repoPath) throws IOException, InterruptedException {
        Path repo = resolveAllowedRepo(repoPath);
        String out = runGit(repo, 256, "rev-parse", "--is-inside-work-tree").content().trim();
        return "true".equals(out) || "false".equals(out);
    }

    public void validateSourcePathPolicy(String relativePath) {
        validateRelativePath(relativePath);
        validateDefaultDeniedNames(relativePath);
        if (!allowedPathPrefixes.isEmpty()) {
            boolean matchesPrefix = allowedPathPrefixes.stream().anyMatch(relativePath::startsWith);
            if (!matchesPrefix) {
                throw new SecurityException("Repository path outside installation-approved prefixes");
            }
        }
        if (!allowedExtensions.isEmpty()) {
            String fileName = relativePath.substring(relativePath.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
            boolean extAllowed = allowedExtensions.stream().anyMatch(fileName::endsWith);
            if (!extAllowed) {
                throw new SecurityException("File extension not permitted by installation source policy");
            }
        }
    }

    public static void validateDefaultDeniedNames(String relativePath) {
        String[] segments = relativePath.split("/");
        for (int i = 0; i < segments.length; i++) {
            String lower = segments[i].toLowerCase(Locale.ROOT);
            if (DENIED_EXACT_NAMES.contains(lower)) {
                throw new SecurityException("Sensitive file or directory denied by source policy");
            }
            if (lower.equals(".git") || lower.startsWith(".git.") || lower.equals("secrets") || lower.equals("secret")) {
                throw new SecurityException("Sensitive directory denied by source policy");
            }
            if (i == segments.length - 1) {
                for (String prefix : DENIED_NAME_PREFIXES) {
                    if (lower.startsWith(prefix)) {
                        throw new SecurityException("Sensitive filename pattern denied by source policy");
                    }
                }
                for (String deniedExt : DENIED_EXTENSIONS) {
                    if (lower.endsWith(deniedExt)) {
                        throw new SecurityException("Sensitive key/env extension denied by source policy");
                    }
                }
                if (lower.contains(".secret.") || lower.contains(".credentials.")) {
                    throw new SecurityException("Sensitive embedded filename token denied by source policy");
                }
            }
        }
    }

    public static void validateRelativePath(String path) {
        if (path == null || path.isBlank() || path.length() > 200
                || path.startsWith("/") || path.contains("\\") || path.contains("\0")
                || !path.matches("[A-Za-z0-9._/-]+")) {
            throw new IllegalArgumentException("Invalid repository file path");
        }
        for (String segment : path.split("/")) {
            if (segment.isEmpty() || ".".equals(segment) || "..".equals(segment)) {
                throw new IllegalArgumentException("Path traversal or empty segment rejected");
            }
        }
    }

    private Path resolveAllowedRepo(String repoPath) throws IOException {
        if (repoPath == null || repoPath.isBlank()) {
            throw new IllegalArgumentException("Repository path required");
        }
        if (allowedRoots.isEmpty()) {
            throw new SecurityException("No Git allowed roots configured");
        }
        Path candidate = Path.of(repoPath.trim()).toRealPath();
        boolean permitted = allowedRoots.stream().anyMatch(root -> {
            try {
                return candidate.startsWith(root.toRealPath());
            } catch (IOException e) {
                return false;
            }
        });
        if (!permitted) {
            throw new SecurityException("Repository path is outside allowed roots");
        }
        return candidate;
    }

    private static GitFileRead runGit(Path repo, int maxBytes, String... args)
            throws IOException, InterruptedException {
        String[] prefix = { "git", "-c", "safe.directory=" + repo, "-c", "core.hooksPath=/dev/null", "-C", repo.toString() };
        String[] cmd = new String[prefix.length + args.length];
        System.arraycopy(prefix, 0, cmd, 0, prefix.length);
        System.arraycopy(args, 0, cmd, prefix.length, args.length);
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process process = pb.start();

        try (var readerPool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<byte[]> reader = readerPool.submit(() -> {
                try (InputStream stream = process.getInputStream()) {
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    byte[] buf = new byte[2048];
                    int limit = maxBytes + 1;
                    int total = 0;
                    while (total < limit) {
                        int n = stream.read(buf, 0, Math.min(buf.length, limit - total));
                        if (n < 0) {
                            break;
                        }
                        out.write(buf, 0, n);
                        total += n;
                    }
                    return out.toByteArray();
                }
            });

            if (!process.waitFor(5, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                reader.cancel(true);
                throw new IOException("Git command timed out");
            }
            byte[] raw;
            try {
                raw = reader.get(1, TimeUnit.SECONDS);
            } catch (Exception ex) {
                process.destroyForcibly();
                throw new IOException("Git output stream timed out", ex);
            }
            if (process.exitValue() != 0) {
                throw new IOException("Git command failed");
            }
            boolean truncated = raw.length > maxBytes;
            int len = Math.min(raw.length, maxBytes);
            return new GitFileRead(new String(raw, 0, len, StandardCharsets.UTF_8), truncated);
        }
    }

    private static List<Path> parseRoots(String csv) {
        if (csv == null || csv.isBlank()) {
            return List.of();
        }
        return Arrays.stream(csv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(p -> Path.of(p).toAbsolutePath().normalize())
                .toList();
    }

    private static List<String> parseCsvList(String csv) {
        if (csv == null || csv.isBlank()) {
            return List.of();
        }
        return Arrays.stream(csv.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
    }

    private static Set<String> parseCsvSet(String csv) {
        if (csv == null || csv.isBlank()) {
            return Set.of();
        }
        return Arrays.stream(csv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(s -> s.toLowerCase(Locale.ROOT))
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }
}
