package dev.narada.connectors;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Read-only Git object reader at pinned SHA with path traversal and symlink defenses. */
@Component
public class PinnedGitReader {
    private static final int MAX_BYTES = 16_384;
    private final List<Path> allowedRoots;

    public PinnedGitReader(@Value("${agentlens.git.allowed-roots:}") String allowedRootsCsv) {
        if (allowedRootsCsv == null || allowedRootsCsv.isBlank()) {
            this.allowedRoots = List.of();
        } else {
            this.allowedRoots = Arrays.stream(allowedRootsCsv.split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .map(p -> Path.of(p).toAbsolutePath().normalize())
                    .toList();
        }
    }

    public String readFileAtCommit(String repoPath, String commitSha, String relativePath) throws IOException, InterruptedException {
        if (commitSha == null || !commitSha.matches("[0-9a-f]{40}")) {
            throw new IllegalArgumentException("Commit SHA must be an explicit 40-character lowercase hex SHA");
        }
        validateRelativePath(relativePath);
        Path repo = resolveAllowedRepo(repoPath);

        String treeLine = runGit(repo, 2048, "ls-tree", commitSha, "--", relativePath).trim();
        if (treeLine.isEmpty()) {
            throw new IllegalArgumentException("Path does not exist at pinned commit");
        }
        // Reject symlinks (mode 120000), submodules (160000), and non-blob objects.
        if (!treeLine.startsWith("100644 blob ") && !treeLine.startsWith("100755 blob ")) {
            throw new SecurityException("Only regular Git blob files may be read");
        }

        return runGit(repo, MAX_BYTES, "cat-file", "-p", commitSha + ":" + relativePath);
    }

    public boolean checkRepository(String repoPath) throws IOException, InterruptedException {
        Path repo = resolveAllowedRepo(repoPath);
        String out = runGit(repo, 256, "rev-parse", "--is-inside-work-tree").trim();
        return "true".equals(out) || "false".equals(out); // Bare or worktree git dir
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

    private static String runGit(Path repo, int maxBytes, String... args) throws IOException, InterruptedException {
        String[] prefix = { "git", "-c", "safe.directory=" + repo, "-c", "core.hooksPath=/dev/null", "-C", repo.toString() };
        String[] cmd = new String[prefix.length + args.length];
        System.arraycopy(prefix, 0, cmd, 0, prefix.length);
        System.arraycopy(args, 0, cmd, prefix.length, args.length);
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process process = pb.start();
        byte[] output;
        try (InputStream stream = process.getInputStream()) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[2048];
            int remaining = maxBytes;
            while (remaining > 0) {
                int n = stream.read(buf, 0, Math.min(buf.length, remaining));
                if (n < 0) break;
                out.write(buf, 0, n);
                remaining -= n;
            }
            output = out.toByteArray();
        }
        if (!process.waitFor(5, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new IOException("Git command timed out");
        }
        String text = new String(output, StandardCharsets.UTF_8);
        if (process.exitValue() != 0) {
            throw new IOException("Git command failed");
        }
        return text;
    }
}
