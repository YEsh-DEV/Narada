package dev.narada.connectors;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.assertj.core.api.Assertions.*;

class PinnedGitReaderTest {

    @Test
    void readsPinnedBlobAndBlocksBranchesSymlinksAndTraversal(@TempDir Path tmp) throws Exception {
        Path allowedRoot = tmp.resolve("repos");
        Path repo = allowedRoot.resolve("demo");
        Path outside = tmp.resolve("outside");
        Files.createDirectories(repo);
        Files.createDirectories(outside);

        git(repo, "init");
        git(repo, "config", "user.email", "test@example.com");
        git(repo, "config", "user.name", "Test");
        Files.writeString(repo.resolve("config.yaml"), "host: paycore-db\n");
        Files.createSymbolicLink(repo.resolve("link.txt"), Path.of("/etc/passwd"));
        git(repo, "add", "config.yaml", "link.txt");
        git(repo, "commit", "-m", "initial");
        String sha = git(repo, "rev-parse", "HEAD").trim();

        var reader = new PinnedGitReader(allowedRoot.toString());
        assertThat(reader.readFileAtCommit(repo.toString(), sha, "config.yaml")).contains("paycore-db");

        assertThatIllegalArgumentException().isThrownBy(() -> reader.readFileAtCommit(repo.toString(), "HEAD", "config.yaml"));
        assertThatIllegalArgumentException().isThrownBy(() -> reader.readFileAtCommit(repo.toString(), sha, "../secret.txt"));
        assertThatThrownBy(() -> reader.readFileAtCommit(repo.toString(), sha, "link.txt"))
                .isInstanceOf(SecurityException.class);
        assertThatThrownBy(() -> reader.readFileAtCommit(outside.toString(), sha, "config.yaml"))
                .isInstanceOf(SecurityException.class);
    }

    private static String git(Path cwd, String... args) throws Exception {
        var cmd = new java.util.ArrayList<String>();
        cmd.add("git");
        cmd.add("-C");
        cmd.add(cwd.toString());
        cmd.addAll(List.of(args));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        assertThat(p.waitFor()).as("git %s output: %s", String.join(" ", args), out).isZero();
        return out;
    }
}
