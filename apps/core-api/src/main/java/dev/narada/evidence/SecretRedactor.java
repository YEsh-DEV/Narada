package dev.narada.evidence;

import java.util.List;
import java.util.regex.Pattern;

/** Redacts common secret patterns from retrieved logs and source excerpts; never guarantees perfection. */
public final class SecretRedactor {
    private static final List<Pattern> PATTERNS = List.of(
            Pattern.compile("AKIA[0-9A-Z]{16}"),
            Pattern.compile("ghp_[A-Za-z0-9]{20,}"),
            Pattern.compile("github_pat_[A-Za-z0-9_]{20,}"),
            Pattern.compile("sk-[A-Za-z0-9_-]{16,}"),
            Pattern.compile("AIza[0-9A-Za-z_-]{20,}"),
            Pattern.compile("al_[A-Za-z0-9_-]{16,}"),
            Pattern.compile("(?i)bearer\\s+[A-Za-z0-9._~+/-]+=*"),
            Pattern.compile("eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+"),
            Pattern.compile("(?i)(postgres(?:ql)?|mysql|amqp|redis|https?)://[^:\\s/]+:[^@\\s]+@"),
            Pattern.compile("(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"),
            Pattern.compile("(?i)(password|passwd|secret|api[_-]?key|token)\\s*[:=]\\s*['\"]?[^\\s'\",;]{4,}['\"]?")
    );

    private SecretRedactor() {}

    public static String redact(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        String sanitized = input;
        for (Pattern pattern : PATTERNS) {
            sanitized = pattern.matcher(sanitized).replaceAll("[REDACTED]");
        }
        return sanitized;
    }
}
