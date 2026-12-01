package dev.narada.evidence;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.*;

class SecretRedactorTest {
    @Test
    void redactsCanarySecretsAndConnectionStrings() {
        String raw = "Connecting postgres://admin:supersecret99@db:5432/app "
                + "Authorization: Bearer abcdef123456.xyz.sig "
                + "AWS=AKIA1234567890ABCDEF api_key=my_canary_value_42 "
                + "ghp_1234567890abcdefghij1234567890";
        String redacted = SecretRedactor.redact(raw);
        assertThat(redacted)
                .doesNotContain("supersecret99")
                .doesNotContain("abcdef123456.xyz.sig")
                .doesNotContain("AKIA1234567890ABCDEF")
                .doesNotContain("my_canary_value_42")
                .doesNotContain("ghp_1234567890abcdefghij1234567890")
                .contains("[REDACTED]");
    }
}
