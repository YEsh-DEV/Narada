package dev.narada.detection;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.*;

class DetectionRulesTest {
    private final DetectionRules rules = new DetectionRules();

    @Test
    void healthRuleRequiresConsecutiveFailuresAndReturnsUnknownWhenMissing() {
        var rule = rules.get("HEALTH_CONSECUTIVE");
        var unknown = rule.evaluate(new DetectionRule.ObservationWindow("api", "prod", List.of(), null), Map.of("consecutiveFailures", 3), 1);
        assertThat(unknown.status()).isEqualTo(RuleDecision.Status.UNKNOWN);

        var failed = List.of(
                new DetectionRule.ObservationSample("HEALTH_HTTP", "FAILED", 100.0, Map.of()),
                new DetectionRule.ObservationSample("HEALTH_HTTP", "FAILED", 100.0, Map.of()),
                new DetectionRule.ObservationSample("HEALTH_HTTP", "FAILED", 100.0, Map.of()));
        var triggered = rule.evaluate(new DetectionRule.ObservationWindow("api", "prod", failed, null), Map.of("consecutiveFailures", 3), 1);
        assertThat(triggered.status()).isEqualTo(RuleDecision.Status.TRIGGERED);
        assertThat(triggered.severity()).isEqualTo("CRITICAL");
    }

    @Test
    void agentRuleFlagsRetryLoopOnlyOnCompleteRuns() {
        var rule = rules.get("AGENT_RETRY_LOOP");
        var incomplete = new DetectionRule.AgentRunSample("r1", "INCOMPLETE", false, 10, 8, 5000);
        assertThat(rule.evaluate(new DetectionRule.ObservationWindow("bot", "staging", List.of(), incomplete), Map.of(), 1).status())
                .isEqualTo(RuleDecision.Status.UNKNOWN);

        var loop = new DetectionRule.AgentRunSample("r2", "FAILED", true, 6, 4, 9000);
        assertThat(rule.evaluate(new DetectionRule.ObservationWindow("bot", "staging", List.of(), loop), Map.of("maxToolCalls", 4), 1).status())
                .isEqualTo(RuleDecision.Status.TRIGGERED);
    }
}
