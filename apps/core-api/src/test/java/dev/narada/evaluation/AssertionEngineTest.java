package dev.narada.evaluation;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.*;

class AssertionEngineTest {
    private final AssertionEngine engine = new AssertionEngine();

    @Test
    void evaluatesBrokenAndFixedAgentFixturesDeterministically() {
        var specs = List.of(
                new AssertionEngine.AssertionSpec("MAX_TOOL_CALLS", Map.of("tool", "refund", "limit", 2)),
                new AssertionEngine.AssertionSpec("REQUIRED_TOOL_BEFORE", Map.of("first", "verify_order", "second", "refund")),
                new AssertionEngine.AssertionSpec("RUN_STATUS", Map.of("expected", "SUCCEEDED")));

        Map<String, Object> broken = Map.of(
                "complete", true,
                "runStatus", "FAILED",
                "toolEvents", List.of(
                        Map.of("seq", 1, "tool", "refund"),
                        Map.of("seq", 2, "tool", "refund"),
                        Map.of("seq", 3, "tool", "refund")));
        assertThat(engine.evaluate(specs, broken).overall()).isEqualTo(AssertionEngine.Verdict.FAIL);

        Map<String, Object> fixed = Map.of(
                "complete", true,
                "runStatus", "SUCCEEDED",
                "toolEvents", List.of(
                        Map.of("seq", 1, "tool", "verify_order"),
                        Map.of("seq", 2, "tool", "refund")));
        assertThat(engine.evaluate(specs, fixed).overall()).isEqualTo(AssertionEngine.Verdict.PASS);

        Map<String, Object> incomplete = Map.of("complete", false, "runStatus", "SUCCEEDED");
        assertThat(engine.evaluate(specs, incomplete).overall()).isEqualTo(AssertionEngine.Verdict.INCONCLUSIVE);
    }

    @Test
    void evaluatesHttpAssertionsAndReportsMissingDataInconclusive() {
        var specs = List.of(
                new AssertionEngine.AssertionSpec("HTTP_STATUS", Map.of("expected", 200)),
                new AssertionEngine.AssertionSpec("HTTP_LATENCY_MAX", Map.of("maxMs", 300)),
                new AssertionEngine.AssertionSpec("BODY_CONTAINS", Map.of("substring", "SETTLED")));

        assertThat(engine.evaluate(specs, Map.of("httpStatus", 500, "latencyMs", 120, "body", "ERROR")).overall())
                .isEqualTo(AssertionEngine.Verdict.FAIL);
        assertThat(engine.evaluate(specs, Map.of("httpStatus", 200, "latencyMs", 120, "body", "SETTLED")).overall())
                .isEqualTo(AssertionEngine.Verdict.PASS);
        assertThat(engine.evaluate(specs, Map.of("httpStatus", 200)).overall())
                .isEqualTo(AssertionEngine.Verdict.INCONCLUSIVE);
    }
}
