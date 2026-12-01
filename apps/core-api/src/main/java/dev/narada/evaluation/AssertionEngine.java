package dev.narada.evaluation;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;

/** Deterministic assertion evaluator supporting HTTP and agent-run synthetic fixtures without an LLM. */
@Component
public class AssertionEngine {
    public enum Verdict { PASS, FAIL, INCONCLUSIVE, ERROR }

    public record AssertionSpec(String type, Map<String, Object> params) {}
    public record AssertionOutcome(String type, Verdict verdict, String expected, String actual, String message) {}
    public record EvaluationReport(Verdict overall, List<AssertionOutcome> outcomes) {}

    public EvaluationReport evaluate(List<AssertionSpec> assertions, Map<String, Object> fixture) {
        if (assertions == null || assertions.isEmpty()) {
            return new EvaluationReport(Verdict.ERROR,
                    List.of(new AssertionOutcome("SPEC", Verdict.ERROR, "non-empty assertions", "empty", "No assertions provided")));
        }
        Map<String, Object> obs = fixture == null ? Map.of() : fixture;
        List<AssertionOutcome> outcomes = new ArrayList<>();
        Verdict worst = Verdict.PASS;

        for (AssertionSpec spec : assertions) {
            AssertionOutcome outcome = evaluateOne(spec, obs);
            outcomes.add(outcome);
            worst = combine(worst, outcome.verdict());
        }
        return new EvaluationReport(worst, outcomes);
    }

    private AssertionOutcome evaluateOne(AssertionSpec spec, Map<String, Object> obs) {
        if (spec == null || spec.type() == null) {
            return new AssertionOutcome("UNKNOWN", Verdict.ERROR, "valid assertion", "null", "Malformed assertion spec");
        }
        Map<String, Object> p = spec.params() == null ? Map.of() : spec.params();
        return switch (spec.type()) {
            case "HTTP_STATUS" -> {
                Object expectedObj = p.get("expected");
                Object actualObj = obs.get("httpStatus");
                if (!(expectedObj instanceof Number expectedNum)) {
                    yield new AssertionOutcome(spec.type(), Verdict.ERROR, "numeric expected", String.valueOf(expectedObj), "Missing expected HTTP status");
                }
                if (!(actualObj instanceof Number actualNum)) {
                    yield new AssertionOutcome(spec.type(), Verdict.INCONCLUSIVE, expectedNum.toString(), "missing", "Observed httpStatus absent");
                }
                boolean pass = expectedNum.intValue() == actualNum.intValue();
                yield new AssertionOutcome(spec.type(), pass ? Verdict.PASS : Verdict.FAIL,
                        String.valueOf(expectedNum.intValue()), String.valueOf(actualNum.intValue()),
                        pass ? "HTTP status matched" : "HTTP status mismatch");
            }
            case "HTTP_LATENCY_MAX" -> {
                Object maxObj = p.get("maxMs");
                Object actualObj = obs.get("latencyMs");
                if (!(maxObj instanceof Number maxNum)) {
                    yield new AssertionOutcome(spec.type(), Verdict.ERROR, "numeric maxMs", String.valueOf(maxObj), "Missing maxMs");
                }
                if (!(actualObj instanceof Number actualNum)) {
                    yield new AssertionOutcome(spec.type(), Verdict.INCONCLUSIVE, "<= " + maxNum.longValue() + "ms", "missing", "Observed latencyMs absent");
                }
                boolean pass = actualNum.doubleValue() <= maxNum.doubleValue();
                yield new AssertionOutcome(spec.type(), pass ? Verdict.PASS : Verdict.FAIL,
                        "<= " + maxNum.longValue() + "ms", actualNum.longValue() + "ms",
                        pass ? "Latency within threshold" : "Latency exceeded threshold");
            }
            case "BODY_CONTAINS" -> {
                Object needleObj = p.get("substring");
                Object bodyObj = obs.get("body");
                if (!(needleObj instanceof String needle) || needle.isEmpty()) {
                    yield new AssertionOutcome(spec.type(), Verdict.ERROR, "non-empty substring", String.valueOf(needleObj), "Missing substring");
                }
                if (!(bodyObj instanceof String body)) {
                    yield new AssertionOutcome(spec.type(), Verdict.INCONCLUSIVE, "contains '" + needle + "'", "missing", "Observed body absent");
                }
                boolean pass = body.contains(needle);
                yield new AssertionOutcome(spec.type(), pass ? Verdict.PASS : Verdict.FAIL,
                        "contains '" + needle + "'", pass ? "matched" : "not found",
                        pass ? "Response body contains expected substring" : "Expected substring missing");
            }
            case "MAX_TOOL_CALLS" -> {
                Object toolObj = p.get("tool");
                Object limitObj = p.get("limit");
                if (!(toolObj instanceof String tool) || !(limitObj instanceof Number limitNum)) {
                    yield new AssertionOutcome(spec.type(), Verdict.ERROR, "tool + numeric limit", String.valueOf(p), "Invalid MAX_TOOL_CALLS spec");
                }
                if (Boolean.FALSE.equals(obs.get("complete")) || !(obs.get("toolEvents") instanceof List<?> events)) {
                    yield new AssertionOutcome(spec.type(), Verdict.INCONCLUSIVE, "<= " + limitNum.intValue(), "incomplete/missing", "Complete toolEvents required");
                }
                int count = 0;
                for (Object item : events) {
                    if (item instanceof Map<?, ?> m && tool.equals(m.get("tool"))) {
                        count++;
                    }
                }
                boolean pass = count <= limitNum.intValue();
                yield new AssertionOutcome(spec.type(), pass ? Verdict.PASS : Verdict.FAIL,
                        tool + " <= " + limitNum.intValue(), tool + "=" + count,
                        pass ? "Tool call count within limit" : "Tool call count exceeded limit");
            }
            case "REQUIRED_TOOL_BEFORE" -> {
                Object firstObj = p.get("first");
                Object secondObj = p.get("second");
                if (!(firstObj instanceof String first) || !(secondObj instanceof String second)) {
                    yield new AssertionOutcome(spec.type(), Verdict.ERROR, "first + second", String.valueOf(p), "Invalid REQUIRED_TOOL_BEFORE spec");
                }
                if (Boolean.FALSE.equals(obs.get("complete")) || !(obs.get("toolEvents") instanceof List<?> events)) {
                    yield new AssertionOutcome(spec.type(), Verdict.INCONCLUSIVE, first + " before " + second, "incomplete/missing", "Complete toolEvents required");
                }
                int firstIdx = -1;
                int secondIdx = -1;
                for (int i = 0; i < events.size(); i++) {
                    if (events.get(i) instanceof Map<?, ?> m) {
                        Object seqObj = m.get("seq");
                        int pos = seqObj instanceof Number n ? n.intValue() : i;
                        Object tool = m.get("tool");
                        if (first.equals(tool) && (firstIdx == -1 || pos < firstIdx)) firstIdx = pos;
                        if (second.equals(tool) && (secondIdx == -1 || pos < secondIdx)) secondIdx = pos;
                    }
                }
                if (firstIdx == -1 && secondIdx == -1) {
                    yield new AssertionOutcome(spec.type(), Verdict.INCONCLUSIVE, first + " -> " + second, "neither observed", "Neither tool called");
                }
                boolean pass = firstIdx != -1 && (secondIdx == -1 || firstIdx < secondIdx);
                yield new AssertionOutcome(spec.type(), pass ? Verdict.PASS : Verdict.FAIL,
                        first + " before " + second, "firstIdx=" + firstIdx + ",secondIdx=" + secondIdx,
                        pass ? "Tool ordering invariant satisfied" : "Tool ordering invariant violated");
            }
            case "RUN_STATUS" -> {
                Object expectedObj = p.get("expected");
                Object actualObj = obs.get("runStatus");
                if (!(expectedObj instanceof String expected)) {
                    yield new AssertionOutcome(spec.type(), Verdict.ERROR, "expected status", String.valueOf(expectedObj), "Missing expected runStatus");
                }
                if (!(actualObj instanceof String actual)) {
                    yield new AssertionOutcome(spec.type(), Verdict.INCONCLUSIVE, expected, "missing", "Observed runStatus absent");
                }
                boolean pass = expected.equals(actual);
                yield new AssertionOutcome(spec.type(), pass ? Verdict.PASS : Verdict.FAIL, expected, actual,
                        pass ? "Run status matched" : "Run status mismatch");
            }
            default -> new AssertionOutcome(spec.type(), Verdict.ERROR, "supported type", spec.type(), "Unsupported assertion type");
        };
    }

    private static Verdict combine(Verdict a, Verdict b) {
        if (a == Verdict.ERROR || b == Verdict.ERROR) return Verdict.ERROR;
        if (a == Verdict.FAIL || b == Verdict.FAIL) return Verdict.FAIL;
        if (a == Verdict.INCONCLUSIVE || b == Verdict.INCONCLUSIVE) return Verdict.INCONCLUSIVE;
        return Verdict.PASS;
    }
}
