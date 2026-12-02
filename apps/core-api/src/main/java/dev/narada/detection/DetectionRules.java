package dev.narada.detection;

import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;

@Component
public class DetectionRules {
    private final Map<String, DetectionRule> registry;

    public DetectionRules() {
        List<DetectionRule> rules = List.of(
                new HealthConsecutiveFailureRule(),
                new ErrorRateThresholdRule(),
                new LatencyThresholdRule(),
                new AgentRetryLoopRule());
        var map = new java.util.HashMap<String, DetectionRule>();
        for (DetectionRule rule : rules) {
            map.put(rule.kind(), rule);
        }
        this.registry = Map.copyOf(map);
    }

    public DetectionRule get(String kind) {
        DetectionRule rule = registry.get(kind);
        if (rule == null) {
            throw new IllegalArgumentException("Unsupported detection rule kind: " + kind);
        }
        return rule;
    }

    static int intParam(Map<String, Object> config, String key, int fallback) {
        Object val = config.get(key);
        return val instanceof Number n ? n.intValue() : fallback;
    }

    static double doubleParam(Map<String, Object> config, String key, double fallback) {
        Object val = config.get(key);
        return val instanceof Number n ? n.doubleValue() : fallback;
    }

    public static final class HealthConsecutiveFailureRule implements DetectionRule {
        @Override public String kind() { return "HEALTH_CONSECUTIVE"; }

        @Override
        public RuleDecision evaluate(ObservationWindow window, Map<String, Object> config, int ruleVersion) {
            int required = Math.max(1, intParam(config, "consecutiveFailures", 3));
            List<ObservationSample> health = window.samples().stream()
                    .filter(s -> "HEALTH_HTTP".equals(s.sourceKind()))
                    .toList();
            if (health.size() < required) {
                return new RuleDecision(RuleDecision.Status.UNKNOWN, ruleVersion,
                        "health:" + window.serviceName() + ":" + window.environment(),
                        "Health status unknown for " + window.serviceName(), "INFO",
                        "Insufficient health observations (" + health.size() + " < " + required + ")");
            }
            if ("UNKNOWN".equals(health.getFirst().status())) {
                return new RuleDecision(RuleDecision.Status.UNKNOWN, ruleVersion,
                        "health:" + window.serviceName() + ":" + window.environment(),
                        "Health probe unknown for " + window.serviceName(), "INFO",
                        "Latest health check returned UNKNOWN");
            }
            int consecutive = 0;
            for (ObservationSample sample : health) {
                if ("FAILED".equals(sample.status())) {
                    consecutive++;
                } else {
                    break;
                }
            }
            if (consecutive >= required) {
                return new RuleDecision(RuleDecision.Status.TRIGGERED, ruleVersion,
                        "health:" + window.serviceName() + ":" + window.environment(),
                        "Health probe failing for " + window.serviceName() + " (" + window.environment() + ")",
                        "CRITICAL",
                        consecutive + " consecutive failed health checks");
            }
            return new RuleDecision(RuleDecision.Status.CLEAR, ruleVersion,
                    "health:" + window.serviceName() + ":" + window.environment(),
                    "Health probe healthy for " + window.serviceName(), "INFO", "Recent health probe passed");
        }
    }

    public static final class ErrorRateThresholdRule implements DetectionRule {
        @Override public String kind() { return "HTTP_ERROR_RATE"; }

        @Override
        public RuleDecision evaluate(ObservationWindow window, Map<String, Object> config, int ruleVersion) {
            double maxRate = doubleParam(config, "maxErrorRate", 0.05);
            int minSamples = Math.max(1, intParam(config, "minSamples", 1));
            double minTrafficRate = doubleParam(config, "minRequestRate", 0.0);
            List<ObservationSample> metricSamples = window.samples().stream()
                    .filter(s -> "PROMETHEUS_ERROR_RATE".equals(s.sourceKind()))
                    .toList();
            if (metricSamples.size() < minSamples) {
                return new RuleDecision(RuleDecision.Status.UNKNOWN, ruleVersion,
                        "error-rate:" + window.serviceName() + ":" + window.environment(),
                        "Error rate unknown for " + window.serviceName(), "INFO",
                        "Insufficient fresh metric samples (" + metricSamples.size() + " < " + minSamples + ")");
            }
            ObservationSample latest = metricSamples.getFirst();
            if (latest.value() == null || "UNKNOWN".equals(latest.status())
                    || !hasSufficientTraffic(latest.detail(), minTrafficRate)) {
                return new RuleDecision(RuleDecision.Status.UNKNOWN, ruleVersion,
                        "error-rate:" + window.serviceName() + ":" + window.environment(),
                        "Error rate unknown for " + window.serviceName(), "INFO",
                        "Missing, stale, or below-minimum traffic sample");
            }
            double rate = latest.value();
            if (rate >= maxRate) {
                return new RuleDecision(RuleDecision.Status.TRIGGERED, ruleVersion,
                        "error-rate:" + window.serviceName() + ":" + window.environment(),
                        "Elevated HTTP error rate on " + window.serviceName() + " (" + window.environment() + ")",
                        "CRITICAL",
                        String.format("Observed error rate %.4f >= threshold %.4f", rate, maxRate));
            }
            return new RuleDecision(RuleDecision.Status.CLEAR, ruleVersion,
                    "error-rate:" + window.serviceName() + ":" + window.environment(),
                    "Error rate normal", "INFO", "Error rate within threshold");
        }
    }

    public static final class LatencyThresholdRule implements DetectionRule {
        @Override public String kind() { return "LATENCY_P95"; }

        @Override
        public RuleDecision evaluate(ObservationWindow window, Map<String, Object> config, int ruleVersion) {
            double maxMs = doubleParam(config, "maxP95Ms", 500.0);
            int minSamples = Math.max(1, intParam(config, "minSamples", 1));
            double minTrafficRate = doubleParam(config, "minRequestRate", 0.0);
            List<ObservationSample> latencySamples = window.samples().stream()
                    .filter(s -> "PROMETHEUS_LATENCY_P95".equals(s.sourceKind()))
                    .toList();
            if (latencySamples.size() < minSamples) {
                return new RuleDecision(RuleDecision.Status.UNKNOWN, ruleVersion,
                        "latency:" + window.serviceName() + ":" + window.environment(),
                        "Latency unknown for " + window.serviceName(), "INFO",
                        "Insufficient fresh latency samples (" + latencySamples.size() + " < " + minSamples + ")");
            }
            ObservationSample latest = latencySamples.getFirst();
            if (latest.value() == null || "UNKNOWN".equals(latest.status())
                    || !hasSufficientTraffic(latest.detail(), minTrafficRate)) {
                return new RuleDecision(RuleDecision.Status.UNKNOWN, ruleVersion,
                        "latency:" + window.serviceName() + ":" + window.environment(),
                        "Latency unknown for " + window.serviceName(), "INFO",
                        "Missing, stale, or below-minimum traffic sample");
            }
            double observed = latest.value();
            if (observed >= maxMs) {
                return new RuleDecision(RuleDecision.Status.TRIGGERED, ruleVersion,
                        "latency:" + window.serviceName() + ":" + window.environment(),
                        "High p95 latency on " + window.serviceName() + " (" + window.environment() + ")",
                        "WARNING",
                        String.format("Observed p95 %.1fms >= %.1fms", observed, maxMs));
            }
            return new RuleDecision(RuleDecision.Status.CLEAR, ruleVersion,
                    "latency:" + window.serviceName() + ":" + window.environment(),
                    "Latency normal", "INFO", "Latency within threshold");
        }
    }

    private static boolean hasSufficientTraffic(Map<String, Object> detail, double minTrafficRate) {
        if (detail == null) {
            return minTrafficRate <= 0.0;
        }
        Object raw = detail.get("requestRate");
        if (raw instanceof Number n) {
            double rate = n.doubleValue();
            if (rate <= 0.0) {
                return false;
            }
            return rate >= minTrafficRate;
        }
        return minTrafficRate <= 0.0;
    }

    public static final class AgentRetryLoopRule implements DetectionRule {
        @Override public String kind() { return "AGENT_RETRY_LOOP"; }

        @Override
        public RuleDecision evaluate(ObservationWindow window, Map<String, Object> config, int ruleVersion) {
            AgentRunSample run = window.latestAgentRun();
            if (run == null || !run.complete()) {
                return new RuleDecision(RuleDecision.Status.UNKNOWN, ruleVersion,
                        "agent-retry:" + window.serviceName() + ":" + window.environment(),
                        "Agent run incomplete", "INFO",
                        "No complete agent run summary available");
            }
            int maxCalls = Math.max(1, intParam(config, "maxToolCalls", 4));
            int maxFailures = Math.max(1, intParam(config, "maxFailedCalls", 2));
            if (run.totalToolCalls() >= maxCalls || run.failedToolCalls() >= maxFailures || "TIMEOUT".equals(run.status())) {
                return new RuleDecision(RuleDecision.Status.TRIGGERED, ruleVersion,
                        "agent-retry:" + window.serviceName() + ":" + window.environment(),
                        "Agent tool failure/retry loop on " + window.serviceName() + " (" + window.environment() + ")",
                        "CRITICAL",
                        "Run " + run.runId() + " recorded totalToolCalls=" + run.totalToolCalls()
                                + ", failedToolCalls=" + run.failedToolCalls() + ", status=" + run.status());
            }
            return new RuleDecision(RuleDecision.Status.CLEAR, ruleVersion,
                    "agent-retry:" + window.serviceName() + ":" + window.environment(),
                    "Agent run within bounds", "INFO", "Tool calls within threshold");
        }
    }
}
