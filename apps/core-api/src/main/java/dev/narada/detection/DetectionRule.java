package dev.narada.detection;

import java.util.List;
import java.util.Map;

public interface DetectionRule {
    String kind();

    RuleDecision evaluate(ObservationWindow window, Map<String, Object> config, int ruleVersion);

    record ObservationSample(String sourceKind, String status, Double value, Map<String, Object> detail) {}

    record ObservationWindow(
            String serviceName,
            String environment,
            List<ObservationSample> samples,
            AgentRunSample latestAgentRun) {}

    record AgentRunSample(
            String runId,
            String status,
            boolean complete,
            int totalToolCalls,
            int failedToolCalls,
            long durationMs) {}
}
