package dev.narada.detection;

public record RuleDecision(
        Status status,
        int ruleVersion,
        String fingerprint,
        String title,
        String severity,
        String reason) {

    public enum Status {
        TRIGGERED,
        CLEAR,
        UNKNOWN
    }
}
