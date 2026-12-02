package dev.narada.jobs;

import java.io.IOException;
import java.util.List;

public interface InvestigationClient {
    Outcome execute(JobStore.Lease lease, JobStore.Job job) throws IOException, InterruptedException;

    record ProgressStep(String eventType, String payloadJson) {}

    record Outcome(
            String finalJobState,
            String reportOutcome,
            String resultJson,
            boolean referenceVerified,
            List<ProgressStep> progressSteps,
            boolean streamedLive,
            String policyFingerprint) {
        public Outcome(
                String finalJobState,
                String reportOutcome,
                String resultJson,
                boolean referenceVerified,
                List<ProgressStep> progressSteps) {
            this(finalJobState, reportOutcome, resultJson, referenceVerified, progressSteps, false, null);
        }
    }
}
