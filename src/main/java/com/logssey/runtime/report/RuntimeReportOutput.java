package com.logssey.runtime.report;

import java.util.List;

/** Provider-neutral structured report. Every factual item carries evidence references. */
public record RuntimeReportOutput(
        String executiveSummary,
        String findingSummary,
        List<TimelineItem> timeline,
        List<Observation> observations,
        List<Hypothesis> hypotheses,
        List<String> recommendedChecks,
        List<String> limitations) {

    public record TimelineItem(String occurredAt, String description, List<String> evidenceIds) {
    }

    public record Observation(String description, List<String> evidenceIds) {
    }

    public record Hypothesis(
            String title,
            String confidence,
            String description,
            List<String> evidenceIds,
            List<String> limitations) {
    }
}
