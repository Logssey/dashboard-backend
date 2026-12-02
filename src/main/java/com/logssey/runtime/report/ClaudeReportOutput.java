package com.logssey.runtime.report;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonClassDescription;
import com.fasterxml.jackson.annotation.JsonPropertyDescription;

/** Claude structured-output contract. Kept separate from the domain contract for provider changes. */
@JsonClassDescription("A Korean runtime security investigation report grounded only in supplied evidence IDs")
public record ClaudeReportOutput(
        @JsonPropertyDescription("Short Korean executive summary that distinguishes facts from unknowns")
        String executiveSummary,
        @JsonPropertyDescription("Korean summary of the finding identifier, rule, asset, and occurrence scope")
        String findingSummary,
        List<TimelineItem> timeline,
        List<Observation> observations,
        List<Hypothesis> hypotheses,
        List<String> recommendedChecks,
        List<String> limitations) {

    public record TimelineItem(
            String occurredAt,
            String description,
            @JsonPropertyDescription("One or more supplied evidence IDs supporting this item")
            List<String> evidenceIds) {
    }

    public record Observation(
            String description,
            @JsonPropertyDescription("One or more supplied evidence IDs supporting this fact")
            List<String> evidenceIds) {
    }

    public record Hypothesis(
            String title,
            @JsonPropertyDescription("One of LOW, MEDIUM, HIGH")
            String confidence,
            String description,
            @JsonPropertyDescription("One or more supplied evidence IDs supporting this hypothesis")
            List<String> evidenceIds,
            List<String> limitations) {
    }

    RuntimeReportOutput toDomain() {
        return new RuntimeReportOutput(
                executiveSummary,
                findingSummary,
                timeline.stream().map(item -> new RuntimeReportOutput.TimelineItem(
                        item.occurredAt(), item.description(), item.evidenceIds())).toList(),
                observations.stream().map(item -> new RuntimeReportOutput.Observation(
                        item.description(), item.evidenceIds())).toList(),
                hypotheses.stream().map(item -> new RuntimeReportOutput.Hypothesis(
                        item.title(), item.confidence(), item.description(), item.evidenceIds(),
                        item.limitations())).toList(),
                recommendedChecks,
                limitations);
    }
}
