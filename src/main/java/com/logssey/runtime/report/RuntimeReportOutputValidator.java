package com.logssey.runtime.report;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.springframework.stereotype.Component;

@Component
public class RuntimeReportOutputValidator {

    private static final Set<String> CONFIDENCE = Set.of("LOW", "MEDIUM", "HIGH");

    public void validate(RuntimeReportEvidenceSnapshot snapshot, RuntimeReportOutput output) {
        if (output == null || blank(output.executiveSummary()) || blank(output.findingSummary())) {
            throw new IllegalArgumentException("Report summary is required");
        }
        validateText(output.executiveSummary(), 8_000, "executive summary");
        validateText(output.findingSummary(), 8_000, "finding summary");
        validateSize(output.timeline(), 1, 100, "timeline");
        validateSize(output.observations(), 1, 100, "observations");
        validateSize(output.hypotheses(), 0, 20, "hypotheses");
        validateStrings(output.recommendedChecks(), 50, "recommended checks");
        validateStrings(output.limitations(), 50, "limitations");

        Set<String> allowed = new HashSet<>();
        Set<String> allowedTimes = new HashSet<>();
        for (var evidence : snapshot.evidence()) {
            if (!allowed.add(evidence.evidenceId())) {
                throw new IllegalArgumentException("Duplicate evidence id in snapshot");
            }
            if (evidence.occurredAt() != null) {
                allowedTimes.add(evidence.occurredAt());
            }
        }
        output.timeline().forEach(item -> {
            if (item == null || !allowedTimes.contains(item.occurredAt())) {
                throw new IllegalArgumentException("timeline timestamp is not present in evidence");
            }
            validateText(item.description(), 4_000, "timeline description");
            validateReferences(item.evidenceIds(), allowed, "timeline");
        });
        output.observations().forEach(item -> {
            if (item == null) {
                throw new IllegalArgumentException("observation must not be null");
            }
            validateText(item.description(), 4_000, "observation description");
            validateReferences(item.evidenceIds(), allowed, "observation");
        });
        output.hypotheses().forEach(item -> {
            if (item == null || !CONFIDENCE.contains(item.confidence())) {
                throw new IllegalArgumentException("hypothesis confidence must be LOW, MEDIUM, or HIGH");
            }
            validateText(item.title(), 500, "hypothesis title");
            validateText(item.description(), 4_000, "hypothesis description");
            validateStrings(item.limitations(), 20, "hypothesis limitations");
            validateReferences(item.evidenceIds(), allowed, "hypothesis");
        });
    }

    private static void validateReferences(List<String> references, Set<String> allowed, String section) {
        if (references == null || references.isEmpty()) {
            throw new IllegalArgumentException(section + " must reference evidence");
        }
        if (references.size() > 100 || references.stream().anyMatch(RuntimeReportOutputValidator::blank)
                || !allowed.containsAll(references)) {
            throw new IllegalArgumentException(section + " references unknown evidence");
        }
    }

    private static void validateStrings(List<String> values, int maxItems, String section) {
        validateSize(values, 0, maxItems, section);
        values.forEach(value -> validateText(value, 4_000, section));
    }

    private static void validateSize(List<?> values, int minItems, int maxItems, String section) {
        if (values == null || values.size() < minItems || values.size() > maxItems) {
            throw new IllegalArgumentException(section + " has an invalid item count");
        }
    }

    private static void validateText(String value, int maxLength, String field) {
        if (blank(value) || value.length() > maxLength) {
            throw new IllegalArgumentException(field + " is missing or too long");
        }
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }
}
