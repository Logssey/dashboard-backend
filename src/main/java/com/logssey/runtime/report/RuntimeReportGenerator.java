package com.logssey.runtime.report;

public interface RuntimeReportGenerator {

    RuntimeReportGenerationResult generate(RuntimeReportEvidenceSnapshot snapshot);

    String provider();

    default String modelId() {
        return null;
    }

    default String configurationIssue() {
        return null;
    }
}
