package com.logssey.runtime.report;

public record RuntimeReportGenerationResult(
        RuntimeReportOutput output,
        Integer inputTokens,
        Integer outputTokens) {
}
