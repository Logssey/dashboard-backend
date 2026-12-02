package com.logssey.runtime.report.dto;

import com.logssey.runtime.report.RuntimeReportEvidenceSnapshot;
import tools.jackson.databind.JsonNode;

public record RuntimeReportResponse(
        long reportId,
        long findingId,
        String status,
        String sourceHash,
        RuntimeReportEvidenceSnapshot sourceSnapshot,
        String promptVersion,
        String provider,
        String modelId,
        JsonNode output,
        String renderedMarkdown,
        String editedMarkdown,
        String requestedAt,
        String startedAt,
        String completedAt,
        Integer inputTokens,
        Integer outputTokens,
        Long latencyMs,
        String errorCode,
        String errorMessage,
        long version) {
}
