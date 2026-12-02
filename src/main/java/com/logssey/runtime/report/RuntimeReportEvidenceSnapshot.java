package com.logssey.runtime.report;

import java.util.List;

/** Immutable, allow-listed facts that may be sent to a report generator. */
public record RuntimeReportEvidenceSnapshot(
        String schemaVersion,
        Finding finding,
        long totalEvidenceCount,
        boolean evidenceTruncated,
        List<Evidence> evidence) {

    public record Finding(
            long findingId,
            String displayId,
            Rule rule,
            String reviewStatus,
            String actionStatus,
            String disposition,
            String sourcePriority,
            String evaluationStatus,
            String finalSeverity,
            String firstSeenAt,
            String lastSeenAt,
            long occurrenceCount,
            List<String> sensors,
            Asset asset,
            Process process,
            Target target,
            Long assigneeUserId,
            String assigneeDisplayName,
            String note,
            long version) {
    }

    public record Rule(String key, String title, String version) {
    }

    public record Asset(
            String clusterId,
            String namespace,
            String workloadKind,
            String workloadName,
            String podUid,
            String podName,
            String containerName,
            String image,
            String imageDigest,
            String nodeName,
            String serviceAccountName,
            boolean deleted) {
    }

    public record Process(
            Long processId,
            Long parentProcessId,
            String executable,
            List<String> arguments,
            String parentExecutable,
            String userId) {
    }

    public record Target(String type, String name, String operation) {
    }

    public record Evidence(
            String evidenceId,
            long runtimeEventId,
            String source,
            String sourceEventId,
            String eventType,
            String ruleKey,
            String ruleVersion,
            String sourcePriority,
            String occurredAt,
            String receivedAt,
            Process process,
            Target target,
            String normalizationStatus,
            List<String> missingFields,
            String assetResolutionStatus,
            String handlingStatus,
            Asset asset) {
    }
}
