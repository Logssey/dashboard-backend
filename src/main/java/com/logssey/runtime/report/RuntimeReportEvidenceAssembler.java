package com.logssey.runtime.report;

import java.util.ArrayList;
import java.util.List;

import com.logssey.runtime.query.RuntimeQueryService;
import com.logssey.runtime.query.dto.RuntimeFindingResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
public class RuntimeReportEvidenceAssembler {

    private static final String SCHEMA_VERSION = "runtime-report-evidence-v1";

    private final RuntimeQueryService queryService;
    private final RuntimeReportRepository repository;
    private final RuntimeReportRedactor redactor;
    private final ObjectMapper json;
    private final int maxEvidenceEvents;

    public RuntimeReportEvidenceAssembler(RuntimeQueryService queryService,
                                          RuntimeReportRepository repository,
                                          RuntimeReportRedactor redactor,
                                          ObjectMapper json,
                                          @Value("${logssey.runtime.report.max-evidence-events:100}") int maxEvidenceEvents) {
        this.queryService = queryService;
        this.repository = repository;
        this.redactor = redactor;
        this.json = json;
        this.maxEvidenceEvents = Math.max(1, Math.min(maxEvidenceEvents, 500));
    }

    public RuntimeReportEvidenceSnapshot assemble(long findingId) {
        RuntimeFindingResponse finding = queryService.finding(findingId);
        long total = repository.countEvidence(findingId);
        List<RuntimeReportEvidenceSnapshot.Evidence> evidence = new ArrayList<>();
        int index = 1;
        for (var row : repository.findEvidence(findingId, maxEvidenceEvents)) {
            evidence.add(toEvidence(index++, row));
        }
        RuntimeReportEvidenceSnapshot.Process representativeProcess = evidence.isEmpty()
                ? new RuntimeReportEvidenceSnapshot.Process(null, null,
                        redactor.text(finding.process().executable(), 500), List.of(),
                        redactor.text(finding.process().parentExecutable(), 500), finding.process().userId())
                : evidence.get(evidence.size() - 1).process();
        return new RuntimeReportEvidenceSnapshot(
                SCHEMA_VERSION,
                toFinding(finding, representativeProcess),
                total,
                total > evidence.size(),
                List.copyOf(evidence));
    }

    private RuntimeReportEvidenceSnapshot.Evidence toEvidence(
            int index, RuntimeReportRepository.EvidenceRow row) {
        var asset = new RuntimeReportEvidenceSnapshot.Asset(
                row.clusterId(), row.namespace(), row.workloadKind(), row.workloadName(), row.podUid(),
                row.podName(), row.containerName(), row.image(), row.imageDigest(), row.nodeName(),
                row.serviceAccountName(), row.deleted());
        var process = new RuntimeReportEvidenceSnapshot.Process(
                row.processId(), row.parentProcessId(), redactor.text(row.processExecutable(), 500),
                redactor.arguments(stringArray(row.processArgumentsJson())),
                redactor.text(row.parentExecutable(), 500), row.userId());
        var target = new RuntimeReportEvidenceSnapshot.Target(
                row.targetType(), redactor.text(row.targetName(), 1_000), row.operation());
        return new RuntimeReportEvidenceSnapshot.Evidence(
                "E-%03d".formatted(index), row.runtimeEventId(), row.source(), row.sourceEventId(),
                row.eventType(), row.ruleKey(), row.ruleVersion(), row.sourcePriority(), row.occurredAt(),
                row.receivedAt(), process, target, row.normalizationStatus(),
                stringArray(row.missingFieldsJson()), row.assetResolutionStatus(), row.handlingStatus(), asset);
    }

    private RuntimeReportEvidenceSnapshot.Finding toFinding(
            RuntimeFindingResponse finding, RuntimeReportEvidenceSnapshot.Process process) {
        var rule = new RuntimeReportEvidenceSnapshot.Rule(
                finding.rule().key(), finding.rule().title(), finding.rule().version());
        RuntimeReportEvidenceSnapshot.Asset asset = finding.asset() == null ? null
                : new RuntimeReportEvidenceSnapshot.Asset(
                        finding.asset().clusterId(), finding.asset().namespace(), finding.asset().workloadKind(),
                        finding.asset().workloadName(), finding.asset().podUid(), finding.asset().podName(),
                        finding.asset().containerName(), finding.asset().image(), finding.asset().imageDigest(),
                        finding.asset().nodeName(), finding.asset().serviceAccountName(), finding.asset().deleted());
        var target = new RuntimeReportEvidenceSnapshot.Target(
                finding.target().type(), redactor.text(finding.target().name(), 1_000), finding.target().operation());
        return new RuntimeReportEvidenceSnapshot.Finding(
                finding.findingId(), finding.displayId(), rule, finding.reviewStatus(), finding.actionStatus(),
                finding.disposition(), finding.sourcePriority(), finding.evaluationStatus(), finding.finalSeverity(),
                finding.firstSeenAt(), finding.lastSeenAt(), finding.occurrenceCount(), finding.sensors(), asset,
                process, target, finding.assigneeUserId(), finding.assigneeDisplayName(),
                redactor.text(finding.note(), 4_000), finding.version());
    }

    private List<String> stringArray(String value) {
        if (value == null) {
            return List.of();
        }
        JsonNode node = json.readTree(value);
        if (!node.isArray()) {
            return List.of();
        }
        List<String> values = new ArrayList<>();
        node.forEach(item -> values.add(item.asText()));
        return List.copyOf(values);
    }
}
