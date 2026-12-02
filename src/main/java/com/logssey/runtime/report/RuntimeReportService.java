package com.logssey.runtime.report;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import com.logssey.common.error.ApiException;
import com.logssey.common.error.ErrorCode;
import com.logssey.runtime.ingest.RuntimeHashing;
import com.logssey.runtime.report.dto.RuntimeReportListResponse;
import com.logssey.runtime.report.dto.RuntimeReportResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Service
public class RuntimeReportService {

    static final String PROMPT_VERSION = "runtime-investigation-report-v1";
    private static final Logger log = LoggerFactory.getLogger(RuntimeReportService.class);

    private final RuntimeReportRepository repository;
    private final RuntimeReportEvidenceAssembler assembler;
    private final RuntimeReportGenerator generator;
    private final RuntimeReportOutputValidator validator;
    private final RuntimeReportRenderer renderer;
    private final ObjectMapper json;

    public RuntimeReportService(RuntimeReportRepository repository,
                                RuntimeReportEvidenceAssembler assembler,
                                RuntimeReportGenerator generator,
                                RuntimeReportOutputValidator validator,
                                RuntimeReportRenderer renderer,
                                ObjectMapper json) {
        this.repository = repository;
        this.assembler = assembler;
        this.generator = generator;
        this.validator = validator;
        this.renderer = renderer;
        this.json = json;
    }

    @Transactional
    public RuntimeReportResponse request(long findingId, String loginId) {
        if (generator.configurationIssue() != null) {
            throw new ApiException(ErrorCode.AI_PROVIDER_UNAVAILABLE, generator.configurationIssue());
        }
        long actor = repository.adminUserId(loginId)
                .orElseThrow(() -> new ApiException(loginId == null ? ErrorCode.UNAUTHENTICATED : ErrorCode.FORBIDDEN));
        RuntimeReportEvidenceSnapshot snapshot = assembler.assemble(findingId);
        String snapshotJson = json.writeValueAsString(snapshot);
        String sourceHash = RuntimeHashing.sha256(snapshotJson);
        var inserted = repository.insertOrFind(
                findingId, sourceHash, snapshotJson, PROMPT_VERSION,
                generator.provider(), generator.modelId(), actor);
        if (inserted.inserted()) {
            repository.insertEvidence(inserted.reportId(), snapshot.evidence());
            repository.recordEvent(inserted.reportId(), "REQUESTED", actor,
                    "{\"sourceHash\":\"" + sourceHash + "\"}");
        }
        return findReport(inserted.reportId());
    }

    @Transactional(readOnly = true)
    public RuntimeReportResponse report(long reportId, String loginId) {
        requireAdmin(loginId);
        return findReport(reportId);
    }

    private RuntimeReportResponse findReport(long reportId) {
        return repository.findReport(reportId).map(this::response)
                .orElseThrow(() -> new ApiException(ErrorCode.NOT_FOUND, "런타임 조사 보고서를 찾을 수 없습니다."));
    }

    @Transactional(readOnly = true)
    public RuntimeReportListResponse reports(long findingId, String loginId) {
        requireAdmin(loginId);
        // Finding existence is checked even when it has no reports, so a missing id is not returned as an empty list.
        assembler.assemble(findingId);
        return new RuntimeReportListResponse(repository.findReports(findingId).stream().map(this::response).toList());
    }

    /** Claims and processes one queued report. Model calls happen outside an open database transaction. */
    public boolean processNext() {
        var claimed = repository.claimNext(generator.provider());
        if (claimed.isEmpty()) {
            return false;
        }
        long reportId = claimed.get().reportId();
        Instant startedAt = Instant.now();
        repository.recordEvent(reportId, "STARTED", null, "{}");
        try {
            RuntimeReportEvidenceSnapshot snapshot = json.readValue(
                    claimed.get().sourceSnapshotJson(), RuntimeReportEvidenceSnapshot.class);
            RuntimeReportGenerationResult generated = generator.generate(snapshot);
            RuntimeReportOutput output = generated.output();
            validator.validate(snapshot, output);
            String outputJson = json.writeValueAsString(output);
            String markdown = renderer.markdown(snapshot, output);
            long latency = Duration.between(startedAt, Instant.now()).toMillis();
            repository.markSucceeded(reportId, outputJson, markdown,
                    generated.inputTokens(), generated.outputTokens(), latency);
            repository.recordEvent(reportId, "SUCCEEDED", null,
                    "{\"latencyMs\":" + latency + "}");
        } catch (Exception error) {
            long latency = Duration.between(startedAt, Instant.now()).toMillis();
            String message = safeError(error);
            repository.markFailed(reportId, "REPORT_GENERATION_FAILED", message, latency);
            repository.recordEvent(reportId, "FAILED", null,
                    "{\"errorCode\":\"REPORT_GENERATION_FAILED\"}");
            // Provider and AWS exceptions can contain request metadata. Keep only the failure type in logs.
            log.warn("Runtime report generation failed: reportId={}, type={}",
                    reportId, error.getClass().getSimpleName());
        }
        return true;
    }

    public void recoverStale(long timeoutSeconds, int maxAttempts) {
        long boundedTimeout = Math.max(60, Math.min(timeoutSeconds, 3_600));
        int boundedAttempts = Math.max(1, Math.min(maxAttempts, 5));
        repository.failExpiredRunning(boundedAttempts, boundedTimeout).forEach(reportId -> {
            repository.recordEvent(reportId, "EXHAUSTED", null,
                    "{\"maxAttempts\":" + boundedAttempts + "}");
            log.warn("Runtime report worker attempts exhausted: reportId={}", reportId);
        });
        repository.requeueExpiredRunning(boundedAttempts, boundedTimeout).forEach(reportId -> {
            repository.recordEvent(reportId, "REQUEUED", null,
                    "{\"runningTimeoutSeconds\":" + boundedTimeout + "}");
            log.info("Recovered stale runtime report: reportId={}", reportId);
        });
    }

    private RuntimeReportResponse response(RuntimeReportRepository.ReportRow row) {
        RuntimeReportEvidenceSnapshot snapshot = json.readValue(
                row.sourceSnapshotJson(), RuntimeReportEvidenceSnapshot.class);
        JsonNode output = row.outputJson() == null ? null : json.readTree(row.outputJson());
        return new RuntimeReportResponse(
                row.reportId(), row.findingId(), row.status(), row.sourceHash(), snapshot,
                row.promptVersion(), row.provider(), row.modelId(), output, row.renderedMarkdown(),
                row.editedMarkdown(), row.requestedAt(), row.startedAt(), row.completedAt(),
                row.inputTokens(), row.outputTokens(), row.latencyMs(), row.errorCode(),
                row.errorMessage(), row.version());
    }

    private long requireAdmin(String loginId) {
        return repository.adminUserId(loginId)
                .orElseThrow(() -> new ApiException(loginId == null ? ErrorCode.UNAUTHENTICATED : ErrorCode.FORBIDDEN));
    }

    private static String safeError(Exception error) {
        if ("CLAUDE_KEY_STORE_UNAVAILABLE".equals(error.getMessage())) {
            return "AWS Secrets Manager에서 Claude API 키를 읽지 못했습니다.";
        }
        String message = error.getMessage();
        if (message == null || message.isBlank()) {
            return error.getClass().getSimpleName();
        }
        message = message.replaceAll("(?i)(sk-ant-[a-z0-9_-]+)", "[REDACTED]")
                .replace('\0', ' ');
        return message.length() <= 500 ? message : message.substring(0, 500);
    }
}
