package com.logssey.runtime.report;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class RuntimeReportRepository {

    private final JdbcClient jdbc;

    public RuntimeReportRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<Long> adminUserId(String loginId) {
        if (loginId == null) {
            return Optional.empty();
        }
        return jdbc.sql("SELECT user_id FROM dashboard_users WHERE login_id = :loginId AND role = 'ADMIN'")
                .param("loginId", loginId)
                .query(Long.class)
                .optional();
    }

    public long countEvidence(long findingId) {
        return jdbc.sql("SELECT count(*) FROM runtime_finding_events WHERE finding_id = :findingId")
                .param("findingId", findingId)
                .query(Long.class)
                .single();
    }

    public List<EvidenceRow> findEvidence(long findingId, int limit) {
        return jdbc.sql("""
                        SELECT e.runtime_event_id, e.source, e.source_event_id, e.event_type,
                               e.rule_key, e.rule_version, e.source_priority, e.occurred_at, e.received_at,
                               e.process_id, e.parent_process_id, e.process_executable,
                               e.process_arguments::text AS process_arguments, e.parent_executable, e.user_id,
                               e.target_type, e.target_name, e.operation, e.normalization_status,
                               e.missing_fields::text AS missing_fields, e.asset_resolution_status,
                               e.handling_status,
                               a.cluster_id, a.namespace, a.workload_kind, a.workload_name,
                               a.pod_uid, a.pod_name, a.container_name, a.image, a.image_digest,
                               a.node_name, a.service_account_name, a.valid_to
                        FROM runtime_finding_events fe
                        JOIN runtime_events e ON e.runtime_event_id = fe.runtime_event_id
                        LEFT JOIN runtime_assets a ON a.runtime_asset_id = e.runtime_asset_id
                        WHERE fe.finding_id = :findingId
                        ORDER BY e.occurred_at, e.runtime_event_id
                        LIMIT :limit
                        """)
                .param("findingId", findingId)
                .param("limit", limit)
                .query((rs, rowNum) -> evidence(rs))
                .list();
    }

    public InsertedReport insertOrFind(long findingId, String sourceHash, String sourceSnapshot,
                                       String promptVersion, String provider, String modelId, long actorUserId) {
        Optional<Long> inserted = jdbc.sql("""
                        INSERT INTO runtime_ai_reports
                            (finding_id, source_hash, source_snapshot, prompt_version, provider,
                             model_id, requested_by_user_id)
                        VALUES
                            (:findingId, :sourceHash, :sourceSnapshot::jsonb, :promptVersion, :provider,
                             :modelId, :actorUserId)
                        ON CONFLICT DO NOTHING
                        RETURNING report_id
                        """)
                .param("findingId", findingId)
                .param("sourceHash", sourceHash)
                .param("sourceSnapshot", sourceSnapshot)
                .param("promptVersion", promptVersion)
                .param("provider", provider)
                .param("modelId", modelId)
                .param("actorUserId", actorUserId)
                .query(Long.class)
                .optional();
        if (inserted.isPresent()) {
            return new InsertedReport(inserted.get(), true);
        }
        long existing = jdbc.sql("""
                        SELECT report_id FROM runtime_ai_reports
                        WHERE finding_id = :findingId AND source_hash = :sourceHash
                          AND prompt_version = :promptVersion
                          AND status IN ('QUEUED', 'RUNNING', 'SUCCEEDED')
                        ORDER BY report_id DESC LIMIT 1
                        """)
                .param("findingId", findingId)
                .param("sourceHash", sourceHash)
                .param("promptVersion", promptVersion)
                .query(Long.class)
                .single();
        return new InsertedReport(existing, false);
    }

    public void insertEvidence(long reportId, List<RuntimeReportEvidenceSnapshot.Evidence> evidence) {
        for (var item : evidence) {
            jdbc.sql("""
                            INSERT INTO runtime_ai_report_evidence (report_id, evidence_id, runtime_event_id)
                            VALUES (:reportId, :evidenceId, :runtimeEventId)
                            """)
                    .param("reportId", reportId)
                    .param("evidenceId", item.evidenceId())
                    .param("runtimeEventId", item.runtimeEventId())
                    .update();
        }
    }

    public Optional<ReportRow> findReport(long reportId) {
        return jdbc.sql("""
                        SELECT report_id, finding_id, status, source_hash, source_snapshot::text,
                               prompt_version, provider, model_id, output_json::text,
                               rendered_markdown, edited_markdown, requested_at, started_at, completed_at,
                               input_tokens, output_tokens, latency_ms, error_code, error_message, version
                        FROM runtime_ai_reports WHERE report_id = :reportId
                        """)
                .param("reportId", reportId)
                .query((rs, rowNum) -> report(rs))
                .optional();
    }

    public List<ReportRow> findReports(long findingId) {
        return jdbc.sql("""
                        SELECT report_id, finding_id, status, source_hash, source_snapshot::text,
                               prompt_version, provider, model_id, output_json::text,
                               rendered_markdown, edited_markdown, requested_at, started_at, completed_at,
                               input_tokens, output_tokens, latency_ms, error_code, error_message, version
                        FROM runtime_ai_reports
                        WHERE finding_id = :findingId
                        ORDER BY requested_at DESC, report_id DESC
                        """)
                .param("findingId", findingId)
                .query((rs, rowNum) -> report(rs))
                .list();
    }

    public Optional<ClaimedReport> claimNext(String provider) {
        return jdbc.sql("""
                        WITH candidate AS (
                            SELECT report_id
                            FROM runtime_ai_reports
                            WHERE status = 'QUEUED' AND provider = :provider
                            ORDER BY requested_at, report_id
                            LIMIT 1
                            FOR UPDATE SKIP LOCKED
                        )
                        UPDATE runtime_ai_reports report
                        SET status = 'RUNNING', started_at = CURRENT_TIMESTAMP,
                            attempt_count = attempt_count + 1, version = version + 1
                        FROM candidate
                        WHERE report.report_id = candidate.report_id
                        RETURNING report.report_id, report.source_snapshot::text
                        """)
                .param("provider", provider)
                .query((rs, rowNum) -> new ClaimedReport(
                        rs.getLong("report_id"), rs.getString("source_snapshot")))
                .optional();
    }

    public List<Long> failExpiredRunning(int maxAttempts, long timeoutSeconds) {
        return jdbc.sql("""
                        UPDATE runtime_ai_reports
                        SET status = 'FAILED', completed_at = CURRENT_TIMESTAMP,
                            error_code = 'WORKER_ATTEMPTS_EXHAUSTED',
                            error_message = '보고서 생성 작업이 제한 시간 안에 완료되지 않았습니다.',
                            version = version + 1
                        WHERE status = 'RUNNING' AND attempt_count >= :maxAttempts
                          AND started_at < CURRENT_TIMESTAMP - make_interval(secs => :timeoutSeconds)
                        RETURNING report_id
                        """)
                .param("maxAttempts", maxAttempts)
                .param("timeoutSeconds", timeoutSeconds)
                .query(Long.class)
                .list();
    }

    public List<Long> requeueExpiredRunning(int maxAttempts, long timeoutSeconds) {
        return jdbc.sql("""
                        UPDATE runtime_ai_reports
                        SET status = 'QUEUED', started_at = NULL,
                            error_code = NULL, error_message = NULL,
                            version = version + 1
                        WHERE status = 'RUNNING' AND attempt_count < :maxAttempts
                          AND started_at < CURRENT_TIMESTAMP - make_interval(secs => :timeoutSeconds)
                        RETURNING report_id
                        """)
                .param("maxAttempts", maxAttempts)
                .param("timeoutSeconds", timeoutSeconds)
                .query(Long.class)
                .list();
    }

    public void markSucceeded(long reportId, String outputJson, String markdown,
                              Integer inputTokens, Integer outputTokens, long latencyMs) {
        jdbc.sql("""
                        UPDATE runtime_ai_reports
                        SET status = 'SUCCEEDED', output_json = :outputJson::jsonb,
                            rendered_markdown = :markdown, completed_at = CURRENT_TIMESTAMP,
                            input_tokens = :inputTokens, output_tokens = :outputTokens,
                            latency_ms = :latencyMs, error_code = NULL, error_message = NULL,
                            version = version + 1
                        WHERE report_id = :reportId AND status = 'RUNNING'
                        """)
                .param("reportId", reportId)
                .param("outputJson", outputJson)
                .param("markdown", markdown)
                .param("inputTokens", inputTokens)
                .param("outputTokens", outputTokens)
                .param("latencyMs", latencyMs)
                .update();
    }

    public void markFailed(long reportId, String errorCode, String errorMessage, long latencyMs) {
        jdbc.sql("""
                        UPDATE runtime_ai_reports
                        SET status = 'FAILED', completed_at = CURRENT_TIMESTAMP,
                            error_code = :errorCode, error_message = :errorMessage,
                            latency_ms = :latencyMs, version = version + 1
                        WHERE report_id = :reportId AND status = 'RUNNING'
                        """)
                .param("reportId", reportId)
                .param("errorCode", errorCode)
                .param("errorMessage", errorMessage)
                .param("latencyMs", latencyMs)
                .update();
    }

    public void recordEvent(long reportId, String eventType, Long actorUserId, String detailsJson) {
        jdbc.sql("""
                        INSERT INTO runtime_ai_report_events (report_id, event_type, actor_user_id, details)
                        VALUES (:reportId, :eventType, :actorUserId, :details::jsonb)
                        """)
                .param("reportId", reportId)
                .param("eventType", eventType)
                .param("actorUserId", actorUserId)
                .param("details", detailsJson)
                .update();
    }

    private static EvidenceRow evidence(ResultSet rs) throws SQLException {
        return new EvidenceRow(
                rs.getLong("runtime_event_id"), rs.getString("source"), rs.getString("source_event_id"),
                rs.getString("event_type"), rs.getString("rule_key"), rs.getString("rule_version"),
                rs.getString("source_priority"), time(rs, "occurred_at"), time(rs, "received_at"),
                nullableLong(rs, "process_id"), nullableLong(rs, "parent_process_id"),
                rs.getString("process_executable"), rs.getString("process_arguments"),
                rs.getString("parent_executable"), rs.getString("user_id"),
                rs.getString("target_type"), rs.getString("target_name"), rs.getString("operation"),
                rs.getString("normalization_status"), rs.getString("missing_fields"),
                rs.getString("asset_resolution_status"), rs.getString("handling_status"),
                rs.getString("cluster_id"), rs.getString("namespace"), rs.getString("workload_kind"),
                rs.getString("workload_name"), rs.getString("pod_uid"), rs.getString("pod_name"),
                rs.getString("container_name"), rs.getString("image"), rs.getString("image_digest"),
                rs.getString("node_name"), rs.getString("service_account_name"),
                rs.getObject("valid_to") != null);
    }

    private static ReportRow report(ResultSet rs) throws SQLException {
        return new ReportRow(
                rs.getLong("report_id"), rs.getLong("finding_id"), rs.getString("status"),
                rs.getString("source_hash"), rs.getString("source_snapshot"), rs.getString("prompt_version"),
                rs.getString("provider"), rs.getString("model_id"), rs.getString("output_json"),
                rs.getString("rendered_markdown"), rs.getString("edited_markdown"),
                time(rs, "requested_at"), time(rs, "started_at"), time(rs, "completed_at"),
                nullableInteger(rs, "input_tokens"), nullableInteger(rs, "output_tokens"),
                nullableLong(rs, "latency_ms"), rs.getString("error_code"), rs.getString("error_message"),
                rs.getLong("version"));
    }

    private static String time(ResultSet rs, String column) throws SQLException {
        OffsetDateTime value = rs.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant().toString();
    }

    private static Long nullableLong(ResultSet rs, String column) throws SQLException {
        long value = rs.getLong(column);
        return rs.wasNull() ? null : value;
    }

    private static Integer nullableInteger(ResultSet rs, String column) throws SQLException {
        int value = rs.getInt(column);
        return rs.wasNull() ? null : value;
    }

    public record InsertedReport(long reportId, boolean inserted) {
    }

    public record ClaimedReport(long reportId, String sourceSnapshotJson) {
    }

    public record ReportRow(
            long reportId, long findingId, String status, String sourceHash, String sourceSnapshotJson,
            String promptVersion, String provider, String modelId, String outputJson,
            String renderedMarkdown, String editedMarkdown, String requestedAt, String startedAt,
            String completedAt, Integer inputTokens, Integer outputTokens, Long latencyMs,
            String errorCode, String errorMessage, long version) {
    }

    public record EvidenceRow(
            long runtimeEventId, String source, String sourceEventId, String eventType, String ruleKey,
            String ruleVersion, String sourcePriority, String occurredAt, String receivedAt,
            Long processId, Long parentProcessId, String processExecutable, String processArgumentsJson,
            String parentExecutable, String userId, String targetType, String targetName, String operation,
            String normalizationStatus, String missingFieldsJson, String assetResolutionStatus,
            String handlingStatus, String clusterId, String namespace, String workloadKind,
            String workloadName, String podUid, String podName, String containerName, String image,
            String imageDigest, String nodeName, String serviceAccountName, boolean deleted) {
    }
}
