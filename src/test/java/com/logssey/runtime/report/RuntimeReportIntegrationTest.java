package com.logssey.runtime.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;

import com.logssey.runtime.ingest.FalcoRuleRegistry;
import com.logssey.runtime.ingest.FalcoRuntimeEventNormalizer;
import com.logssey.runtime.ingest.RuntimeIngestRepository;
import com.logssey.runtime.ingest.RuntimeIngestService;
import com.logssey.runtime.ingest.RuntimePayloadMasker;
import com.logssey.runtime.ingest.RuntimeRulePack;
import com.logssey.runtime.ingest.dto.FalcoEventEnvelope;
import com.logssey.runtime.query.RuntimeQueryRepository;
import com.logssey.runtime.query.RuntimeQueryService;
import com.logssey.runtime.query.RuntimeSensorHealthEvaluator;
import com.logssey.common.error.ApiException;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.json.JsonMapper;

class RuntimeReportIntegrationTest {

    private static final PostgreSQLContainer DB = new PostgreSQLContainer("postgres:16");
    private static JdbcTemplate jdbc;
    private static RuntimeReportService reports;
    private static long findingId;

    @BeforeAll
    static void startDatabase() throws Exception {
        DB.start();
        var dataSource = new DriverManagerDataSource(DB.getJdbcUrl(), DB.getUsername(), DB.getPassword());
        Flyway.configure().dataSource(dataSource).load().migrate();
        jdbc = new JdbcTemplate(dataSource);
        jdbc.update("""
                INSERT INTO dashboard_users (login_id, password_hash, display_name, role)
                VALUES ('report-admin', 'hash', 'Report Admin', 'ADMIN')
                """);

        var json = JsonMapper.builder().build();
        var rulePack = new RuntimeRulePack();
        var ingest = new RuntimeIngestService(
                new RuntimePayloadMasker(),
                new FalcoRuntimeEventNormalizer(new FalcoRuleRegistry(rulePack)),
                new RuntimeIngestRepository(JdbcClient.create(dataSource)),
                json,
                new TransactionTemplate(new DataSourceTransactionManager(dataSource)),
                262_144,
                300,
                Duration.ofDays(30));
        var ingested = ingest.ingestFalco(new FalcoEventEnvelope(
                "logssey-prod", null, "falco-json-0.1", json.readTree(event())), null);
        findingId = ingested.findingId();

        var reportRepository = new RuntimeReportRepository(JdbcClient.create(dataSource));
        var queryService = new RuntimeQueryService(
                new RuntimeQueryRepository(JdbcClient.create(dataSource)),
                new RuntimeSensorHealthEvaluator(Duration.ofMinutes(2), Duration.ofMinutes(5)),
                rulePack,
                3);
        var assembler = new RuntimeReportEvidenceAssembler(
                queryService, reportRepository, new RuntimeReportRedactor(new RuntimePayloadMasker()), json, 100);
        reports = new RuntimeReportService(
                reportRepository, assembler, new DeterministicRuntimeReportGenerator(),
                new RuntimeReportOutputValidator(), new RuntimeReportRenderer(), json);
    }

    @AfterAll
    static void stopDatabase() {
        DB.stop();
    }

    @Test
    void createsEvidenceGroundedReportAndReusesTheSameSnapshot() {
        var queued = reports.request(findingId, "report-admin");

        assertThat(queued.status()).isEqualTo("QUEUED");
        assertThat(queued.sourceSnapshot().evidence())
                .extracting(RuntimeReportEvidenceSnapshot.Evidence::evidenceId)
                .containsExactly("E-001");
        assertThat(queued.sourceSnapshot().evidence().getFirst().process().arguments())
                .noneMatch(value -> value.contains("top-secret"));

        jdbc.update("""
                UPDATE runtime_ai_reports
                SET status='RUNNING', started_at=clock_timestamp()-interval '10 minutes', attempt_count=1
                WHERE report_id=?
                """, queued.reportId());
        reports.recoverStale(180, 3);
        assertThat(reports.report(queued.reportId(), "report-admin").status()).isEqualTo("QUEUED");
        assertThat(jdbc.queryForObject(
                "SELECT count(*) FROM runtime_ai_report_events WHERE event_type='REQUEUED'", Long.class))
                .isEqualTo(1L);

        assertThat(reports.processNext()).isTrue();
        var completed = reports.report(queued.reportId(), "report-admin");
        assertThat(completed.status()).isEqualTo("SUCCEEDED");
        assertThat(completed.renderedMarkdown()).contains("[E-001]");
        assertThat(completed.output()).isNotNull();

        var duplicate = reports.request(findingId, "report-admin");
        assertThat(duplicate.reportId()).isEqualTo(queued.reportId());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM runtime_ai_reports", Long.class)).isEqualTo(1L);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM runtime_ai_report_evidence", Long.class)).isEqualTo(1L);

        assertThatThrownBy(() -> reports.report(queued.reportId(), "unknown-user"))
                .isInstanceOf(ApiException.class);
    }

    private static String event() {
        return """
                {
                  "uuid": "report-event-1",
                  "time": "2026-11-25T01:00:00Z",
                  "priority": "Warning",
                  "rule": "Logssey RUN-002 Service Process Shell",
                  "output_fields": {
                    "proc.name": "sh",
                    "proc.exepath": "/bin/sh",
                    "proc.pexepath": "/usr/bin/java",
                    "proc.cmdline": "sh -c token=top-secret",
                    "proc.pid": 100,
                    "proc.ppid": 10,
                    "user.uid": "1000",
                    "container.id": "container-report-1",
                    "container.name": "api",
                    "container.image.repository": "logssey/reused-api",
                    "container.image.tag": "demo",
                    "k8s.ns.name": "reused",
                    "k8s.pod.name": "reused-api-report",
                    "k8s.pod.uid": "pod-report-1",
                    "evt.hostname": "worker-a"
                  }
                }
                """;
    }
}
