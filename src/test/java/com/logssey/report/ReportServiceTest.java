package com.logssey.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import com.logssey.common.error.ApiException;
import com.logssey.common.error.ErrorCode;
import com.logssey.iac.query.IacQueryRepository;
import com.logssey.iac.query.IacQueryService;
import com.logssey.iac.report.IacReportChapterProvider;
import com.logssey.secret.access.SecretAccessService;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.postgresql.PostgreSQLContainer;

class ReportServiceTest {

    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:18.6");
    private static final LocalDate TODAY = LocalDate.now(ZoneId.of("Asia/Seoul"));
    private static final String HOPS = """
            [{"kind":"Internet","id":"internet","name":"internet"},
             {"kind":"AWSEC2Instance","id":"i-0abc123","name":"i-0abc123"},
             {"kind":"AWSRole","id":"arn:aws:iam::111122223333:role/node","name":"logssey-prod-role-node"},
             {"kind":"AWSSecretsManagerSecret","id":"arn:aws:secretsmanager:ap-northeast-1:111122223333:secret:prod/db","name":"prod/db"}]
            """;
    private static DriverManagerDataSource datasource;
    private static JdbcTemplate jdbc;
    private final AtomicReference<String> sentRequest = new AtomicReference<>();
    private final java.util.concurrent.atomic.AtomicInteger findingCalls = new java.util.concurrent.atomic.AtomicInteger();

    @BeforeAll
    static void startDatabase() {
        POSTGRES.start();
        datasource = new DriverManagerDataSource(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
        Flyway.configure().dataSource(datasource).load().migrate();
        jdbc = new JdbcTemplate(datasource);
    }

    @AfterAll
    static void stopDatabase() {
        POSTGRES.stop();
    }

    @BeforeEach
    void reset() {
        jdbc.execute("TRUNCATE report_audit_events, report_finding_advice, report_snapshots, iac_run_path_changes, iac_attack_paths, iac_findings, "
                + "iac_jobs, iac_runs, iac_repos, iac_data_assets, dashboard_users RESTART IDENTITY CASCADE");
        jdbc.update("INSERT INTO dashboard_users (login_id, password_hash, display_name, role) VALUES ('admin', 'h', '관리자', 'ADMIN')");
        jdbc.update("INSERT INTO secret_role_grants (user_id, role, granted_by_user_id, grant_source) VALUES (1, 'SECURITY', 1, 'MANUAL')");
        jdbc.update("INSERT INTO iac_data_assets (arn, kind, tier) VALUES ('arn:aws:secretsmanager:ap-northeast-1:111122223333:secret:prod/db', 'SECRET', 1)");
        jdbc.update("INSERT INTO iac_jobs (kind, trigger_type, status, finished_at) VALUES ('COLLECT_GRAPH', 'SCHEDULED', 'SUCCEEDED', now() - interval '1 hour')");
        jdbc.update("""
                INSERT INTO iac_attack_paths (fingerprint, entry, target_data_asset_id, tier, severity, environment,
                                              hops, length, status, first_seen_at, last_seen_at)
                VALUES ('p1', 'internet', 1, 1, 'CRITICAL', 'PROD', ?::jsonb, 3, 'OPEN', now() - interval '20 days', now())
                """, HOPS);
    }

    /** AI 는 받은 요청만 기록하고 고정된 추천을 돌려준다 */
    private ReportAdvisor fakeAdvisor() {
        return new ReportAdvisor() {
            public boolean enabled() {
                return true;
            }

            public ReportAdvice advise(ReportChapter chapter, String request) {
                sentRequest.set(request);
                return new ReportAdvice(ReportAdvice.GENERATED, null, "claude-opus-5-5", request, List.of("IMDSv2 강제부터"),
                        List.of(new ReportAdvice.Item("IMDSv2 강제", "자격 증명 탈취 차단", List.of("변수 변경", "plan 확인"))),
                        OffsetDateTime.now());
            }

            public ReportAdvice adviseFinding(ReportPart part, ReportFinding finding, List<ReportChapter.Remediation> actions,
                                              String request) {
                findingCalls.incrementAndGet();
                return new ReportAdvice(ReportAdvice.GENERATED, null, "claude-opus-5-5", request, List.of(finding.id() + " 대응"),
                        List.of(new ReportAdvice.Item("건별 조치", "이 경로를 끊는다", List.of("a", "b"))), OffsetDateTime.now());
            }
        };
    }

    private ReportService service(ReportChapterProvider... extra) {
        var providers = new ArrayList<ReportChapterProvider>(
                List.of(new IacReportChapterProvider(new IacQueryService(new IacQueryRepository(jdbc)))));
        providers.addAll(List.of(extra));
        return new ReportService(new ReportRepository(jdbc), providers, fakeAdvisor(), new DataSourceTransactionManager(datasource), new SecretAccessService(jdbc));
    }

    private static ReportDtos.CreateRequest request(String name, List<String> parts, String ai) {
        return new ReportDtos.CreateRequest(name, TODAY.minusDays(30), TODAY, parts, ai);
    }

    @Test
    void 접근할_수_없는_시크릿이_최근_50개를_차지해도_다른_리포트를_찾는다() {
        var service = service();
        long iacId = service.create(request(null, List.of("IAC"), null), "admin").reportIds().getFirst();
        var chapter = new ReportChapter(ReportPart.SECRET, OffsetDateTime.now(), "시크릿", "항목", null,
                List.of(), java.util.Map.of(), List.of(), List.of(), List.of(), List.of(), null, null, null);
        var secret = ReportComposer.compose("시크릿", TODAY.minusDays(1), TODAY, OffsetDateTime.now().plusMinutes(1),
                "관리자", chapter, ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null));
        var repository = new ReportRepository(jdbc);
        for (int i = 0; i < 55; i++) repository.insert(secret, 1L);

        assertThat(service.list("admin")).hasSize(50).allMatch(item -> item.part() == ReportPart.SECRET);
        jdbc.update("UPDATE secret_role_grants SET revoked_at = now() WHERE user_id = 1 AND role = 'SECURITY'");
        assertThat(service.list("admin")).extracting(ReportDtos.ListItem::reportId).containsExactly(iacId);
    }

    @Test
    void 파트_리포트는_4개_절로_만들고_이름에_파트명을_붙인다() {
        var service = service();

        long id = service.create(request(null, List.of("IAC"), "배포 전 끝내야 함"), "admin").reportIds().getFirst();
        var c = service.get(id, "admin").content();

        assertThat(c.name()).isEqualTo("[IaC 보안] 보안 리포트 " + TODAY.minusDays(30) + " ~ " + TODAY);
        assertThat(c.part()).isEqualTo(ReportPart.IAC);
        assertThat(c.overview().connected()).isTrue();
        // 1 발견된 취약점
        assertThat(c.vulnerabilities().findings()).singleElement().satisfies(f -> {
            assertThat(f.location()).isEqualTo("인터넷 → EC2 → 역할 → 시크릿");
            assertThat(f.dueDefault()).isTrue();
        });
        assertThat(c.vulnerabilities().overdue()).isEqualTo(1);
        // 2 조치 방안: 규칙 조치 + AI 추천 (입력창 내용이 그대로 전달됨)
        assertThat(c.remediation().actions()).extracting(ReportContent.Action::title)
                .contains("EC2 메타데이터를 IMDSv2로만 받기", "역할의 시크릿 읽기 범위 좁히기");
        assertThat(c.remediation().actions().getFirst().rank()).isEqualTo(1);
        assertThat(c.remediation().actions().getFirst().findingIds()).containsExactly("IAC-P1");
        assertThat(c.remediation().advice().status()).isEqualTo(ReportAdvice.GENERATED);
        assertThat(sentRequest.get()).isEqualTo("배포 전 끝내야 함");
        // 3 처리 우선순위
        assertThat(c.priorities()).singleElement().satisfies(p -> {
            assertThat(p.rank()).isEqualTo(1);
            assertThat(p.overdue()).isTrue();
        });
        // 4 부록
        assertThat(c.appendix().links()).extracting(ReportChapter.Link::url).contains("/iac");
        assertThat(service.list("admin")).singleElement().satisfies(item -> {
            assertThat(item.part()).isEqualTo(ReportPart.IAC);
            assertThat(item.critical()).isEqualTo(1);
        });
    }

    @Test
    void 파트를_여러_개_고르면_파트마다_리포트를_만든다() {
        ReportChapterProvider runtime = new ReportChapterProvider() {
            public ReportPart part() {
                return ReportPart.RUNTIME;
            }

            public ReportChapter chapter(OffsetDateTime from, OffsetDateTime to, String loginId) {
                return new ReportChapter(ReportPart.RUNTIME, OffsetDateTime.now(), "런타임", "Finding", null, List.of(),
                        java.util.Map.of(), List.of(), List.of(), List.of(), List.of(), null, null, null);
            }
        };
        var service = service(runtime);

        var ids = service.create(request("11월 점검", List.of("RUNTIME", "IAC"), null), "admin").reportIds();

        assertThat(ids).hasSize(2);
        assertThat(service.list("admin")).extracting(ReportDtos.ListItem::name)
                .containsExactlyInAnyOrder("[IaC 보안] 11월 점검", "[런타임 보안] 11월 점검");
    }

    @Test
    void 장을_아직_제공하지_않는_파트는_데이터_연결_전_리포트로_만들고_AI_에_보내지_않는다() {
        var service = service();

        long id = service.create(request(null, List.of("SECRET"), "참고"), "admin").reportIds().getFirst();
        var c = service.get(id, "admin").content();

        assertThat(c.name()).startsWith("[시크릿] 보안 리포트");
        assertThat(c.overview().connected()).isFalse();
        assertThat(c.overview().stale()).as("연결 전은 기준 시각 경고를 띄우지 않는다").isFalse();
        assertThat(service.list("admin")).singleElement().satisfies(item -> assertThat(item.connected()).isFalse());
        assertThat(new String(service.print(id, "admin").content(), StandardCharsets.UTF_8))
                .contains("처리 우선순위", "발견된 취약점", "공통 조치 방안", "데이터 연결 전이라 비어 있습니다")
                .doesNotContain("처리할 취약점이 없습니다");
        assertThat(c.vulnerabilities().findings()).isEmpty();
        assertThat(c.priorities()).isEmpty();
        assertThat(c.remediation().advice().reason()).isEqualTo("PART_NOT_CONNECTED");
        assertThat(sentRequest.get()).as("AI 호출 없음").isNull();
        assertThat(service.options("admin").connectedParts()).containsExactly(ReportPart.IAC);
    }

    @Test
    void 스냅샷은_이후_변경과_상관없이_같은_숫자를_보여준다() {
        var service = service();
        long id = service.create(request(null, List.of("IAC"), null), "admin").reportIds().getFirst();

        jdbc.update("UPDATE iac_attack_paths SET status = 'CLOSED'");

        assertThat(service.get(id, "admin").content().overview().keyMetric().value()).isEqualTo(1);
    }

    @Test
    void 인쇄용_HTML은_4개_절이고_식별자가_없다() {
        var service = service();
        long id = service.create(request(null, List.of("IAC"), null), "admin").reportIds().getFirst();

        var html = new String(service.print(id, "admin").content(), StandardCharsets.UTF_8);

        assertThat(html).contains("인터넷 → EC2 → 역할 → 시크릿", "IMDSv2 강제");
        assertThat(html.indexOf("처리 우선순위")).as("우선순위가 맨 앞").isLessThan(html.indexOf("발견된 취약점"));
        assertThat(html.indexOf("발견된 취약점")).isLessThan(html.indexOf("<h2>공통 조치 방안"));
        assertThat(html)
                .doesNotContain("111122223333", "i-0abc123", "prod/db", "logssey-prod-role-node", "arn:aws");
    }

    @Test
    void 건별_AI_대응_방법은_한_번_만들어_리포트에_붙고_인쇄본에도_실린다() {
        var service = service();
        long id = service.create(request(null, List.of("IAC"), "운영 중단 없이"), "admin").reportIds().getFirst();

        var first = service.adviseFinding(id, "IAC-P1", "admin");
        var again = service.adviseFinding(id, "IAC-P1", "admin");

        assertThat(first.points()).containsExactly("IAC-P1 대응");
        assertThat(first.request()).as("리포트를 만들 때 적은 요청을 함께 쓴다").isEqualTo("운영 중단 없이");
        assertThat(again.points()).isEqualTo(first.points());
        assertThat(findingCalls.get()).as("두 번째는 저장된 것을 돌려준다").isEqualTo(1);
        assertThat(service.get(id, "admin").findingAdvice()).containsOnlyKeys("IAC-P1");
        assertThat(new String(service.print(id, "admin").content(), StandardCharsets.UTF_8)).contains("건별 AI 대응 방법", "IAC-P1 대응");
        assertThatThrownBy(() -> service.adviseFinding(id, "IAC-P999", "admin"))
                .isInstanceOfSatisfying(ApiException.class, e -> assertThat(e.errorCode()).isEqualTo(ErrorCode.NOT_FOUND));

        service.delete(id, "admin");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM report_finding_advice", Integer.class)).isZero();
    }

    @Test
    void 건별_요청에는_그_건의_끊을_지점에_해당하는_조치만_보낸다() {
        var finding = new ReportFinding("IAC-P1", "t", "CRITICAL", null, null, null, null, null, null, false, null,
                "끊을 지점: EC2 메타데이터를 IMDSv2로만 받기 또는 역할의 시크릿 읽기 범위 좁히기", null);
        var actions = List.of(new ReportContent.Action(1, "EC2 메타데이터를 IMDSv2로만 받기", "h", null, null, List.of("IAC-P1")),
                new ReportContent.Action(2, "역할의 시크릿 읽기 범위 좁히기", "h", null, null, List.of("IAC-P1", "IAC-P2")),
                new ReportContent.Action(3, "State 버킷 읽기 주체 줄이기", "h", null, null, List.of()));

        assertThat(ReportService.relatedActions(finding, actions)).extracting(ReportChapter.Remediation::title)
                .containsExactly("EC2 메타데이터를 IMDSv2로만 받기", "역할의 시크릿 읽기 범위 좁히기");
    }

    @Test
    void 삭제하면_목록과_보기에서_사라지고_기록은_남는다() {
        var service = service();
        long id = service.create(request(null, List.of("IAC"), null), "admin").reportIds().getFirst();
        service.get(id, "admin");

        service.delete(id, "admin");

        assertThat(service.list("admin")).isEmpty();
        assertThatThrownBy(() -> service.get(id, "admin"))
                .isInstanceOfSatisfying(ApiException.class, e -> assertThat(e.errorCode()).isEqualTo(ErrorCode.NOT_FOUND));
        assertThatThrownBy(() -> service.delete(id, "admin")).isInstanceOf(ApiException.class);
        assertThat(jdbc.queryForObject("SELECT content::text FROM report_snapshots WHERE report_id = ?", String.class, id))
                .as("본문은 비운다").isEqualTo("{}");
        assertThat(jdbc.queryForList("SELECT event_type FROM report_audit_events ORDER BY event_id", String.class))
                .containsExactly("CREATED", "VIEWED", "DELETED");
    }

    @Test
    void 잘못된_요청과_관리자가_아닌_사용자를_막는다() {
        var service = service();

        assertThatThrownBy(() -> service.create(new ReportDtos.CreateRequest(null, TODAY, TODAY.plusDays(1), List.of("IAC"), null), "admin"))
                .isInstanceOfSatisfying(ApiException.class, e -> assertThat(e.errorCode()).isEqualTo(ErrorCode.INVALID_INPUT));
        assertThatThrownBy(() -> service.create(request(null, List.of(), null), "admin")).isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> service.create(request(null, List.of("NETWORK"), null), "admin")).isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> service.list("nobody"))
                .isInstanceOfSatisfying(ApiException.class, e -> assertThat(e.errorCode()).isEqualTo(ErrorCode.FORBIDDEN));
    }

    /** 열 때마다 현재 값을 돌려주는 시크릿 장. grade 를 바꾸면 다음 보기에 반영된다 */
    private ReportChapterProvider liveSecret(AtomicReference<String> grade, java.util.concurrent.atomic.AtomicInteger calls,
                                             java.util.concurrent.atomic.AtomicBoolean fail) {
        return new ReportChapterProvider() {
            public ReportPart part() {
                return ReportPart.SECRET;
            }

            public ReportChapter chapter(OffsetDateTime from, OffsetDateTime to, String loginId) {
                calls.incrementAndGet();
                if (fail.get()) throw new ApiException(ErrorCode.EVIDENCE_REQUIRED);
                var finding = new ReportFinding("SECRET-F1", "시크릿 노출 의심 항목 1", grade.get(), "조치 검토 필요", null, null,
                        "근거", null, null, false, null, "노출 의심 시크릿 검토 및 교체", "/secrets");
                return new ReportChapter(ReportPart.SECRET, OffsetDateTime.now(), "운영 기준 " + grade.get(), "항목", null,
                        List.of(), java.util.Map.of(grade.get(), 1L), List.of(finding), List.of(), List.of(), List.of(),
                        null, null, null);
            }
        };
    }

    @Test
    void 시크릿_리포트는_열_때마다_최신_값으로_다시_계산해_저장한다() {
        var grade = new AtomicReference<>("HIGH");
        var calls = new java.util.concurrent.atomic.AtomicInteger();
        var service = service(liveSecret(grade, calls, new java.util.concurrent.atomic.AtomicBoolean()));
        long id = service.create(request(null, List.of("SECRET"), "참고"), "admin").reportIds().getFirst();
        service.adviseFinding(id, "SECRET-F1", "admin");

        var same = service.get(id, "admin");
        assertThat(same.live()).isTrue();
        assertThat(same.content().overview().headline()).isEqualTo("운영 기준 HIGH");
        assertThat(same.findingAdvice()).containsKey("SECRET-F1");

        grade.set("MEDIUM");
        var changed = service.get(id, "admin");
        assertThat(calls).hasValue(3);
        assertThat(changed.content().overview().headline()).isEqualTo("운영 기준 MEDIUM");
        assertThat(changed.content().vulnerabilities().severityCounts()).containsEntry("MEDIUM", 1L).doesNotContainKey("HIGH");
        // 항목 내용이 바뀌면 예전 값으로 만든 AI 대응 방법은 지우고, 전체 AI 추천은 처음 만든 것을 그대로 둔다
        assertThat(changed.findingAdvice()).doesNotContainKey("SECRET-F1");
        assertThat(changed.content().remediation().advice().points()).containsExactly("IMDSv2 강제부터");
        assertThat(changed.content().name()).isEqualTo(same.content().name());
        // 인쇄도 마지막으로 연 값이다
        String html = new String(service.print(id, "admin").content(), StandardCharsets.UTF_8);
        assertThat(html).contains("운영 기준 MEDIUM").contains("계산 시각").contains("열 때마다 최신 값으로 다시 계산");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM report_audit_events WHERE report_id = ? AND event_type = 'VIEWED'",
                Long.class, id)).isEqualTo(2L);
    }

    @Test
    void 시크릿_리포트는_하나만_두고_새로_만들면_기존_리포트를_덮어쓴다() {
        var service = service(liveSecret(new AtomicReference<>("HIGH"), new java.util.concurrent.atomic.AtomicInteger(),
                new java.util.concurrent.atomic.AtomicBoolean()));
        // 예전에 여러 개 만들어 둔 시크릿 리포트
        long older = service.create(request("예전", List.of("SECRET"), null), "admin").reportIds().getFirst();
        var repository = new ReportRepository(jdbc);
        long first = repository.insert(repository.find(older).orElseThrow().content(), 1L);
        jdbc.update("UPDATE report_snapshots SET created_at = created_at + interval '1 minute' WHERE report_id = ?", first);
        service.adviseFinding(first, "SECRET-F1", "admin");
        long iac = service.create(request(null, List.of("IAC"), null), "admin").reportIds().getFirst();

        long again = service.create(new ReportDtos.CreateRequest("새 이름", TODAY.minusDays(7), TODAY, List.of("SECRET"), null), "admin")
                .reportIds().getFirst();

        assertThat(again).isEqualTo(first);
        var detail = service.get(again, "admin");
        assertThat(detail.content().name()).isEqualTo("새 이름");
        assertThat(detail.content().periodFrom()).isEqualTo(TODAY.minusDays(7));
        assertThat(detail.findingAdvice()).isEmpty();
        assertThat(service.list("admin")).extracting(ReportDtos.ListItem::reportId).containsExactlyInAnyOrder(first, iac);
        assertThat(jdbc.queryForObject("SELECT deleted_at IS NOT NULL FROM report_snapshots WHERE report_id = ?", Boolean.class, older)).isTrue();
        // 시크릿이 아닌 파트는 만들 때마다 새로 쌓인다
        long iac2 = service.create(request(null, List.of("IAC"), null), "admin").reportIds().getFirst();
        assertThat(iac2).isNotEqualTo(iac);
    }

    @Test
    void 시크릿_리포트를_다시_계산할_수_없으면_저장된_스냅샷을_보여_준다() {
        var fail = new java.util.concurrent.atomic.AtomicBoolean();
        var service = service(liveSecret(new AtomicReference<>("HIGH"), new java.util.concurrent.atomic.AtomicInteger(), fail));
        long id = service.create(request(null, List.of("SECRET"), null), "admin").reportIds().getFirst();
        fail.set(true);

        var detail = service.get(id, "admin");
        assertThat(detail.live()).isFalse();
        assertThat(detail.content().overview().headline()).isEqualTo("운영 기준 HIGH");
    }

    @Test
    void 시크릿이_아닌_리포트는_열어도_만든_시각의_스냅샷이다() {
        var service = service();
        long id = service.create(request(null, List.of("IAC"), null), "admin").reportIds().getFirst();
        var before = service.get(id, "admin");

        jdbc.update("DELETE FROM iac_attack_paths");
        var after = service.get(id, "admin");
        assertThat(after.live()).isFalse();
        assertThat(after.content().vulnerabilities().findings()).isEqualTo(before.content().vulnerabilities().findings());
        String html = new String(service.print(id, "admin").content(), StandardCharsets.UTF_8);
        assertThat(html).contains("생성 시각").doesNotContain("계산 시각");
    }
}
