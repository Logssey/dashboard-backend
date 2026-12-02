package com.logssey.secret.query;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.logssey.common.error.ApiException;
import com.logssey.common.error.ErrorCode;
import com.logssey.overview.*;
import com.logssey.secret.access.*;
import com.logssey.secret.closure.SecretClosureService;
import com.logssey.secret.command.SecretCommandExecutor;
import com.logssey.report.ReportChapter;
import com.logssey.secret.report.SecretReportChapterProvider;
import com.logssey.secret.response.SecretLocationWorkflow;
import com.logssey.secret.risk.SecretRiskQueryService;
import com.logssey.secret.snapshot.SecretReadSnapshots;
import com.logssey.secret.testing.SecretTestPostgres;
import java.time.OffsetDateTime;
import java.util.*;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.*;
import tools.jackson.databind.json.JsonMapper;

class SecretOverviewProjectionIntegrationTest {
  static final SecretTestPostgres DB=new SecretTestPostgres();
  static JdbcTemplate jdbc; static DataSourceTransactionManager tm;
  SecretOverviewProjection projection; OverviewService overview; SecretClosureService closure; SecretRiskQueryService risk;
  long security,connection,scope;
  @BeforeAll static void start() {
    DB.start(); var ds=new DriverManagerDataSource(DB.getJdbcUrl(),DB.getUsername(),DB.getPassword());
    Flyway.configure().dataSource(ds).load().migrate(); jdbc=new JdbcTemplate(ds); tm=new DataSourceTransactionManager(ds);
  }
  @AfterAll static void stop(){ DB.stop(); }
  @BeforeEach void setup() {
    jdbc.execute("TRUNCATE dashboard_users,secret_connections,detection_events,assets RESTART IDENTITY CASCADE");
    security=user("security"); user("outsider");
    connection=connection(); scope=scope(connection,"PRODUCTION"); grant(connection);
    var access=new SecretAccessService(jdbc);
    var snapshots=new SecretReadSnapshots(jdbc,JsonMapper.builder().build());
    var workflow=new SecretLocationWorkflow(jdbc,access,new SecretCommandExecutor(jdbc,tm),snapshots);
    risk=mock(SecretRiskQueryService.class);
    when(risk.occurrenceRisks(anyLong(),anyCollection())).thenReturn(Map.of());
    closure=mock(SecretClosureService.class);
    projection=new SecretOverviewProjection(access,new SecretLocationRepository(jdbc),workflow,risk,closure);
    overview=new OverviewService(new OverviewQueryRepository(JdbcClient.create(jdbc.getDataSource())),projection);
  }
  @Test void currentAuthorizedCasesAcrossAllOriginsCountOnceAndUnknownStaysUnknown() {
    long visible=fixture(connection,scope,"PRODUCTION");
    long hidden=connection(); fixture(hidden,scope(hidden,"PRODUCTION"),"PRODUCTION");
    long test=connection(); grant(test); long testCase=fixture(test,scope(test,"TEST"),"TEST");
    long unclassified=connection(); grant(unclassified);
    long unclassifiedCase=fixture(unclassified,scope(unclassified,"UNCLASSIFIED"),"UNCLASSIFIED");
    // A newer test observation must never become the data-as-of time of an operational report.
    jdbc.update("UPDATE secret_occurrences SET last_seen_at=now()+interval '1 day' WHERE occurrence_id=(SELECT opening_occurrence_id FROM secret_response_cases WHERE case_id=?)",testCase);
    jdbc.update("INSERT INTO secret_occurrences(credential_set_id,connection_id,scope_id,source_object_ref,location_key,environment,exposure_status,exposure_range,presence_status,first_seen_at,last_seen_at) SELECT credential_set_id,connection_id,scope_id,'private-path','L2','UNKNOWN','ABNORMAL','UNKNOWN','PRESENT',now(),now() FROM secret_occurrences WHERE occurrence_id=(SELECT opening_occurrence_id FROM secret_response_cases WHERE case_id=?)",visible);
    jdbc.update("INSERT INTO secret_case_occurrences(case_id,occurrence_id,credential_set_id) SELECT ?,max(occurrence_id),credential_set_id FROM secret_occurrences WHERE credential_set_id=(SELECT credential_set_id FROM secret_response_cases WHERE case_id=?) GROUP BY credential_set_id",visible,visible);
    var result=projection.read("security","ALL");
    assertThat(result.cases()).hasSize(3); assertThat(result.unassessedCount()).isEqualTo(3);
    assertThat(result.cases()).extracting(SecretOverviewProjection.Case::id)
        .containsExactlyInAnyOrder(visible,testCase,unclassifiedCase);
    assertThat(result.cases()).extracting(SecretOverviewProjection.Case::caseOrigin)
        .containsExactlyInAnyOrder("PRODUCTION","TEST","UNCLASSIFIED");
    assertThat(result.cases().getFirst().environment()).isEqualTo("UNKNOWN");
    assertThat(result.cases().getFirst().severity()).isEqualTo("UNASSESSED");
    var production=projection.readProduction("security","ALL");
    var productionObserved=jdbc.queryForObject("SELECT max(last_seen_at) FROM secret_occurrences WHERE scope_id=?",OffsetDateTime.class,scope).toInstant();
    assertThat(production.cases()).extracting(SecretOverviewProjection.Case::id).containsExactly(visible);
    assertThat(production.cases()).extracting(SecretOverviewProjection.Case::caseOrigin).containsExactly("PRODUCTION");
    assertThat(production.lastObservedAt()).isEqualTo(productionObserved);
    assertThat(result.lastObservedAt()).isAfter(production.lastObservedAt());
    assertThat(projection.read("security","PROD").cases()).isEmpty();
    jdbc.update("UPDATE secret_occurrences SET environment='PROD' WHERE occurrence_id=(SELECT opening_occurrence_id FROM secret_response_cases WHERE case_id=?)",unclassifiedCase);
    assertThat(projection.read("security","PROD").cases()).extracting(SecretOverviewProjection.Case::id).containsExactly(unclassifiedCase);
    var summary=overview.getSummary(EnvironmentFilter.ALL,"security");
    assertThat(summary.secretIntegration().origin()).isEqualTo("ALL");
    assertThat(summary.secretIntegration().total()).isEqualTo(3);
    assertThat(summary.totalCount()).isEqualTo(3);
    assertThat(overview.getPriorityFindings(EnvironmentFilter.ALL,10,"security").items())
        .extracting(p->p.detailPath()).containsExactlyInAnyOrder(
            "/secrets/cases/"+visible+"?origin=PRODUCTION",
            "/secrets/cases/"+testCase+"?origin=TEST",
            "/secrets/cases/"+unclassifiedCase+"?origin=UNCLASSIFIED");
    assertThat(projection.read("outsider","ALL")).satisfies(r->{assertThat(r.status()).isEqualTo("NOT_AUTHORIZED");assertThat(r.lastObservedAt()).isNull();});
    jdbc.update("UPDATE secret_role_grants SET revoked_at=now() WHERE user_id=?",security);
    assertThat(projection.read("security","ALL").cases()).isEmpty();
  }
  @Test void commonCountsLinksAndTrendComposeWithoutWritingLegacyEvents() {
    long id=fixture(connection,scope,"PRODUCTION");
    event("CONFIGURATION","HIGH");event("SECRETS","CRITICAL");
    var summary=overview.getSummary(EnvironmentFilter.ALL,"security");
    assertThat(summary.totalCount()).isEqualTo(2);assertThat(summary.securityScore()).isEqualTo(99);
    assertThat(summary.secretIntegration().unassessedCount()).isEqualTo(1);
    assertThat(summary.secretIntegration().origin()).isEqualTo("ALL");
    assertThat(summary.lastCollectedAt()).isNotNull();
    var priority=overview.getPriorityFindings(EnvironmentFilter.ALL,4,"security");
    assertThat(priority.unreviewedCount()).isEqualTo(2);
    var secret=priority.items().stream().filter(p->"SECRET_CASE".equals(p.sourceType())).findFirst().orElseThrow();
    assertThat(secret.eventId()).isNull();assertThat(secret.sourceId()).isEqualTo(id);
    assertThat(secret.detailPath()).isEqualTo("/secrets/cases/"+id+"?origin=PRODUCTION");
    assertThat(secret.environment()).isEqualTo("UNKNOWN");
    assertThat(overview.getRiskTrend(EnvironmentFilter.ALL,1,"security").days().getFirst()).satisfies(d->{assertThat(d.total()).isEqualTo(2);assertThat(d.high()).isEqualTo(1);assertThat(d.unassessed()).isEqualTo(1);});
    assertThat(jdbc.queryForObject("SELECT count(*) FROM detection_events",Long.class)).isEqualTo(2);
    assertThat(overview.getSummary(EnvironmentFilter.ALL,"outsider").secretIntegration()).satisfies(s->{assertThat(s.status()).isEqualTo("NOT_AUTHORIZED");assertThat(s.total()).isNull();});
  }
  @Test void acceptedRiskDoesNotAppearAsAnOpenActionAndEmptyTimestampIsNotServerStartup() {
    assertThat(overview.getSummary(EnvironmentFilter.ALL,"security").lastCollectedAt()).isNull();
    long id=fixture(connection,scope,"PRODUCTION");
    when(closure.riskAcceptanceDeadline(id,"security")).thenReturn(OffsetDateTime.now().plusHours(1));
    assertThat(overview.getSummary(EnvironmentFilter.ALL,"security").totalCount()).isEqualTo(1);
    assertThat(overview.getPriorityFindings(EnvironmentFilter.ALL,4,"security").items()).isEmpty();
    assertThat(overview.getSummary(EnvironmentFilter.ALL,"security").unreviewedCount()).isZero();
  }
  @Test void secretReportUsesOnlyProductionCasesAndProductionObservation() {
    grantGlobal();
    long productionCase=fixture(connection,scope,"PRODUCTION");
    long testConnection=connection();
    long testCase=fixture(testConnection,scope(testConnection,"TEST"),"TEST");
    long unclassifiedConnection=connection();
    long unclassifiedCase=fixture(unclassifiedConnection,scope(unclassifiedConnection,"UNCLASSIFIED"),"UNCLASSIFIED");
    jdbc.update("UPDATE secret_occurrences SET last_seen_at=now()+interval '1 day' WHERE occurrence_id IN (SELECT opening_occurrence_id FROM secret_response_cases WHERE case_id IN (?,?))",testCase,unclassifiedCase);
    var expectedObserved=jdbc.queryForObject("SELECT last_seen_at FROM secret_occurrences WHERE occurrence_id=(SELECT opening_occurrence_id FROM secret_response_cases WHERE case_id=?)",OffsetDateTime.class,productionCase);
    var chapter=new SecretReportChapterProvider(new SecretAccessService(jdbc),projection)
        .chapter(OffsetDateTime.now().minusDays(1),OffsetDateTime.now().plusDays(1),"security");
    assertThat(chapter.keyMetric().value()).isEqualTo(1);
    assertThat(chapter.severityCounts()).containsEntry("UNASSESSED",1L);
    assertThat(chapter.findings()).hasSize(1);
    assertThat(chapter.dataAsOf().toInstant()).isEqualTo(expectedObserved.toInstant());
  }
  @Test void secretReportSignalsSeeEveryOriginAndScanBlindSpotsWithoutNames() {
    grantGlobal();
    fixture(connection,scope,"PRODUCTION");
    long unclassifiedConnection=connection();
    long stoppedScope=scope(unclassifiedConnection,"UNCLASSIFIED");
    fixture(unclassifiedConnection,stoppedScope,"UNCLASSIFIED");
    // 검사 대상에서 빠진 저장소: 마지막 관측 상태로 멈춘다
    jdbc.update("UPDATE secret_connection_scopes SET enabled=false WHERE scope_id=?",stoppedScope);
    var access=new SecretAccessService(jdbc);
    var signals=new com.logssey.secret.report.SecretReportSignals(new SecretLocationRepository(jdbc),jdbc,
        new com.logssey.secret.connection.SecretCoverageService(jdbc,access));
    var chapter=new SecretReportChapterProvider(access,projection,signals)
        .chapter(OffsetDateTime.now().minusDays(1),OffsetDateTime.now().plusDays(1),"security");
    assertThat(chapter.keyMetric().value()).isEqualTo(1);
    var stopped=chapter.signals().stream().filter(x -> x.label().equals("검사가 멈춘 위치")).findFirst().orElseThrow();
    assertThat(stopped.found()).isTrue();
    assertThat(stopped.origins()).isEqualTo("미분류 1");
    var stale=chapter.signals().stream().filter(x -> x.label().equals("끝까지 성공한 검사 없음")).findFirst().orElseThrow();
    assertThat(stale.found()).isTrue();
    assertThat(chapter.headline()).isEqualTo("운영 기준 조치 검토 1건 · 미평가 1건");
    // 운영 케이스 조치가 먼저, 검사 신뢰도 조치가 뒤에 온다
    assertThat(chapter.remediations()).extracting(ReportChapter.Remediation::title)
        .containsSubsequence("노출 의심 시크릿 검토 및 교체","검사가 멈춘 대상 다시 검사하기");
    assertThat(chapter.verdict()).isNotNull();
    assertThat(chapter.verdict().title()).isNotBlank();
    // 결론이 검사 신뢰도를 말하므로 0건 안내를 반복하지 않는다 (여기서는 1건이라 원래도 없음)
    assertThat(chapter.note()).isNull();
    assertThat(chapter.toString()).doesNotContain("private-path");
  }
  @Test void secretReportShowsProvisionalGradesOutsideProductionApartFromOperationalCounts() {
    grantGlobal();
    long productionCase=fixture(connection,scope,"PRODUCTION");
    long unclassifiedConnection=connection();
    long unclassifiedCase=fixture(unclassifiedConnection,scope(unclassifiedConnection,"UNCLASSIFIED"),"UNCLASSIFIED");
    long testConnection=connection();
    long testCase=fixture(testConnection,scope(testConnection,"TEST"),"TEST");
    // 모든 위치가 severity-v3 잠정 High 로 평가된 상태
    when(risk.occurrenceRisks(anyLong(),anyCollection())).thenAnswer(call -> {
      var result=new HashMap<Long,Map<String,Object>>();
      for (Object id : (Collection<?>) call.getArgument(1)) result.put((Long) id, Map.of(
          "latestAutomaticAssessment", Map.of("assessmentStatus","ASSESSED","severity","HIGH"),
          "effectiveAssessment", Map.of("severity","HIGH","held",false,"provisional",true)));
      return result;
    });
    assertThat(projection.read("security","ALL").cases()).hasSize(3).allSatisfy(c -> {
      assertThat(c.severity()).isEqualTo("HIGH");
      assertThat(c.provisional()).isTrue();
    });
    assertThat(projection.readOutsideProduction("security","ALL").cases()).extracting(SecretOverviewProjection.Case::id)
        .containsExactlyInAnyOrder(unclassifiedCase,testCase);

    var chapter=new SecretReportChapterProvider(new SecretAccessService(jdbc),projection)
        .chapter(OffsetDateTime.now().minusDays(1),OffsetDateTime.now().plusDays(1),"security");
    assertThat(chapter.headline()).isEqualTo("운영 기준 조치 검토 1건 · 미평가 0건");
    assertThat(chapter.severityCounts()).containsEntry("HIGH",1L);
    assertThat(chapter.findings()).singleElement().satisfies(f -> assertThat(f.severity()).isEqualTo("HIGH"));
    var outside=chapter.signals().stream().filter(x -> x.label().equals("운영 외 출처의 위험도 판정")).findFirst().orElseThrow();
    assertThat(outside.found()).isTrue();
    assertThat(outside.count()).isEqualTo(2);
    assertThat(outside.origins()).isEqualTo("테스트 1 · 미분류 1");
    assertThat(outside.meaning()).startsWith("High 2건.");
    // 잠정 등급도 리포트에는 잠정 표시 없이 싣는다
    assertThat(chapter.toString()).doesNotContain("잠정");
    assertThat(chapter.toString()).doesNotContain("private-path");
  }
  @Test void testOnlyObservationCannotGenerateAProductionReport() {
    grantGlobal();
    long testConnection=connection();
    fixture(testConnection,scope(testConnection,"TEST"),"TEST");
    var provider=new SecretReportChapterProvider(new SecretAccessService(jdbc),projection);
    assertThatThrownBy(() -> provider.chapter(OffsetDateTime.now().minusDays(1),OffsetDateTime.now(),"security"))
        .isInstanceOfSatisfying(ApiException.class,e -> assertThat(e.errorCode()).isEqualTo(ErrorCode.EVIDENCE_REQUIRED));
  }
  long user(String name){ return jdbc.queryForObject("INSERT INTO dashboard_users(login_id,password_hash,display_name,role) VALUES(?,'hash',?,'ADMIN') RETURNING user_id",Long.class,name,name); }
  long connection(){ return jdbc.queryForObject("INSERT INTO secret_connections(provider,display_name,auth_ref,status,scope_version) VALUES('GITHUB','private','protected','ACTIVE',1) RETURNING connection_id",Long.class); }
  long scope(long conn,String origin){return jdbc.queryForObject("INSERT INTO secret_connection_scopes(connection_id,scope_key,revision,content_type,approved_ref,enabled,response_origin,response_origin_set_by_user_id,response_origin_set_at) VALUES(?,'scope',1,'TEXT','private-path',true,?,?,CASE WHEN ?='UNCLASSIFIED' THEN NULL ELSE now() END) RETURNING scope_id",Long.class,conn,origin,"UNCLASSIFIED".equals(origin)?null:security,origin);}
  void grant(long conn){jdbc.update("INSERT INTO secret_role_grants(user_id,role,connection_id,granted_by_user_id,grant_source) VALUES(?,'SECURITY',?,?,'MANUAL')",security,conn,security);}
  void grantGlobal(){jdbc.update("INSERT INTO secret_role_grants(user_id,role,connection_id,granted_by_user_id,grant_source) VALUES(?,'SECURITY',NULL,?,'MANUAL')",security,security);}
  long fixture(long conn,long scope,String origin){
    long key=jdbc.queryForObject("INSERT INTO secret_credential_sets(issuer,credential_type,component_state,fingerprint,fingerprint_key_version,masked_label,first_seen_at,last_seen_at) VALUES('AWS','AWS_ACCESS_KEY_PAIR','CONFIRMED',decode(md5(random()::text),'hex'),'test','AWS ••••1234',now(),now()) RETURNING credential_set_id",Long.class);
    long occ=jdbc.queryForObject("INSERT INTO secret_occurrences(credential_set_id,connection_id,scope_id,source_object_ref,location_key,environment,exposure_status,exposure_range,presence_status,first_seen_at,last_seen_at) VALUES(?,?,?,'private-path','L1','UNKNOWN','ABNORMAL','UNKNOWN','PRESENT',now(),now()) RETURNING occurrence_id",Long.class,key,conn,scope);
    long id=jdbc.queryForObject("INSERT INTO secret_response_cases(credential_set_id,opening_occurrence_id,opened_by_user_id,opening_reason,case_origin) VALUES(?,?,?,'APPROVED_EVIDENCE',?) RETURNING case_id",Long.class,key,occ,security,origin);
    jdbc.update("INSERT INTO secret_case_occurrences(case_id,occurrence_id,credential_set_id) VALUES(?,?,?)",id,occ,key); return id;
  }
  void event(String domain,String grade){jdbc.update("INSERT INTO detection_events(severity,title,environment,owner_team,detected_at,domain) VALUES(?,'safe event','PROD','ops',now(),?)",grade,domain);}
}
