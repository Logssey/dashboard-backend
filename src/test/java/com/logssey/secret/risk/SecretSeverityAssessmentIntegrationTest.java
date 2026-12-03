package com.logssey.secret.risk;

import static org.assertj.core.api.Assertions.*;

import com.logssey.secret.access.SecretAccessService;
import com.logssey.secret.risk.core.*;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.*;
import org.springframework.transaction.support.TransactionTemplate;

class SecretSeverityAssessmentIntegrationTest extends SecretRiskEvidenceIntegrationTest {
  SecretRiskAssessmentStore store;
  SecretRiskQueryService query;

  @Test void pendingAssessmentAndCompletedInsufficientEvidenceAreDifferentStates() {
    long job = jdbc.queryForObject("SELECT secret_queue_assessment(?)", Long.class, occurrence);
    assertThat(part(query.risk("security", occurrence), "assessmentProcess"))
        .containsEntry("status", "PENDING").containsEntry("workerAvailable", false);
    evaluate();
    jdbc.update("UPDATE secret_jobs SET status='SUCCEEDED',finished_at=clock_timestamp() WHERE job_id=?", job);
    var result = query.risk("security", occurrence);
    assertThat(part(result, "assessmentProcess")).containsEntry("status", "COMPLETED");
    // The fixture is a GitHub PAT: without permission evidence its impact is estimated from the
    // key type (IMPORTANT), so the range-unknown rule R13 matches and the grade stays provisional.
    assertThat(part(result, "latestAutomaticAssessment")).containsEntry("ruleId", "R13")
        .containsEntry("provisional", true);
    assertThat(part(part(result,"riskExperience"),"summary")).containsEntry("severity", "HIGH")
        .containsEntry("provisional", true);
  }

  @Test void impactIsEstimatedFromTheKeyTypeAndShownAsAnEstimate() {
    evaluate();
    var risk = query.risk("security", occurrence);
    assertThat(risk.get("missingReasonCodes").toString())
        .contains("IMPACT_ESTIMATED_GITHUB_PAT", SecretSeverityEngine.PROVISIONAL);
    var impact = criterion(risk, "impact");
    assertThat(impact).containsEntry("value", "IMPORTANT").containsEntry("status", "ESTIMATED");
    assertThat(impact.get("reasonCodes").toString()).contains("IMPACT_ESTIMATED_GITHUB_PAT");
    assertThat(risk.get("missingReasonCodes").toString()).doesNotContain("IMPACT_UNKNOWN");
  }

  @Test void unclassifiedKeyTypeKeepsImpactUnknownWithoutAnEstimate() {
    jdbc.update("UPDATE secret_credential_sets SET credential_type='GENERIC_HIGH_ENTROPY'");
    evaluate();
    var risk = query.risk("security", occurrence);
    assertThat(((Map<?, ?>) risk.get("latestAutomaticAssessment")).get("ruleId")).isEqualTo("R11");
    assertThat(risk.get("missingReasonCodes").toString()).doesNotContain("IMPACT_ESTIMATED_");
    assertThat(criterion(risk, "impact")).containsEntry("value", "UNKNOWN");
  }

  @Test void collectorRangeIsUsedOnlyWithoutAccessEvidence() {
    jdbc.update("UPDATE secret_occurrences SET exposure_range='BOUNDED' WHERE occurrence_id=?", occurrence);
    evaluate();
    var risk = query.risk("security", occurrence);
    assertThat(((Map<?, ?>) risk.get("latestAutomaticAssessment")).get("ruleId")).isEqualTo("R04");
    assertThat(criterion(risk, "exposureRange")).containsEntry("value", "BOUNDED");
    submit("ACCESS_SCOPE", Map.of("audienceClass", "BROAD", "coverageStatus", "COMPLETE",
        "publicAccessConfirmed", true, "boundedPrincipalCount", 0));
    evaluate();
    assertThat(criterion(query.risk("security", occurrence), "exposureRange")).containsEntry("value", "BROAD");
  }

  @Test void outsidePublicResultFromTheScanThatFoundTheKeySettlesAnUndecidedRange() {
    jdbc.update("UPDATE secret_occurrences SET exposure_range='BROAD', presence_status='MISSING' WHERE occurrence_id=?", occurrence);
    submit("ACCESS_SCOPE", Map.of("audienceClass", "UNKNOWN", "coverageStatus", "PARTIAL",
        "publicAccessConfirmed", false, "boundedPrincipalCount", 0));
    evaluate();
    assertThat(criterion(query.risk("security", occurrence), "exposureRange")).containsEntry("value", "UNKNOWN");
    jdbc.update("UPDATE secret_occurrences SET presence_status='PRESENT' WHERE occurrence_id=?", occurrence);
    evaluate();
    assertThat(criterion(query.risk("security", occurrence), "exposureRange")).containsEntry("value", "BROAD");
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> criterion(Map<String, Object> risk, String axis) {
    var criteria = (List<?>) ((Map<?, ?>) risk.get("riskExperience")).get("criteria");
    return criteria.stream().map(c -> (Map<String, Object>) c).filter(c -> axis.equals(c.get("axis")))
        .findFirst().orElseThrow();
  }

  @org.junit.jupiter.params.ParameterizedTest
  @org.junit.jupiter.params.provider.CsvSource({
      "BROAD,ADMIN,PROD,false,R02,CRITICAL", "BOUNDED,ADMIN,PROD,false,R03,HIGH",
      "BOUNDED,IMPORTANT,PROD,false,R04,HIGH", "BOUNDED,LIMITED,DEV,false,R05,MEDIUM",
      "BROAD,MINIMAL,DEV,true,R06,MEDIUM", "BOUNDED,MINIMAL,DEV,true,R07,LOW"})
  void completeEvidenceProducesThePolicyGradeInTheApi(String range, String impact, String environment,
      boolean testOnly, String rule, String severity) {
    exposure("ABNORMAL",1);
    submit("ACCESS_SCOPE", Map.of("audienceClass",range,"coverageStatus","COMPLETE",
        "publicAccessConfirmed",range.equals("BROAD"),"boundedPrincipalCount",range.equals("BROAD")?0:2));
    submit("ASSET_CLASSIFICATION",Map.of("environment",environment,"sensitive",false,
        "important",environment.equals("PROD"),"testOnly",testOnly));
    var permission = new HashMap<String,Object>(completePermission());
    permission.put("impact",impact);
    submit("PERMISSION_MAPPING",permission);
    evaluate();
    var result=query.risk("security",occurrence);
    assertThat(part(result,"latestAutomaticAssessment")).containsEntry("ruleId",rule).containsEntry("severity",severity);
    assertThat(part(part(result,"riskExperience"),"summary")).containsEntry("severity",severity).containsEntry("status","CURRENT");
  }

  @Test void severityV3GradesEveryNonNormalCombinationAndMarksOnlyIncompleteOnesProvisional() {
    long policy = jdbc.queryForObject(
        "SELECT policy_id FROM secret_severity_policies WHERE state='ACTIVE' AND policy_version='severity-v3'", Long.class);
    var rules = store.rules(policy);
    var engine = new SecretSeverityEngine();
    int combinations = 0;
    for (String exposure : SecretSeverityEngine.AXES.get("exposure"))
      for (String range : SecretSeverityEngine.AXES.get("exposureRange"))
        for (String credential : SecretSeverityEngine.AXES.get("credential"))
          for (String impact : SecretSeverityEngine.AXES.get("impact"))
            for (String abuse : SecretSeverityEngine.AXES.get("abuse"))
              for (String validity : SecretSeverityEngine.AXES.get("validity")) {
                combinations++;
                var input = Map.of("exposure", exposure, "exposureRange", range, "credential", credential,
                    "impact", impact, "abuse", abuse, "validity", validity);
                var result = engine.evaluate(input, rules);
                assertThat(result.ruleId()).as(input.toString()).isNotEqualTo("R99");
                boolean incomplete = !"NORMAL".equals(exposure) && !"CONFIRMED".equals(abuse)
                    && ("UNKNOWN".equals(exposure) || "UNKNOWN".equals(range)
                        || "UNKNOWN".equals(impact) || "CANDIDATE".equals(credential));
                assertThat(SecretSeverityEngine.provisional(result)).as(input.toString()).isEqualTo(incomplete);
              }
    assertThat(combinations).isEqualTo(3 * 3 * 2 * 5 * 2 * 4);
  }

  @org.junit.jupiter.params.ParameterizedTest
  @org.junit.jupiter.params.provider.CsvSource({
      // 진짜 키, 범위·권한 모름 -> 높음
      "ABNORMAL,UNKNOWN,CONFIRMED,UNKNOWN,R11,HIGH",
      // 진짜 키 + 공개 확정, 권한 모름 -> 높음
      "ABNORMAL,BROAD,CONFIRMED,UNKNOWN,R11,HIGH",
      // 진짜 키인지 불확실 -> 중간
      "ABNORMAL,UNKNOWN,CANDIDATE,UNKNOWN,R10,MEDIUM",
      // 범위 모르면 공개로 가정: 관리자 -> 긴급, 중요 -> 높음, 제한·최소 -> 중간
      "ABNORMAL,UNKNOWN,CONFIRMED,ADMIN,R12,CRITICAL",
      "ABNORMAL,UNKNOWN,CONFIRMED,IMPORTANT,R13,HIGH",
      "ABNORMAL,UNKNOWN,CONFIRMED,LIMITED,R14,MEDIUM",
      "ABNORMAL,UNKNOWN,CONFIRMED,MINIMAL,R14,MEDIUM",
      // 보관 판정을 모르면 부적정과 같은 규칙
      "UNKNOWN,BOUNDED,CONFIRMED,ADMIN,R03,HIGH",
      "UNKNOWN,UNKNOWN,CONFIRMED,UNKNOWN,R11,HIGH"})
  void severityV3ProvisionalTable(String exposure, String range, String credential, String impact,
      String rule, String severity) {
    long policy = jdbc.queryForObject(
        "SELECT policy_id FROM secret_severity_policies WHERE state='ACTIVE' AND policy_version='severity-v3'", Long.class);
    var result = new SecretSeverityEngine().evaluate(Map.of("exposure", exposure, "exposureRange", range,
        "credential", credential, "impact", impact, "abuse", "NOT_CONFIRMED", "validity", "UNCHECKED"),
        store.rules(policy));
    assertThat(result.ruleId()).isEqualTo(rule);
    assertThat(result.severity()).isEqualTo(severity);
    assertThat(result.reasons()).contains(SecretSeverityEngine.PROVISIONAL);
  }

  @Test void aSupersededExpiredFactDoesNotCreateAnEndlessCurrentQuestion() {
    var at = OffsetDateTime.now(ZoneOffset.UTC);
    accessObservation(false, true, at.minusHours(3), "expired-access");
    submit("ACCESS_SCOPE", Map.of("audienceClass", "BROAD", "coverageStatus", "PARTIAL", "publicAccessConfirmed", true, "boundedPrincipalCount", 0));
    var experience = part(query.risk("security", occurrence), "riskExperience");
    assertThat(experience.get("missingFacts").toString()).doesNotContain("STALE_EVIDENCE", "EXPOSURERANGE_REQUIRED");
    var access = ((List<Map<String,Object>>)experience.get("criteria")).stream().filter(c -> c.get("axis").equals("exposureRange")).findFirst().orElseThrow();
    assertThat(access).containsEntry("status", "CONFIRMED").containsEntry("reasonCodes", List.of());
    assertThat(context(query.risk("security", occurrence)).get("excludedEvidence").toString()).contains("STALE_EVIDENCE");
  }

  @Test void staleOrPostActionAuthenticationCannotBecomeACurrentValidPrioritySignal() {
    accessObservation(true, true, OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1), "public-observation");
    var validation = org.mockito.Mockito.mock(com.logssey.secret.validation.SecretValidationService.class);
    var reader = new SecretRiskQueryService(jdbc, new SecretAccessService(jdbc), validation);
    for (String freshness : List.of("STALE", "POST_ACTION_REQUIRED", "UNAVAILABLE")) {
      org.mockito.Mockito.when(validation.read(1L, occurrence, "security")).thenReturn(Map.of(
          "latestAttempt", Map.of("result", "VALID"),
          "freshness", Map.of("status", freshness, "reasonCodes", List.of("CHECK_PERIOD_EXCEEDED"))));
      var experience = part(reader.risk("security", occurrence), "riskExperience");
      assertThat(part(experience,"authentication")).containsEntry("currentResult", "UNKNOWN");
      assertThat(part(experience,"workPriority")).containsEntry("level", "GENERAL");
    }
  }

  @Test void malformedPartiallyNullApplicabilityIsRejectedByTheDatabase() {
    assertThatThrownBy(() -> jdbc.update("""
INSERT INTO secret_risk_evidence(record_kind,kind,occurrence_id,credential_set_id,scope_id,source_kind,verification_level,
 safe_payload,observed_at,effective_from,expires_at,submitted_by_user_id,reason_code,evidence_ref,
 safe_payload_digest,ingestion_key,credential_revision,scope_revision,fact_valid_from,fact_valid_until,
 source_presence_observed_at,applicability_basis)
VALUES('ASSERTION','ACCESS_SCOPE',?,1,1,'MANUAL','MANUAL_ACCEPTED','{}',now(),now(),now()+interval '1 hour',1,
 'FIXTURE','TICKET:SEC-123',decode(repeat('01',32),'hex'),'bad-interval',1,1,now(),NULL,now(),'EFFECTIVE_INTERVAL')
""", occurrence)).isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
  }

  @Test void legacyEvidenceStaysVisibleButCannotInventFactApplicability() {
    var at = OffsetDateTime.now(ZoneOffset.UTC);
    service.submit("security", occurrence, new SecretRiskEvidenceService.Submission(revision(), "legacy-period",
        "ACCESS_SCOPE", "OCCURRENCE", at, at.plusHours(1), "TICKET:SEC-123",
        Map.of("audienceClass", "BROAD", "coverageStatus", "COMPLETE", "publicAccessConfirmed", true, "boundedPrincipalCount", 0)));
    var risk = query.risk("security", occurrence);
    assertThat(part(context(risk), "access")).containsEntry("range", "UNKNOWN");
    assertThat(context(risk).get("currentReasonCodes").toString()).contains("EVIDENCE_APPLICABILITY_UNCONFIRMED");
    var evidence = (Map<?, ?>) ((List<?>) risk.get("evidenceSummary")).getFirst();
    assertThat(evidence.get("applicableFrom")).isNull();
    assertThat(evidence.get("status")).isEqualTo("ACCEPTED");
    assertThat(part(part(risk, "riskExperience"), "riskAcceptance")).containsEntry("enabled", false);
    assertThatThrownBy(() -> query.risk("outsider", occurrence)).isInstanceOf(com.logssey.common.error.ApiException.class);
  }

  @Test void declaredFactIntervalMustContainTheObservedSourceAndCannotBeChangedByReplay() {
    var at = OffsetDateTime.now(ZoneOffset.UTC);
    var facts = Map.<String, Object>of("audienceClass", "BROAD", "coverageStatus", "PARTIAL", "publicAccessConfirmed", true, "boundedPrincipalCount", 0);
    var invalid = new SecretRiskEvidenceService.Submission(revision(), "wrong-period", "ACCESS_SCOPE", "OCCURRENCE",
        at, at.plusHours(1), "TICKET:SEC-123", facts, List.of(), null, at.minusHours(3), at.minusHours(2));
    assertThatThrownBy(() -> service.submit("security", occurrence, invalid)).isInstanceOf(com.logssey.common.error.ApiException.class);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM secret_risk_evidence", Long.class)).isZero();
    var body = new SecretRiskEvidenceService.Submission(revision(), "declared-period", "ACCESS_SCOPE", "OCCURRENCE",
        at, at.plusHours(1), "TICKET:SEC-123", facts, List.of(), null, at.minusMinutes(5), at.plusMinutes(30));
    service.submit("security", occurrence, body);
    assertThat(part(context(query.risk("security", occurrence)), "access")).containsEntry("range", "BROAD");
    var different = new SecretRiskEvidenceService.Submission(body.expectedEvidenceRevision(), "declared-period", "ACCESS_SCOPE", "OCCURRENCE",
        at, at.plusHours(1), "TICKET:SEC-123", facts, List.of(), null, at.minusMinutes(5), at.plusMinutes(20));
    assertThatThrownBy(() -> service.submit("security", occurrence, different)).isInstanceOf(com.logssey.common.error.ApiException.class);
  }

  @Test void oldAssessmentIsHistoricalEvenWhenItsOtherRevisionsAndFreshnessMatch() {
    long first = evaluate();
    jdbc.update("""
INSERT INTO secret_severity_assessments(record_kind,occurrence_id,credential_set_id,scope_id,occurrence_sequence,
 policy_id,matched_rule_id,assessment_status,severity,input_snapshot,evidence_refs,reason_codes,missing_reason_codes,
 input_digest,evaluation_as_of,evidence_revision,credential_revision,scope_revision,reason_code,writer_service_id)
SELECT record_kind,occurrence_id,credential_set_id,scope_id,
 (SELECT max(occurrence_sequence)+1 FROM secret_severity_assessments WHERE occurrence_id=?),
 policy_id,matched_rule_id,assessment_status,severity,input_snapshot-'applicabilityVersion',evidence_refs,reason_codes,missing_reason_codes,
 decode(repeat('ab',32),'hex'),evaluation_as_of,evidence_revision,credential_revision,scope_revision,reason_code,writer_service_id
FROM secret_severity_assessments WHERE assessment_id=?
""", occurrence, first);
    var risk = query.risk("security", occurrence);
    assertThat(risk).containsEntry("currentEligible", false);
    assertThat(part(part(risk, "riskExperience"), "summary")).containsEntry("status", "STALE");
    assertThat(part(risk, "riskExperience").get("missingFacts").toString()).contains("ASSESSMENT_REFRESH_REQUIRED");
    assertThat(jdbc.queryForObject("SELECT count(*) FROM secret_severity_assessments WHERE record_kind='AUTO_RESULT'", Long.class)).isEqualTo(2);
  }

  @Test void repeatedAssessmentsKeepTheOriginalGradeTargetAndHeldGradeVisible() {
    exposure("ABNORMAL", 1);
    submit("ACCESS_SCOPE", Map.of("audienceClass", "BOUNDED", "coverageStatus", "COMPLETE", "publicAccessConfirmed", false, "boundedPrincipalCount", 2));
    submit("ASSET_CLASSIFICATION", Map.of("environment", "PROD", "sensitive", true, "important", true, "testOnly", false));
    submit("PERMISSION_MAPPING", completePermission());
    evaluate();
    var before = part(part(query.risk("security", occurrence), "riskExperience"), "workPriority");
    assertThat(before).containsEntry("level", "PRIORITY").containsEntry("targetBasis", "GRADE_ACTIVATED");
    assertThat(before.get("targetBasisAt")).isNotNull();
    evaluate();
    var after = part(part(query.risk("security", occurrence), "riskExperience"), "workPriority");
    assertThat(after.get("targetBasisAt")).isEqualTo(before.get("targetBasisAt"));
    assertThat(after.get("acknowledgeDueAt")).isEqualTo(before.get("acknowledgeDueAt"));
    jdbc.update("UPDATE secret_connection_scopes SET revision=revision+1 WHERE scope_id=1");
    evaluate();
    var summary = part(part(query.risk("security", occurrence), "riskExperience"), "summary");
    assertThat(summary).containsEntry("severity", "HIGH").containsEntry("automaticSeverity", "HIGH")
        .containsEntry("held", false).containsEntry("provisional", true);
  }

  @BeforeAll
  static void upgrade() {
    Flyway.configure().dataSource(jdbc.getDataSource()).load().migrate();
  }

  @BeforeEach
  void policy() throws Exception {
    String migration =
        Files.readString(
            Path.of("src/main/resources/db/migration/V27__secret_severity_assessment.sql"));
    String seed =
        migration.substring(
            migration.indexOf("INSERT INTO secret_severity_policies"),
            migration.indexOf("CREATE TABLE secret_severity_assessments"));
    jdbc.execute(seed.replace("'severity-v2','ACTIVE'", "'severity-v2','DRAFT'"));
    jdbc.update(
        "UPDATE secret_severity_policies SET"
            + " permission_mapping_manifest=permission_mapping_manifest||'{\"incidentObservers\":[\"fixture-incident-v1\"]}'::jsonb");
    jdbc.update("UPDATE secret_severity_policies SET state='ACTIVE'");
    jdbc.execute(
        Files.readString(
            Path.of("src/main/resources/db/migration/V78__secret_severity_v3_provisional.sql")));
    jdbc.update("UPDATE secret_occurrences SET risk_evidence_revision=0");
    jdbc.update("DELETE FROM secret_jobs WHERE kind='ASSESS'");
    store = new SecretRiskAssessmentStore(jdbc);
    query = new SecretRiskQueryService(jdbc, new SecretAccessService(jdbc));
  }

  long revision() {
    return jdbc.queryForObject(
        "SELECT risk_evidence_revision FROM secret_occurrences WHERE occurrence_id=?",
        Long.class,
        occurrence);
  }

  void exposure(String decision, int version) {
    jdbc.update(
        "INSERT INTO"
            + " secret_exposure_assessments(occurrence_id,from_status,decision,reason_code,scope_origin,scope_revision,decision_source,evidence_refs,actor_user_id,version)"
            + " VALUES(?,'UNKNOWN',?,'UNAPPROVED_SOURCE_LOCATION','PRODUCTION',1,'HUMAN','[]',1,?)",
        occurrence,
        decision,
        version);
  }

  @Test
  void legacyAbnormalDecisionRemainsVisibleWithoutInventingCurrentRiskEvidence() {
    jdbc.update(
        "INSERT INTO"
            + " secret_exposure_assessments(occurrence_id,from_status,decision,reason_code,scope_origin,scope_revision,decision_source,evidence_refs,actor_user_id,version)"
            + " VALUES(?,'UNKNOWN','ABNORMAL','UNAPPROVED_SOURCE_LOCATION','PRODUCTION',NULL,'HUMAN','[]',1,1)",
        occurrence);
    jdbc.update(
        "UPDATE secret_occurrences SET exposure_status='ABNORMAL',policy_recheck_required=true"
            + " WHERE occurrence_id=?",
        occurrence);
    long response =
        jdbc.queryForObject(
            "INSERT INTO"
                + " secret_response_cases(credential_set_id,opening_occurrence_id,opened_by_user_id,opening_reason,case_origin)"
                + " VALUES(1,?,1,'APPROVED_EVIDENCE','PRODUCTION') RETURNING case_id",
            Long.class,
            occurrence);
    jdbc.update(
        "INSERT INTO secret_case_occurrences(case_id,occurrence_id,credential_set_id)"
            + " VALUES(?,?,1)",
        response,
        occurrence);
    evaluate();
    var risk = query.risk("security", occurrence);
    assertThat(risk)
        .containsEntry("assessmentStatus", "ASSESSED")
        .containsEntry("provisional", true)
        .containsEntry("nextAction", "RECONFIRM_EXPOSURE_DECISION");
    assertThat(((Map<?, ?>) risk.get("latestAutomaticAssessment")).get("ruleId")).isEqualTo("R13");
    assertThat(risk.get("missingReasonCodes").toString())
        .contains("LEGACY_EXPOSURE_SCOPE_UNVERSIONED", "EXPOSURE_RECONFIRMATION_REQUIRED");
    var legacy = (Map<?, ?>) risk.get("legacyExposureAssessment");
    assertThat(legacy.get("decision")).isEqualTo("ABNORMAL");
    assertThat(legacy.get("needsReconfirmation")).isEqualTo(true);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM secret_risk_evidence", Long.class))
        .isZero();
    assertThat(
            jdbc.queryForObject(
                "SELECT count(*) FROM secret_response_cases WHERE closed_at IS NULL", Long.class))
        .isEqualTo(1L);
    assertThat(query.occurrenceRisks(3L, List.of(occurrence))).isEmpty();
  }

  long evaluate() {
    return new TransactionTemplate(manager)
        .execute(
            status -> {
              long job =
                  jdbc.queryForObject("SELECT secret_queue_assessment(?)", Long.class, occurrence);
              return store.assess(occurrence, revision(), job);
            });
  }

  long submit(String kind, Map<String, Object> original) {
    var facts = new HashMap<String, Object>(original);
    var refs = new ArrayList<SecretRiskProvenance.Ref>();
    if (kind.equals("ASSET_CLASSIFICATION")) {
      String env = (String) facts.get("environment");
      Long asset =
          jdbc.queryForObject(
              "INSERT INTO assets(name,provider,asset_type,environment)"
                  + " VALUES(?,'GITHUB','REPOSITORY',?) RETURNING asset_id",
              Long.class,
              UUID.randomUUID().toString(),
              env);
      jdbc.update(
          "UPDATE secret_occurrences SET asset_id=? WHERE occurrence_id=?", asset, occurrence);
      refs.add(new SecretRiskProvenance.Ref("ASSET", asset, 1, "CLASSIFIES"));
    }
    if (kind.equals("PERMISSION_MAPPING")) {
      String impact = (String) facts.remove("impact");
      facts.remove("identityBindingStatus");
      facts.remove("support");
      facts.put(
          "capability",
          switch (impact) {
            case "ADMIN" -> "RESOURCE_ADMINISTRATION";
            case "IMPORTANT" -> "DATA_WRITE";
            case "MINIMAL" -> "TEST_RESOURCE_READ";
            default -> "RESOURCE_READ";
          });
      facts.put("targetScope", "ACCOUNT");
      long identity = identityProof();
      long history = providerReference();
      long assetEvidence =
          jdbc.queryForObject(
              "SELECT max(evidence_id) FROM secret_current_risk_evidence WHERE occurrence_id=? AND"
                  + " kind='ASSET_CLASSIFICATION'",
              Long.class,
              occurrence);
      refs.add(new SecretRiskProvenance.Ref("VALIDATION_ATTEMPT", identity, 1, "BINDS_IDENTITY"));
      refs.add(new SecretRiskProvenance.Ref("RISK_EVIDENCE", assetEvidence, 1, "CLASSIFIES"));
      refs.add(new SecretRiskProvenance.Ref("INVESTIGATION_HISTORY", history, 2, "ASSERTS"));
      refs.add(new SecretRiskProvenance.Ref("INVESTIGATION_HISTORY", history, 2, "LIMITS"));
    }
    if (kind.equals("ABUSE_LINK")) {
      long history = providerReference();
      return jdbc.queryForObject(
          """
INSERT INTO secret_risk_evidence(record_kind,kind,occurrence_id,credential_set_id,scope_id,source_kind,verification_level,
source_refs,safe_payload,observed_at,effective_from,writer_service_id,reason_code,safe_payload_digest,ingestion_key,credential_revision,scope_revision)
VALUES('ASSERTION','ABUSE_LINK',?,1,1,'PROVIDER_OBSERVATION','PROVIDER_OBSERVED',?::jsonb,?::jsonb,now(),now(),'fixture-incident-v1','FIXTURE_INCIDENT',decode(repeat('01',32),'hex'),?,1,1) RETURNING evidence_id
""",
          Long.class,
          occurrence,
          store.canonical(
              List.of(
                  new SecretRiskProvenance.Ref("INVESTIGATION_HISTORY", history, 2, "ASSERTS"))),
          store.canonical(facts),
          UUID.randomUUID().toString());
    }
    for (var reference : refs)
      assertThat(new SecretRiskProvenance(jdbc).valid(store.location(occurrence, false), reference))
          .as(reference.toString())
          .isTrue();
    var now = OffsetDateTime.now(ZoneOffset.UTC);
    return ((Number)
            service
                .submit(
                    "security",
                    occurrence,
                    new SecretRiskEvidenceService.Submission(
                        revision(),
                        UUID.randomUUID().toString(),
                        kind,
                        "OCCURRENCE",
                        now,
                        now.plusHours(1),
                        "TICKET:SEC-123",
                        facts,
                        refs, null, now.minusMinutes(5), now.plusHours(1)))
                .get("evidenceId"))
        .longValue();
  }

  long providerReference() {
    long task =
        jdbc.queryForObject(
            "INSERT INTO"
                + " secret_investigation_tasks(target_type,occurrence_id,missing_reason_code,creation_source,version)"
                + " VALUES('OCCURRENCE',?,'EVIDENCE_INCOMPLETE','HUMAN_HANDOFF',2) ON"
                + " CONFLICT(occurrence_id,missing_reason_code) WHERE status='OPEN' AND"
                + " target_type='OCCURRENCE' DO UPDATE SET version=2 RETURNING task_id",
            Long.class,
            occurrence);
    long original =
        jdbc.queryForObject(
            "INSERT INTO"
                + " secret_investigation_history(task_id,event_type,actor_user_id,safe_changes,evidence_ref,task_version)"
                + " VALUES(?,'EVIDENCE_ADDED',1,'{\"evidenceKind\":\"PROVIDER_REFERENCE\"}','TICKET:SEC-123',1)"
                + " RETURNING history_id",
            Long.class,
            task);
    return jdbc.queryForObject(
        "INSERT INTO"
            + " secret_investigation_history(task_id,event_type,actor_user_id,safe_changes,evidence_ref,task_version)"
            + " VALUES(?,'EVIDENCE_ACCEPTED',1,jsonb_build_object('acceptedHistoryId',?::bigint),'TICKET:SEC-123',2)"
            + " RETURNING history_id",
        Long.class,
        task,
        original);
  }

  long identityProof() {
    long job =
        jdbc.queryForObject(
            "INSERT INTO"
                + " secret_jobs(kind,connection_id,scheduled_at,available_at,attempt_no,max_attempts,status,finished_at)"
                + " VALUES('FULL_SCAN',1,now(),now(),1,3,'SUCCEEDED',now()) RETURNING job_id",
            Long.class);
    long run =
        jdbc.queryForObject(
            "INSERT INTO"
                + " secret_scan_runs(job_id,connection_id,trigger_type,scope_version,scheduled_at,requested_at,collection_status,detection_status,validation_status,result_status,finished_at)"
                + " VALUES(?,1,'MANUAL',1,now(),now(),'SUCCEEDED','SUCCEEDED','SUCCEEDED','SUCCEEDED',now())"
                + " RETURNING run_id",
            Long.class,
            job);
    long scope =
        jdbc.queryForObject(
            "INSERT INTO secret_run_scopes(run_id,scope_id,scope_revision,collection_status)"
                + " VALUES(?,1,1,'SUCCEEDED') RETURNING run_scope_id",
            Long.class,
            run);
    long tool =
        jdbc.queryForObject(
            "INSERT INTO secret_tool_runs(run_scope_id,engine,engine_version,config_hash,status)"
                + " VALUES(?,'GITLEAKS','fixture','fixture','SUCCEEDED') RETURNING tool_run_id",
            Long.class,
            scope);
    long finding =
        jdbc.queryForObject(
            "INSERT INTO"
                + " secret_findings(occurrence_id,run_id,tool_run_id,finding_key,rule_id,rule_version,detected_at)"
                + " VALUES(?,?,?,?,'fixture','1',now()) RETURNING finding_id",
            Long.class,
            occurrence,
            run,
            tool,
            UUID.randomUUID().toString());
    return jdbc.queryForObject(
        """
INSERT INTO secret_validation_attempts(credential_set_id,run_id,job_id,validator_id,validator_version,endpoint_class,requested_at,completed_at,provider_checked_at,result,reason_code,
request_sent_at,scope_id,occurrence_id,source_finding_id,credential_revision,scope_revision,validation_revision,validation_approval_revision,validation_profile_version,action_context_digest,dedup_key,cycle_key,attempt_no,reservation_generation,reservation_token,current_eligible,evidence_version)
VALUES(1,?,?,'FIXTURE_IDENTITY','1','FIXTURE_IDENTITY',now(),now(),now(),'VALID','AUTHENTICATED',now(),1,?,?,1,1,1,1,'fixture',decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),?,1,1,gen_random_uuid(),false,1) RETURNING attempt_id
""",
        Long.class,
        run,
        job,
        occurrence,
        finding,
        UUID.randomUUID().toString());
  }

  @Test
  void seedAndDbOnlyAssessmentReproduceCriticalAndHoldProvisionalDowngrade() {
    assertThat(jdbc.queryForObject("SELECT count(*) FROM secret_severity_rules r JOIN"
        + " secret_severity_policies p USING(policy_id) WHERE p.state='ACTIVE'", Long.class))
        .isEqualTo(14);
    exposure("ABNORMAL", 1);
    submit(
        "ACCESS_SCOPE",
        Map.of(
            "audienceClass",
            "BROAD",
            "coverageStatus",
            "COMPLETE",
            "publicAccessConfirmed",
            true,
            "boundedPrincipalCount",
            0));
    submit(
        "ASSET_CLASSIFICATION",
        Map.of("environment", "PROD", "sensitive", true, "important", true, "testOnly", false));
    long permission =
        submit(
            "PERMISSION_MAPPING",
            Map.of(
                "identityBindingStatus",
                "MATCHED",
                "support",
                "SUPPORTED",
                "permissionCoverage",
                "COMPLETE",
                "targetCoverage",
                "COMPLETE",
                "restrictionCoverage",
                "COMPLETE",
                "classificationCoverage",
                "COMPLETE",
                "impact",
                "ADMIN"));
    long first = evaluate();
    assertThat(
            jdbc.queryForObject(
                "SELECT matched_rule_id FROM secret_severity_assessments WHERE assessment_id=?",
                String.class,
                first))
        .isEqualTo("R02");
    service.decide(
        "security",
        occurrence,
        permission,
        new SecretRiskEvidenceService.Decision(
            revision(), "retractperm", "RETRACT", "EVIDENCE_RETRACTED"));
    long second = evaluate();
    assertThat(
            jdbc.queryForObject(
                "SELECT matched_rule_id FROM secret_severity_assessments WHERE assessment_id=?",
                String.class,
                second))
        .isEqualTo("R04"); // permission retracted: impact estimated from the key type
    var projected = query.occurrenceRisks(1, List.of(occurrence)).get(occurrence);
    assertThat(projected.get("severity")).isEqualTo("HIGH");
    assertThat(projected.get("effectiveSeverity")).isEqualTo("CRITICAL");
    assertThat(projected.get("held")).isEqualTo(true);
    assertThat(
            jdbc.queryForObject(
                "SELECT count(*) FROM secret_scan_runs WHERE job_id IN(SELECT job_id FROM"
                    + " secret_jobs WHERE kind='ASSESS')",
                Long.class))
        .isZero();
    assertThatThrownBy(
            () ->
                jdbc.update(
                    "UPDATE secret_severity_assessments SET severity='LOW' WHERE assessment_id=?",
                    first))
        .isInstanceOf(org.springframework.dao.DataAccessException.class);
  }

  @Test
  void confirmedIncidentAndNormalConflictCannotEraseCritical() {
    exposure("ABNORMAL", 1);
    submit(
        "ABUSE_LINK",
        Map.of(
            "unauthorizedUseConfirmed",
            true,
            "materialImpactConfirmed",
            true,
            "credentialLinked",
            true,
            "occurrenceLinked",
            true));
    long critical = evaluate();
    assertThat(
            jdbc.queryForObject(
                "SELECT severity FROM secret_severity_assessments WHERE assessment_id=?",
                String.class,
                critical))
        .isEqualTo("CRITICAL");
    exposure("NORMAL", 2);
    long conflict = evaluate();
    assertThat(
            jdbc.queryForObject(
                "SELECT matched_rule_id FROM secret_severity_assessments WHERE assessment_id=?",
                String.class,
                conflict))
        .isEqualTo("R01");
    assertThat(query.risk("security", occurrence).get("effectiveSeverity")).isEqualTo("CRITICAL");
    assertThat(store.json.writeValueAsString(query.risk("security", occurrence)))
        .contains("EXPOSURE_INCIDENT_CONFLICT")
        .doesNotContain("protected", "fingerprint", "auth_ref");
  }

  @Test
  void queuesDeduplicateAndAclFilteredBulkNeverIncludesForeignLocation() {
    var requests =
        new SecretAssessmentRequests(
            jdbc, new SecretAccessService(jdbc), new SecretRiskCommands(jdbc, manager), service);
    var r = new SecretAssessmentRequests.Request(0L, "request");
    var first = requests.request("security", occurrence, r);
    assertThat(requests.request("security", occurrence, r)).isEqualTo(first);
    assertThat(query.occurrenceRisks(3, List.of(occurrence))).isEmpty();
    assertThat(
            jdbc.queryForObject("SELECT count(*) FROM secret_jobs WHERE kind='ASSESS'", Long.class))
        .isEqualTo(1);
    assertThat(
            jdbc.queryForObject(
                "SELECT count(*) FROM secret_scan_runs WHERE job_id IN(SELECT job_id FROM"
                    + " secret_jobs WHERE kind='ASSESS')",
                Long.class))
        .isZero();
  }

  @Test
  void trustedAccessObservationIsAtomicIdempotentAndLatestStreamSupersedesPublic() {
    long attempt = identityProof();
    long runScope =
        jdbc.queryForObject(
            "SELECT rs.run_scope_id FROM secret_run_scopes rs JOIN secret_validation_attempts a"
                + " USING(run_id) WHERE a.attempt_id=?",
            Long.class,
            attempt);
    var writer = new SecretRiskObservationWriter(jdbc);
    var at = OffsetDateTime.now(ZoneOffset.UTC).withNano(0);
    jdbc.update("UPDATE secret_occurrences SET last_seen_run_id=(SELECT run_id FROM secret_run_scopes WHERE run_scope_id=?) WHERE occurrence_id=?", runScope, occurrence);
    long first = writer.githubRepositoryAccess(occurrence, runScope, true, true, at);
    long changed = revision();
    assertThat(writer.githubRepositoryAccess(occurrence, runScope, true, true, at))
        .isEqualTo(first);
    assertThat(revision()).isEqualTo(changed);
    assertThatThrownBy(() -> writer.githubRepositoryAccess(occurrence, runScope, false, true, at))
        .isInstanceOf(IllegalArgumentException.class);
    var snap =
        store.snapshot(
            store.location(occurrence, false), store.activePolicy(), OffsetDateTime.now());
    assertThat(((Map<?, ?>) snap.get("inputs")).get("exposureRange")).isEqualTo("UNKNOWN");
    assertThat(snap.get("normalizerReasons").toString()).contains("ACCESS_COEXISTENCE_UNCONFIRMED");
    long newer = identityProof();
    long newScope =
        jdbc.queryForObject(
            "SELECT rs.run_scope_id FROM secret_run_scopes rs JOIN secret_validation_attempts a"
                + " USING(run_id) WHERE a.attempt_id=?",
            Long.class,
            newer);
    jdbc.update("UPDATE secret_occurrences SET last_seen_run_id=(SELECT run_id FROM secret_run_scopes WHERE run_scope_id=?) WHERE occurrence_id=?", newScope, occurrence);
    writer.githubRepositoryAccess(occurrence, newScope, false, true, at.plusSeconds(1));
    snap =
        store.snapshot(
            store.location(occurrence, false), store.activePolicy(), OffsetDateTime.now());
    assertThat(((Map<?, ?>) snap.get("inputs")).get("exposureRange")).isEqualTo("UNKNOWN");
    assertThat(
            jdbc.queryForObject(
                "SELECT count(*) FROM secret_risk_evidence WHERE"
                    + " source_kind='PROVIDER_OBSERVATION'",
                Long.class))
        .isEqualTo(2);
    var tx = new TransactionTemplate(manager);
    long before = revision();
    assertThatThrownBy(
            () ->
                tx.executeWithoutResult(
                    status -> {
                      long rollback = identityProof();
                      long scope =
                          jdbc.queryForObject(
                              "SELECT rs.run_scope_id FROM secret_run_scopes rs JOIN"
                                  + " secret_validation_attempts a USING(run_id) WHERE"
                                  + " a.attempt_id=?",
                              Long.class,
                              rollback);
                      writer.githubRepositoryAccess(
                          occurrence, scope, true, true, at.plusSeconds(2));
                      throw new IllegalStateException("FIXTURE_ROLLBACK");
                    }))
        .isInstanceOf(IllegalStateException.class);
    assertThat(revision()).isEqualTo(before);
    tx.executeWithoutResult(
        status -> {
          jdbc.update("UPDATE secret_connection_scopes SET enabled=false WHERE scope_id=1");
          assertThat(
                  writer.githubRepositoryAccess(
                      occurrence, newScope, true, true, at.plusSeconds(3)))
              .isZero();
          jdbc.update(
              "UPDATE secret_connections SET display_name='Observation skipped safely' WHERE"
                  + " connection_id=1");
        });
    assertThat(
            jdbc.queryForObject(
                "SELECT display_name FROM secret_connections WHERE connection_id=1", String.class))
        .isEqualTo("Observation skipped safely");
  }

  @Test
  void activatedPoliciesAndCrossOccurrenceAssessmentParentsCannotBeRewritten() {
    evaluate();
    for (String sql :
        List.of(
            "UPDATE secret_severity_policies SET state='DRAFT'",
            "UPDATE secret_severity_policies SET normalizer_version='other'",
            "UPDATE secret_severity_policies SET approved_at=now()+interval '1 second'",
            "UPDATE secret_severity_rules SET ordinal=50 WHERE rule_id='R00'"))
      assertThatThrownBy(() -> jdbc.update(sql))
          .isInstanceOf(org.springframework.dao.DataAccessException.class);
    long other =
        jdbc.queryForObject(
            "INSERT INTO"
                + " secret_occurrences(credential_set_id,connection_id,scope_id,source_object_ref,location_key,environment,exposure_status,exposure_range,presence_status,first_seen_at,last_seen_at)"
                + " VALUES(1,1,1,'protected','OTHER','UNKNOWN','UNKNOWN','UNKNOWN','PRESENT',now(),now())"
                + " RETURNING occurrence_id",
            Long.class);
    long target =
        jdbc.queryForObject(
            "SELECT max(assessment_id) FROM secret_severity_assessments WHERE"
                + " record_kind='AUTO_RESULT'",
            Long.class);
    assertThatThrownBy(
            () ->
                jdbc.update(
                    "INSERT INTO"
                        + " secret_severity_assessments(record_kind,occurrence_id,credential_set_id,scope_id,occurrence_sequence,policy_id,evidence_revision,credential_revision,scope_revision,target_assessment_id,previous_application_id,decision,reason_code,writer_service_id)"
                        + " VALUES('APPLICATION',?,1,1,1,1,0,1,1,?,NULL,'APPLY','FIXTURE','FIXTURE')",
                    other,
                    target))
        .isInstanceOf(org.springframework.dao.DataAccessException.class);
    assertThat(query.risk("security", other).get("missingReasonCodes").toString())
        .contains("INITIAL_ASSESSMENT_REQUIRED");
    assertThat(
            jdbc.queryForObject(
                "SELECT count(*) FROM secret_jobs WHERE kind='ASSESS' AND target_occurrence_id=?",
                Long.class,
                other))
        .isEqualTo(1);
  }

  @Test
  void riskContextExplainsTheSameV2ResultUsingOnlyGroundedCurrentEvidence() {
    exposure("ABNORMAL", 1);
    submit("ACCESS_SCOPE", Map.of("audienceClass", "BOUNDED", "coverageStatus", "COMPLETE",
        "publicAccessConfirmed", false, "boundedPrincipalCount", 2));
    submit("ASSET_CLASSIFICATION", Map.of("environment", "PROD", "sensitive", true,
        "important", true, "testOnly", false));
    long permission = submit("PERMISSION_MAPPING", completePermission());
    evaluate();
    String policyBefore = policyDefinition();
    long count = jdbc.queryForObject("SELECT count(*) FROM secret_severity_assessments", Long.class);
    var risk = query.risk("security", occurrence);
    var context = context(risk);
    assertThat(context).containsEntry("occurrenceId", occurrence)
        .containsEntry("profileVersion", "risk-context-v1")
        .containsEntry("evidenceRevision", revision());
    assertThat(part(context, "access")).containsEntry("range", "BOUNDED")
        .containsEntry("status", "CONFIRMED").containsEntry("verificationLevel", "MANUAL_ACCEPTED");
    assertThat(part(context, "permissions")).containsEntry("status", "CONFIRMED");
    assertThat(part(context, "permissions").get("capabilities").toString()).contains("RESOURCE_ADMINISTRATION");
    assertThat(part(context, "permissions").get("evidenceIds").toString()).contains(Long.toString(permission));
    assertThat(part(context, "asset")).containsEntry("status", "CLASSIFIED")
        .containsEntry("environment", "PROD");
    assertThat(part(context, "explanation")).containsEntry("policyVersion", "severity-v3")
        .containsEntry("ruleId", "R03").containsEntry("reasonCode", "RULE_R03")
        .containsEntry("assessmentCurrent", true);
    assertThat(risk).containsEntry("severity", "HIGH");
    assertThat(policyDefinition()).isEqualTo(policyBefore);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM secret_severity_assessments", Long.class)).isEqualTo(count);
    assertThatThrownBy(() -> query.risk("outsider", occurrence)).isInstanceOf(com.logssey.common.error.ApiException.class);
  }

  @Test
  void riskContextDoesNotPromoteSubmittedExpiredOrOtherLocationEvidence() {
    var at = OffsetDateTime.now(ZoneOffset.UTC);
    jdbc.update("""
INSERT INTO secret_risk_evidence(record_kind,kind,occurrence_id,credential_set_id,scope_id,source_kind,verification_level,
 safe_payload,observed_at,effective_from,expires_at,submitted_by_user_id,reviewed_by_user_id,reason_code,evidence_ref,
 safe_payload_digest,ingestion_key,credential_revision,scope_revision)
VALUES('ASSERTION','ACCESS_SCOPE',?,1,1,'MANUAL','MANUAL_ACCEPTED',
 '{"audienceClass":"BROAD","coverageStatus":"COMPLETE","publicAccessConfirmed":true,"boundedPrincipalCount":0}',
 ?,?,?,1,1,'FIXTURE','TICKET:SEC-123',decode(repeat('01',32),'hex'),'expired',1,1)
""", occurrence, at.minusHours(3), at.minusHours(3), at.minusHours(1));
    jdbc.update("""
INSERT INTO secret_risk_evidence(record_kind,kind,occurrence_id,credential_set_id,scope_id,source_kind,verification_level,
 safe_payload,observed_at,effective_from,expires_at,submitted_by_user_id,reason_code,evidence_ref,
 safe_payload_digest,ingestion_key,credential_revision,scope_revision)
VALUES('ASSERTION','ACCESS_SCOPE',?,1,1,'MANUAL','MANUAL_SUBMITTED',
 '{"audienceClass":"BROAD","coverageStatus":"COMPLETE","publicAccessConfirmed":true,"boundedPrincipalCount":0}',
 ?,?,?,2,'FIXTURE','TICKET:SEC-123',decode(repeat('02',32),'hex'),'unaccepted',1,1)
""", occurrence, at, at, at.plusHours(1));
    long other = jdbc.queryForObject("INSERT INTO secret_occurrences(credential_set_id,connection_id,scope_id,source_object_ref,location_key,environment,exposure_status,exposure_range,presence_status,first_seen_at,last_seen_at)"
        + " VALUES(1,1,1,'protected','OTHER','UNKNOWN','UNKNOWN','UNKNOWN','PRESENT',now(),now()) RETURNING occurrence_id", Long.class);
    service.submit("security", other, request(0, "other-location"));
    var facts = new HashMap<>(completePermission());
    facts.remove("impact");
    facts.put("capability", "RESOURCE_ADMINISTRATION");
    facts.put("targetScope", "ACCOUNT");
    service.submit("security", occurrence, new SecretRiskEvidenceService.Submission(revision(), "ungrounded",
        "PERMISSION_MAPPING", "OCCURRENCE", at, at.plusHours(1), "TICKET:SEC-123", facts));
    var context = context(query.risk("security", occurrence));
    assertThat(part(context, "access")).containsEntry("status", "UNKNOWN")
        .containsEntry("range", "UNKNOWN").containsEntry("evidenceIds", List.of());
    assertThat(part(context, "permissions")).containsEntry("status", "UNKNOWN")
        .containsEntry("capabilities", List.of()).containsEntry("evidenceIds", List.of());
    assertThat(part(context, "asset")).containsEntry("status", "UNLINKED");
  }

  @Test
  void globalSecurityCanLinkAnAssetWithClassificationAndReplayDoesNotBypassRevocation() {
    grantGlobalSecurity();
    long asset = newAsset("Repository primary", "GITHUB", "DEV");
    var request = assetRequest(asset, "DEV", "link-asset", List.of());
    String policyBefore = policyDefinition();
    var linked = service.submit("security", occurrence, request);
    assertThat(linked).containsEntry("assetId", asset).containsEntry("previousAssetId", null)
        .containsEntry("status", "ACCEPTED");
    assertThat(service.submit("security", occurrence, request)).isEqualTo(linked);
    assertThat(part(context(query.risk("security", occurrence)), "asset"))
        .containsEntry("assetId", asset).containsEntry("status", "CLASSIFIED");
    assertThat(jdbc.queryForObject("SELECT count(*) FROM secret_audit_events WHERE event_type='RISK_EVIDENCE_SUBMITTED' AND safe_changes->>'assetId'=?", Long.class, Long.toString(asset)))
        .isEqualTo(1);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM secret_jobs WHERE kind='ASSESS' AND expected_evidence_revision=? AND status='PENDING'", Long.class, revision()))
        .isEqualTo(1);
    assertThat(policyDefinition()).isEqualTo(policyBefore);
    jdbc.update("UPDATE secret_role_grants SET revoked_at=now() WHERE user_id=1 AND connection_id IS NULL");
    assertThatThrownBy(() -> service.submit("security", occurrence, request))
        .isInstanceOf(com.logssey.common.error.ApiException.class);
  }

  @Test
  void changingAssetRetractsOldClassificationAndPermissionsAndKeepsPriorHighGrade() {
    exposure("ABNORMAL", 1);
    submit("ACCESS_SCOPE", Map.of("audienceClass", "BOUNDED", "coverageStatus", "COMPLETE",
        "publicAccessConfirmed", false, "boundedPrincipalCount", 2));
    long classification = submit("ASSET_CLASSIFICATION", Map.of("environment", "PROD", "sensitive", true,
        "important", true, "testOnly", false));
    long permission = submit("PERMISSION_MAPPING", completePermission());
    evaluate();
    grantGlobalSecurity();
    long nextAsset = newAsset("Repository replacement", "GITHUB", "DEV");
    var linked = service.submit("security", occurrence, assetRequest(nextAsset, "DEV", "replace-asset", List.of()));
    assertThat(linked.get("retractedEvidenceIds")).isEqualTo(List.of(classification, permission));
    assertThat(jdbc.queryForObject("SELECT count(*) FROM secret_current_risk_evidence WHERE evidence_id IN(?,?)", Long.class, classification, permission)).isZero();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM secret_risk_evidence WHERE evidence_id IN(?,?) AND record_kind='ASSERTION'", Long.class, classification, permission)).isEqualTo(2);
    evaluate();
    var risk = query.risk("security", occurrence);
    assertThat(risk).containsEntry("assessmentStatus", "ASSESSED")
        .containsEntry("effectiveSeverity", "HIGH").containsEntry("held", false)
        .containsEntry("provisional", true);
    assertThat(part(context(risk), "permissions")).containsEntry("status", "UNKNOWN")
        .containsEntry("capabilities", List.of());
    assertThat(part(context(risk), "asset")).containsEntry("assetId", nextAsset)
        .containsEntry("status", "CLASSIFIED");
  }

  @Test
  void assetPickerDoesNotExposeUnlinkedInventoryToScopedReadersAndMasksUnsafeLabels() {
    long existing = jdbc.queryForObject("SELECT count(*) FROM assets WHERE provider='GITHUB'", Long.class);
    long safe = newAsset("Repository primary", "GITHUB", "DEV");
    String sentinel = "ghp_" + "A".repeat(30);
    long masked = newAsset(sentinel, "GITHUB", "PROD");
    newAsset("Other provider", "AWS", "PROD");
    assertThat(query.assets("security", occurrence, 0, 20))
        .containsEntry("total", 0L).containsEntry("items", List.of());
    assertThatThrownBy(() -> query.assets("outsider", occurrence, 0, 20))
        .isInstanceOf(com.logssey.common.error.ApiException.class);
    grantGlobalSecurity();
    var inventory = query.assets("security", occurrence, 0, 100);
    assertThat(inventory).containsEntry("total", existing + 2L);
    assertThat(inventory.toString()).doesNotContain(sentinel).doesNotContain("Other provider")
        .contains("자산 #" + masked);
    service.submit("security", occurrence, assetRequest(safe, "DEV", "picker-link", List.of()));
    var scoped = query.assets("reviewer", occurrence, 0, 20);
    assertThat(scoped).containsEntry("total", 1L);
    assertThat(((List<?>) scoped.get("items"))).hasSize(1);
    assertThat(part(scoped, "capabilities")).containsEntry("canLinkAsset", false);
  }

  @Test
  void badAssetProviderEnvironmentOrTypedParentRollsBackTheWholeLink() {
    grantGlobalSecurity();
    long github = newAsset("Repository valid", "GITHUB", "DEV");
    long another = newAsset("Repository unrelated", "GITHUB", "DEV");
    long aws = newAsset("AWS unrelated", "AWS", "PROD");
    assertThatThrownBy(() -> service.submit("security", occurrence, assetRequest(aws, "PROD", "wrong-provider", List.of())))
        .isInstanceOf(com.logssey.common.error.ApiException.class);
    assertThatThrownBy(() -> service.submit("security", occurrence, assetRequest(github, "PROD", "wrong-environment", List.of())))
        .isInstanceOf(com.logssey.common.error.ApiException.class);
    assertThatThrownBy(() -> service.submit("security", occurrence,
        assetRequest(github, "DEV", "wrong-parent", List.of(new SecretRiskProvenance.Ref("ASSET", another, 1, "CLASSIFIES")))))
        .isInstanceOf(com.logssey.common.error.ApiException.class);
    assertThatThrownBy(() -> service.submit("reviewer", occurrence, assetRequest(github, "DEV", "scoped-write", List.of())))
        .isInstanceOf(com.logssey.common.error.ApiException.class);
    assertThat(jdbc.queryForObject("SELECT asset_id FROM secret_occurrences WHERE occurrence_id=?", Long.class, occurrence)).isNull();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM secret_risk_evidence", Long.class)).isZero();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM secret_audit_events", Long.class)).isZero();
    assertThat(revision()).isZero();
  }

  private Map<String, Object> completePermission() {
    return Map.of("impact", "ADMIN", "permissionCoverage", "COMPLETE", "targetCoverage", "COMPLETE",
        "restrictionCoverage", "COMPLETE", "classificationCoverage", "COMPLETE");
  }

  @Test
  void accessContextAttributesRangeOnlyToEvidenceThatActuallyProvesIt() {
    var observed = OffsetDateTime.now(ZoneOffset.UTC)
        .truncatedTo(java.time.temporal.ChronoUnit.MICROS).minusMinutes(20);
    long proof = accessObservation(true, true, observed, "proof");
    long unsupported = accessObservation(false, false, observed.plusMinutes(10), "unsupported");
    var access = part(context(query.risk("security", occurrence)), "access");
    assertThat(access).containsEntry("status", "UNKNOWN").containsEntry("range", "UNKNOWN")
        .containsEntry("verificationLevel", null).containsEntry("repositoryPublicObserved", true)
        .containsEntry("coexistenceStatus", "UNCONFIRMED");
    assertThat(access.get("evidenceIds")).isEqualTo(List.of());
    assertThat(access.get("evidenceIds").toString()).doesNotContain(Long.toString(unsupported));
    assertThat(((OffsetDateTime) access.get("publicObservationAt")).toInstant())
        .isEqualTo(observed.toInstant().truncatedTo(java.time.temporal.ChronoUnit.MICROS));
  }

  private long accessObservation(boolean provider, boolean provesPublic, OffsetDateTime at, String key) {
    return jdbc.queryForObject("""
INSERT INTO secret_risk_evidence(record_kind,kind,occurrence_id,credential_set_id,scope_id,source_kind,verification_level,
 safe_payload,observed_at,effective_from,expires_at,submitted_by_user_id,reviewed_by_user_id,writer_service_id,
 reason_code,evidence_ref,safe_payload_digest,ingestion_key,credential_revision,scope_revision)
VALUES('ASSERTION','ACCESS_SCOPE',?,1,1,?,?,?::jsonb,?,?,?,?,?,?,'FIXTURE',?,decode(repeat('01',32),'hex'),?,1,1)
RETURNING evidence_id
""", Long.class, occurrence, provider ? "PROVIDER_OBSERVATION" : "MANUAL",
        provider ? "PROVIDER_OBSERVED" : "MANUAL_ACCEPTED",
        store.canonical(Map.of("audienceClass", "BROAD", "coverageStatus", provesPublic ? "COMPLETE" : "UNKNOWN",
            "publicAccessConfirmed", provesPublic, "boundedPrincipalCount", 0)),
        at, at, at.plusHours(1), provider ? null : 1L, provider ? null : 1L,
        provider ? "GITHUB_REPOSITORY_METADATA_V1" : null,
        provider ? null : "TICKET:SEC-123", key);
  }

  private void grantGlobalSecurity() {
    jdbc.update("INSERT INTO secret_role_grants(user_id,role,connection_id,granted_by_user_id,grant_source) VALUES(1,'SECURITY',NULL,1,'MANUAL')");
  }

  private long newAsset(String name, String provider, String environment) {
    return jdbc.queryForObject("INSERT INTO assets(name,provider,asset_type,environment) VALUES(?,?,'REPOSITORY',?) RETURNING asset_id",
        Long.class, name + " " + UUID.randomUUID().toString().substring(0, 8), provider, environment);
  }

  private SecretRiskEvidenceService.Submission assetRequest(long asset, String environment, String key,
      List<SecretRiskProvenance.Ref> refs) {
    var now = OffsetDateTime.now(ZoneOffset.UTC);
    return new SecretRiskEvidenceService.Submission(revision(), key, "ASSET_CLASSIFICATION", "OCCURRENCE",
        now, now.plusHours(1), "TICKET:SEC-123",
        Map.of("environment", environment, "sensitive", false, "important", false, "testOnly", false), refs, asset,
        now.minusMinutes(5), now.plusHours(1));
  }

  private String policyDefinition() {
    return jdbc.queryForObject("SELECT policy_version||permission_mapping_manifest::text||encode(content_hash,'hex') FROM secret_severity_policies WHERE state='ACTIVE'", String.class);
  }

  @SuppressWarnings("unchecked")
  private Map<String, Object> context(Map<String, Object> risk) { return (Map<String, Object>) risk.get("analysisContext"); }

  @SuppressWarnings("unchecked")
  private Map<String, Object> part(Map<String, Object> value, String key) { return (Map<String, Object>) value.get(key); }
}
