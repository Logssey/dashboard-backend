-- 다시 검사해도 바뀌지 않는 "확인 불가" 사유(반쪽 키, 세션 토큰 없음, 지원하지 않는 종류)는
-- 검사 범위를 덜 본 것이 아니므로 범위의 검증 단계를 PARTIAL로 만들지 않는다.
-- 키별 판정 기록(secret_validation_attempts)은 바꾸지 않는다. V45 함수에서 incomplete 조건만 달라졌다.
CREATE OR REPLACE FUNCTION secret_record_scope_evidence(target BIGINT, validation_failed BOOLEAN)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    s secret_run_scopes%ROWTYPE;
    t secret_tool_runs%ROWTYPE;
    a RECORD;
    candidates BIGINT;
    current_attempt INTEGER;
BEGIN
    SELECT * INTO STRICT s FROM secret_run_scopes WHERE run_scope_id=target;
    IF s.evidence_version IS NULL THEN RETURN; END IF;
    IF right(s.snapshot_content_type,9)='_METADATA' THEN
        UPDATE secret_run_scopes SET detection_stage_status='SKIPPED', detection_reason_code='NOT_APPLICABLE_METADATA',
            validation_stage_status='SKIPPED', validation_reason_code='NOT_APPLICABLE_METADATA', validation_required=false
        WHERE run_scope_id=target;
        RETURN;
    END IF;
    SELECT j.attempt_no INTO current_attempt FROM secret_scan_runs r JOIN secret_jobs j USING(job_id) WHERE r.run_id=s.run_id;
    SELECT * INTO t FROM secret_tool_runs WHERE run_scope_id=target AND engine='GITLEAKS';
    SELECT count(*) INTO candidates FROM secret_findings WHERE tool_run_id=t.tool_run_id;
    WITH observations AS (
      SELECT v.credential_set_id,v.result,v.reason_code
      FROM secret_validation_attempts v
      WHERE v.run_id=s.run_id AND v.attempt_state='COMPLETED'
        AND (v.evidence_version=0 OR v.attempt_no=current_attempt AND v.scope_id=s.scope_id)
      UNION ALL
      SELECT v.credential_set_id,v.result,v.reason_code FROM secret_validation_reuses reuse
      JOIN secret_validation_attempts v ON v.attempt_id=reuse.source_attempt_id
      WHERE reuse.run_id=s.run_id AND reuse.run_scope_id=target AND reuse.attempt_no=current_attempt
    )
    SELECT count(*) AS total,
        count(*) FILTER(WHERE v.result IN ('VALID','INVALID')) AS checked,
        count(*) FILTER(WHERE v.result='UNKNOWN' OR v.result='UNCHECKED' AND v.reason_code NOT IN ('DISABLED','SYNTHETIC_FIXTURE','SOURCE_GUARD_BLOCKED','VALIDATOR_NOT_ALLOWED',
            'INCOMPLETE_PAIR','MISSING_SESSION_TOKEN','UNSUPPORTED_TYPE')) AS incomplete,
        count(*) FILTER(WHERE v.reason_code='DISABLED') AS disabled,
        count(*) FILTER(WHERE v.reason_code='SYNTHETIC_FIXTURE') AS fixture,
        count(*) FILTER(WHERE v.reason_code='SOURCE_GUARD_BLOCKED') AS guarded,
        count(*) FILTER(WHERE v.reason_code='VALIDATOR_NOT_ALLOWED') AS disallowed
    INTO a FROM observations v
    WHERE EXISTS (
        SELECT 1 FROM secret_findings f JOIN secret_occurrences o ON o.occurrence_id=f.occurrence_id
        WHERE f.tool_run_id=t.tool_run_id AND o.credential_set_id=v.credential_set_id);
    UPDATE secret_run_scopes SET
        detection_stage_status=COALESCE(t.status, CASE WHEN collection_status='SUCCEEDED' AND object_count=0 THEN 'SKIPPED' END),
        detection_reason_code=CASE WHEN t.tool_run_id IS NOT NULL THEN t.failure_code
             WHEN collection_status='SUCCEEDED' AND object_count=0 THEN 'NO_OBJECTS' ELSE 'DETECTION_NOT_RUN' END,
        validation_stage_status=CASE WHEN validation_failed OR a.incomplete>0 THEN 'PARTIAL'
             WHEN a.checked>0 THEN 'SUCCEEDED' ELSE 'SKIPPED' END,
        validation_reason_code=CASE WHEN validation_failed THEN 'VALIDATION_ATTEMPT_FAILED'
             WHEN a.incomplete>0 THEN 'VALIDATION_INCONCLUSIVE' WHEN a.checked>0 THEN NULL
             WHEN a.disabled>0 THEN 'VALIDATION_DISABLED' WHEN a.fixture>0 THEN 'SYNTHETIC_FIXTURE'
             WHEN a.guarded>0 THEN 'SOURCE_GUARD_BLOCKED'
             WHEN a.disallowed>0 THEN 'VALIDATOR_NOT_ALLOWED'
             WHEN candidates=0 THEN 'NO_CANDIDATES' ELSE 'NO_SUPPORTED_VALIDATOR' END,
        validation_required=(validation_failed OR a.checked>0 OR a.incomplete>0)
    WHERE run_scope_id=target;
END $$;
