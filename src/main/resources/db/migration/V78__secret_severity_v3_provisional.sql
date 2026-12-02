-- severity-v3: 근거가 비어 있어도 확인된 칸만으로 잠정 등급을 매긴다.
-- 사용 중인 정책(v2)은 수정할 수 없어서, v3를 새로 만들고 v2를 은퇴시킨다.
-- 정책 상태가 바뀌면 기존 트리거가 모든 위치의 근거 버전을 올려 다시 평가한다.
--
-- 잠정 규칙의 원칙
--   1. 보관 판정을 모르면 부적정으로 본다 (exposure UNKNOWN = ABNORMAL과 같은 규칙)
--   2. 접근 범위를 모르면 공개(BROAD)로 본다
--   3. 권한을 모르면 높음까지만 준다
--   4. 진짜 키인지 불확실하면 중간
-- 잠정 여부는 규칙이 아니라 엔진이 입력값으로 판단해 PROVISIONAL_SEVERITY 이유를 남긴다.

INSERT INTO secret_severity_policies(policy_version,state,engine_version,normalizer_version,freshness_profile_version,
 freshness_profile,permission_mapping_manifest,content_hash,approval_mode,release_ref)
SELECT 'severity-v3','DRAFT',engine_version,normalizer_version,freshness_profile_version,
 freshness_profile,permission_mapping_manifest,sha256(convert_to('severity-v3:reviewed-migration-V78','UTF8')),
 'RELEASE_REVIEW','MIGRATION_REVIEW:V78'
FROM secret_severity_policies WHERE state='ACTIVE';

WITH r(id,n,exposure,ranges,credential,impact,abuse,status,severity,reason) AS (VALUES
 ('R00',0,ARRAY['NORMAL'],NULL::text[],NULL::text[],NULL::text[],NULL::text[],'NOT_APPLICABLE',NULL::text,'RULE_MATCHED'),
 ('R01',1,ARRAY['ABNORMAL','UNKNOWN'],NULL,NULL,NULL,ARRAY['CONFIRMED'],'ASSESSED','CRITICAL','RULE_MATCHED'),
 ('R02',2,ARRAY['ABNORMAL','UNKNOWN'],ARRAY['BROAD'],ARRAY['CONFIRMED'],ARRAY['ADMIN'],NULL,'ASSESSED','CRITICAL','RULE_MATCHED'),
 ('R03',3,ARRAY['ABNORMAL','UNKNOWN'],ARRAY['BOUNDED'],ARRAY['CONFIRMED'],ARRAY['ADMIN'],NULL,'ASSESSED','HIGH','RULE_MATCHED'),
 ('R04',4,ARRAY['ABNORMAL','UNKNOWN'],ARRAY['BROAD','BOUNDED'],ARRAY['CONFIRMED'],ARRAY['IMPORTANT'],NULL,'ASSESSED','HIGH','RULE_MATCHED'),
 ('R05',5,ARRAY['ABNORMAL','UNKNOWN'],ARRAY['BROAD','BOUNDED'],ARRAY['CONFIRMED'],ARRAY['LIMITED'],NULL,'ASSESSED','MEDIUM','RULE_MATCHED'),
 ('R06',6,ARRAY['ABNORMAL','UNKNOWN'],ARRAY['BROAD'],ARRAY['CONFIRMED'],ARRAY['MINIMAL'],NULL,'ASSESSED','MEDIUM','RULE_MATCHED'),
 ('R07',7,ARRAY['ABNORMAL','UNKNOWN'],ARRAY['BOUNDED'],ARRAY['CONFIRMED'],ARRAY['MINIMAL'],NULL,'ASSESSED','LOW','RULE_MATCHED'),
 ('R10',10,ARRAY['ABNORMAL','UNKNOWN'],NULL,ARRAY['CANDIDATE'],NULL,NULL,'ASSESSED','MEDIUM','PROVISIONAL_RULE_MATCHED'),
 ('R11',11,ARRAY['ABNORMAL','UNKNOWN'],NULL,ARRAY['CONFIRMED'],ARRAY['UNKNOWN'],NULL,'ASSESSED','HIGH','PROVISIONAL_RULE_MATCHED'),
 ('R12',12,ARRAY['ABNORMAL','UNKNOWN'],ARRAY['UNKNOWN'],ARRAY['CONFIRMED'],ARRAY['ADMIN'],NULL,'ASSESSED','CRITICAL','PROVISIONAL_RULE_MATCHED'),
 ('R13',13,ARRAY['ABNORMAL','UNKNOWN'],ARRAY['UNKNOWN'],ARRAY['CONFIRMED'],ARRAY['IMPORTANT'],NULL,'ASSESSED','HIGH','PROVISIONAL_RULE_MATCHED'),
 ('R14',14,ARRAY['ABNORMAL','UNKNOWN'],ARRAY['UNKNOWN'],ARRAY['CONFIRMED'],ARRAY['LIMITED','MINIMAL'],NULL,'ASSESSED','MEDIUM','PROVISIONAL_RULE_MATCHED'),
 ('R99',99,NULL,NULL,NULL,NULL,NULL,'UNASSESSED',NULL,'EVIDENCE_INCOMPLETE'))
INSERT INTO secret_severity_rules(policy_id,rule_id,ordinal,conditions,result_status,result_severity,reason_code)
SELECT p.policy_id,r.id,r.n,jsonb_build_object(
 'exposure',CASE WHEN r.exposure IS NULL THEN '{"op":"ANY"}'::jsonb ELSE jsonb_build_object('op','IN','values',to_jsonb(r.exposure)) END,
 'exposureRange',CASE WHEN r.ranges IS NULL THEN '{"op":"ANY"}'::jsonb ELSE jsonb_build_object('op','IN','values',to_jsonb(r.ranges)) END,
 'credential',CASE WHEN r.credential IS NULL THEN '{"op":"ANY"}'::jsonb ELSE jsonb_build_object('op','IN','values',to_jsonb(r.credential)) END,
 'impact',CASE WHEN r.impact IS NULL THEN '{"op":"ANY"}'::jsonb ELSE jsonb_build_object('op','IN','values',to_jsonb(r.impact)) END,
 'abuse',CASE WHEN r.abuse IS NULL THEN '{"op":"ANY"}'::jsonb ELSE jsonb_build_object('op','IN','values',to_jsonb(r.abuse)) END,
 'validity','{"op":"ANY"}'::jsonb),r.status,r.severity,r.reason
FROM r CROSS JOIN secret_severity_policies p WHERE p.policy_version='severity-v3';

UPDATE secret_severity_policies p SET content_hash=sha256(convert_to(
 p.freshness_profile::text||p.permission_mapping_manifest::text||
 (SELECT string_agg(r.rule_id||r.conditions::text||r.result_status||COALESCE(r.result_severity,''),',' ORDER BY r.ordinal)
  FROM secret_severity_rules r WHERE r.policy_id=p.policy_id),'UTF8'))
WHERE p.policy_version='severity-v3';

-- 활성 정책은 하나만 둘 수 있어서 v2를 먼저 은퇴시키고 v3를 켠다.
UPDATE secret_severity_policies SET state='RETIRED',retired_at=clock_timestamp(),valid_until=clock_timestamp()
WHERE state='ACTIVE' AND policy_version<>'severity-v3';
UPDATE secret_severity_policies SET state='ACTIVE',approved_at=clock_timestamp(),activated_at=clock_timestamp(),valid_from=clock_timestamp()
WHERE policy_version='severity-v3' AND state='DRAFT';
