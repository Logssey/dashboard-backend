package com.logssey.secretworker.validation;

import java.util.Set;

/**
 * 다시 검사해도 결과가 바뀌지 않는 "확인 불가" 사유.
 * 이 사유로 끝난 키는 검사 범위를 덜 본 것이 아니므로 실행 전체를 PARTIAL로 만들지 않는다.
 * 키별 판정 기록(UNCHECKED + 사유)은 그대로 남아 리포트의 "판단 불가" 신호에 쓰인다.
 */
public final class ValidationSkipReasons {
    private static final Set<String> NOT_VALIDATABLE = Set.of(
            "DISABLED", "SYNTHETIC_FIXTURE", "SOURCE_GUARD_BLOCKED", "VALIDATOR_NOT_ALLOWED",
            // 반쪽 키(비밀키·세션 토큰 없음)와 지원하지 않는 종류는 제공자에게 물어볼 수 없다.
            "INCOMPLETE_PAIR", "MISSING_SESSION_TOKEN", "UNSUPPORTED_TYPE",
            // 범위의 검증 승인이 없으면 사람이 승인하기 전까지 물어보지 않는다 (DISABLED와 같은 설정 문제)
            "NOT_APPROVED");

    private ValidationSkipReasons() { }

    public static boolean notValidatable(String reasonCode) {
        return reasonCode != null && NOT_VALIDATABLE.contains(reasonCode);
    }

    public static boolean notValidatable(AwsValidationResult.Reason reason) {
        return reason != null && notValidatable(reason.name());
    }
}
