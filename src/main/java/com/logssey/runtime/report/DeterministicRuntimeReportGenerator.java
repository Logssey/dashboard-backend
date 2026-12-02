package com.logssey.runtime.report;

import java.util.List;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Safe development provider. It proves the report pipeline without pretending to perform AI
 * analysis; the configured Claude adapter replaces only this boundary in production.
 */
@Component
@ConditionalOnProperty(name = "logssey.runtime.report.provider", havingValue = "deterministic")
public class DeterministicRuntimeReportGenerator implements RuntimeReportGenerator {

    @Override
    public RuntimeReportGenerationResult generate(RuntimeReportEvidenceSnapshot snapshot) {
        var finding = snapshot.finding();
        List<RuntimeReportOutput.TimelineItem> timeline = snapshot.evidence().stream()
                .map(event -> new RuntimeReportOutput.TimelineItem(
                        event.occurredAt(),
                        event.process().executable() + " · " + event.target().operation()
                                + " " + event.target().name(),
                        List.of(event.evidenceId())))
                .toList();
        List<String> allEvidence = snapshot.evidence().stream()
                .map(RuntimeReportEvidenceSnapshot.Evidence::evidenceId)
                .toList();
        List<RuntimeReportOutput.Observation> observations = allEvidence.isEmpty()
                ? List.of()
                : List.of(new RuntimeReportOutput.Observation(
                        "이 Finding에는 정규화된 런타임 이벤트 " + snapshot.totalEvidenceCount() + "건이 연결되어 있습니다.",
                        allEvidence));
        List<String> limitations = snapshot.evidenceTruncated()
                ? List.of("전체 이벤트 중 최신 " + snapshot.evidence().size() + "건만 보고서 Snapshot에 포함되었습니다.",
                        "이 개발용 Generator는 공격 의도나 영향 범위를 추론하지 않습니다.")
                : List.of("이 개발용 Generator는 공격 의도나 영향 범위를 추론하지 않습니다.");
        RuntimeReportOutput output = new RuntimeReportOutput(
                finding.rule().title() + " 탐지 결과를 기반으로 조사용 초안을 생성했습니다.",
                finding.displayId() + " · " + finding.rule().key() + " · " + finding.occurrenceCount() + "회 발생",
                timeline,
                observations,
                List.of(),
                List.of("연결된 이벤트의 실행 인자와 발생 자산을 확인하세요.",
                        "필요한 경우 네트워크 및 애플리케이션 로그와 시간대를 맞춰 비교하세요."),
                limitations);
        return new RuntimeReportGenerationResult(output, null, null);
    }

    @Override
    public String provider() {
        return "DETERMINISTIC";
    }
}
