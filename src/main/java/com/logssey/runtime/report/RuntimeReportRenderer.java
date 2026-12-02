package com.logssey.runtime.report;

import java.util.List;

import org.springframework.stereotype.Component;

@Component
public class RuntimeReportRenderer {

    public String markdown(RuntimeReportEvidenceSnapshot snapshot, RuntimeReportOutput output) {
        StringBuilder markdown = new StringBuilder();
        markdown.append("# 런타임 조사 보고서 · ").append(snapshot.finding().displayId()).append("\n\n")
                .append("> 수집된 증거를 바탕으로 자동 생성된 조사 초안입니다. 최종 판단 전 담당자 검토가 필요합니다.\n\n")
                .append("## 핵심 요약\n\n").append(output.executiveSummary()).append("\n\n")
                .append("## 탐지 개요\n\n").append(output.findingSummary()).append("\n\n")
                .append("## 이벤트 타임라인\n\n");
        output.timeline().forEach(item -> markdown.append("- ").append(item.occurredAt()).append(" · ")
                .append(item.description()).append(" ").append(refs(item.evidenceIds())).append("\n"));
        section(markdown, "관찰된 사실", output.observations().stream()
                .map(item -> item.description() + " " + refs(item.evidenceIds())).toList());
        section(markdown, "가능한 시나리오", output.hypotheses().stream()
                .map(item -> "[" + item.confidence() + "] " + item.title() + " — " + item.description()
                        + " " + refs(item.evidenceIds())).toList());
        section(markdown, "추가 확인 항목", output.recommendedChecks());
        section(markdown, "제한 사항", output.limitations());
        markdown.append("\n## 증거 목록\n\n");
        snapshot.evidence().forEach(event -> markdown.append("- **").append(event.evidenceId()).append("** · ")
                .append(event.source()).append(" · ").append(event.occurredAt()).append(" · ")
                .append(event.process().executable()).append("\n"));
        return markdown.toString();
    }

    private static void section(StringBuilder target, String title, List<String> items) {
        target.append("\n## ").append(title).append("\n\n");
        if (items.isEmpty()) {
            target.append("- 확인된 내용 없음\n");
            return;
        }
        items.forEach(item -> target.append("- ").append(item).append("\n"));
    }

    private static String refs(List<String> evidenceIds) {
        return evidenceIds.stream().map(id -> "[" + id + "]").reduce((left, right) -> left + " " + right).orElse("");
    }
}
