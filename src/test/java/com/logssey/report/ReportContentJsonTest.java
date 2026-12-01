package com.logssey.report;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** 저장소(ReportRepository)와 같은 방식으로 리포트 본문을 저장·읽기 한다. */
class ReportContentJsonTest {
    private final JsonMapper mapper = JsonMapper.builder().build();
    private static final OffsetDateTime NOW = OffsetDateTime.of(2026, 12, 1, 0, 0, 0, 0, ZoneOffset.UTC);

    private static ReportContent content(ReportContent.RiskSignals signals) {
        return new ReportContent("r", ReportPart.SECRET, LocalDate.of(2026, 11, 1), LocalDate.of(2026, 12, 1), NOW, "tester",
                new ReportContent.Overview(true, NOW, false, "h", null, null, null, null),
                new ReportContent.Vulnerabilities("u", Map.of(), 0, 0, 0, List.of()),
                new ReportContent.Remediation(List.of(), ReportAdvice.notGenerated(ReportAdvice.DISABLED, "DISABLED", null, null)),
                List.of(), new ReportContent.Appendix(List.of(), List.of(), List.of()), signals);
    }

    @Test void 위험_신호를_저장하고_그대로_읽는다() {
        var signals = new ReportContent.RiskSignals(
                List.of(new ReportChapter.Signal(ReportChapter.COVERAGE, "검사가 멈춘 위치", true, 30, "곳", "미분류 30", "m")),
                List.of(new ReportChapter.Attention(1, "키 1 (AWS · 테스트)", List.of("진짜일 수 있는 테스트 키"))),
                new ReportChapter.Verdict("CAUTION", "이 리포트의 0건은 믿기 어려워요", "d"));
        var read = mapper.readValue(mapper.writeValueAsString(content(signals)), ReportContent.class);
        assertThat(read.riskSignals()).isEqualTo(signals);
    }

    @Test void 결론과_묶음이_없던_첫_형식의_신호도_읽는다() {
        var json = (ObjectNode) mapper.readTree(mapper.writeValueAsString(content(new ReportContent.RiskSignals(
                List.of(new ReportChapter.Signal(null, "l", true, 1, "곳", null, "m")), List.of(), null))));
        var signals = (ObjectNode) json.get("riskSignals");
        signals.remove("verdict");
        ((ObjectNode) signals.get("items").get(0)).remove("group");
        var read = mapper.readValue(json.toString(), ReportContent.class);
        assertThat(read.riskSignals().verdict()).isNull();
        assertThat(read.riskSignals().items().getFirst().group()).isNull();
        assertThat(read.riskSignals().items().getFirst().label()).isEqualTo("l");
    }

    @Test void 위험_신호가_없던_예전_리포트도_읽는다() {
        var json = (ObjectNode) mapper.readTree(mapper.writeValueAsString(content(null)));
        json.remove("riskSignals");
        var read = mapper.readValue(json.toString(), ReportContent.class);
        assertThat(read.riskSignals()).isNull();
        assertThat(read.overview().headline()).isEqualTo("h");
    }
}
