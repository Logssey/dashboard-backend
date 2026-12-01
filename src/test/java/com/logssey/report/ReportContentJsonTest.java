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
                List.of(new ReportChapter.Signal("검사에서 빠진 위치", true, 30, "곳", "운영 0 · 테스트 0 · 미분류 30", "m")),
                List.of(new ReportChapter.Attention(1, "키 1 (AWS · 테스트)", List.of("진짜 키 가능성"))));
        var read = mapper.readValue(mapper.writeValueAsString(content(signals)), ReportContent.class);
        assertThat(read.riskSignals()).isEqualTo(signals);
    }

    @Test void 위험_신호가_없던_예전_리포트도_읽는다() {
        var json = (ObjectNode) mapper.readTree(mapper.writeValueAsString(content(null)));
        json.remove("riskSignals");
        var read = mapper.readValue(json.toString(), ReportContent.class);
        assertThat(read.riskSignals()).isNull();
        assertThat(read.overview().headline()).isEqualTo("h");
    }
}
