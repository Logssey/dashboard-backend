package com.logssey.report;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** 가상 데이터로 인쇄용 HTML을 검증한다. DB·브라우저·네트워크는 사용하지 않는다. */
class ReportHtmlReadableTest {
    private static final OffsetDateTime NOW = OffsetDateTime.of(2026, 11, 25, 0, 0, 0, 0, ZoneOffset.UTC);
    private static final ReportAdvice OFF = ReportAdvice.notGenerated(ReportAdvice.DISABLED, "DISABLED", null, null);

    private static ReportContent content(ReportPart part, boolean connected, Map<String, Long> counts,
                                         List<ReportFinding> findings, List<ReportContent.Priority> priorities) {
        return new ReportContent("<unsafe title>", part, LocalDate.of(2026, 10, 26), LocalDate.of(2026, 11, 25),
                NOW, "tester", new ReportContent.Overview(connected, NOW, false, "<unsafe headline>", null, null, null, null),
                new ReportContent.Vulnerabilities("항목", counts, 0, 0, 0, findings),
                new ReportContent.Remediation(List.of(), OFF), priorities,
                new ReportContent.Appendix(List.of(), List.of(), List.of()));
    }

    private static String html(ReportContent content) {
        return new String(ReportHtmlRenderer.render(1, content).content(), StandardCharsets.UTF_8);
    }

    @Test
    void 연결되지_않은_상태는_0건이_아닌_판단_불가로_표시한다() {
        String html = html(content(ReportPart.SECRET, false, Map.of(), List.of(), List.of()));
        assertThat(html).contains("데이터가 연결되지 않아 위험을 판단할 수 없습니다", "빈칸은 0건이 아닙니다");
        assertThat(html).contains("처리 우선순위", "발견된 취약점", "공통 조치 방안", "부록");
        assertThat(html).contains("&lt;unsafe title&gt;").doesNotContain("<unsafe title>");
    }

    @Test
    void 누락된_위험도와_기한은_0으로_표시하지_않는다() {
        var f = new ReportFinding("sample", "샘플", "UNASSESSED", null, null, null, null, null, null, false, null, null, null);
        String html = html(content(ReportPart.SECRET, true, Map.of("UNASSESSED", 1L), List.of(f), List.of()));
        assertThat(html).contains("<span>High</span><strong>—</strong>", "기한 초과 — · 7일 안 — · 기한 미지정 1건");
        assertThat(html).contains("미평가 항목과 상세 목록을 확인하세요");
    }

    @Test
    void 표의_날짜는_다른_긴_내용과_달리_한_줄을_유지한다() {
        var f = new ReportFinding("sample", "긴 가상 항목", "HIGH", null, null, "긴 위치", "긴 근거", NOW,
                NOW.plusDays(10), false, null, null, null);
        String html = html(content(ReportPart.IAC, true, Map.of("HIGH", 1L), List.of(f), List.of()));
        assertThat(html).contains(".report-date{white-space:nowrap;overflow-wrap:normal}")
                .contains("<td class=\"report-date\">2026-11-25</td>",
                        "<td class=\"report-date\">2026-12-05</td>");
    }

    @Test
    void 위험_조건은_파트에_맞춰_설명하고_동적_문구는_이스케이프한다() {
        String iac = html(content(ReportPart.IAC, true, Map.of(), List.of(), List.of()));
        String vuln = html(content(ReportPart.VULNERABILITY, true, Map.of(), List.of(), List.of()));
        assertThat(iac).contains("실제 침해나 유출이 확인됐다는 뜻은 아닙니다", "&lt;unsafe headline&gt;")
                .doesNotContain("<unsafe headline>");
        assertThat(vuln).contains("심각도와 서비스에서 해당 취약점에 도달할 수 있는지는 다른 정보");
    }

    @Test
    void 알_수_없는_위험도는_속성에_삽입하지_않는다() {
        var f = new ReportFinding("sample", "샘플", "HIGH\" onclick=\"alert(1)", null, null, null, null,
                null, null, false, null, null, null);
        var priority = new ReportContent.Priority(1, f, false);
        String html = html(content(ReportPart.IAC, true, Map.of(), List.of(f), List.of(priority)));
        assertThat(html).contains("class=\"pill unassessed\"").doesNotContain("onclick=\"alert(1)");
    }

    @Test
    void 연결되었지만_기준시각이_없고_빈_결과면_수집여부_확인을_요청한다() {
        var c = content(ReportPart.SECRET, true, Map.of(), List.of(), List.of());
        var noTimestamp = new ReportContent(c.name(), c.part(), c.periodFrom(), c.periodTo(), c.createdAt(), c.createdBy(),
                new ReportContent.Overview(true, null, true, "", null, null, null, null), c.vulnerabilities(),
                c.remediation(), c.priorities(), c.appendix());
        String html = html(noTimestamp);
        assertThat(html).contains("데이터 기준 시각이 없어 수집 여부와 점검 범위를 확인해야 합니다.")
                .doesNotContain("열린 취약점이 없습니다.", "비밀값·계정 ID·내부 식별자는 싣지 않음", "24시간 넘게 갱신");
    }

    @Test
    void AI_조치_계획_제목은_내용과_함께_묶여_쪽_끝에_홀로_남지_않는다() {
        String html = html(content(ReportPart.VULNERABILITY, true, Map.of(), List.of(), List.of()));
        assertThat(html).contains(".keep-with-next{break-inside:avoid;page-break-inside:avoid}")
                .contains("<div class=\"keep-with-next\"><h3>AI 전체 조치 계획</h3><div class=\"empty\">");
        int open = html.indexOf("<div class=\"keep-with-next\">");
        assertThat(html.indexOf("</section>", open)).isGreaterThan(html.indexOf("</div></div>", open));
    }
}
