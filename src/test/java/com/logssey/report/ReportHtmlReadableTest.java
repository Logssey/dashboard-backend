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
    void 모바일_화면에서는_A4_고정폭을_해제하고_인쇄_규칙은_유지한다() {
        String html = html(content(ReportPart.IAC, true, Map.of(), List.of(), List.of()));
        assertThat(html)
                .contains("@media screen and (max-width:820px){.report{width:100%")
                .contains("table{display:block;max-width:100%;overflow-x:auto}")
                .contains("@media print{html,body{background:white}")
                .contains("@page{size:A4;margin:0}");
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

    @Test
    void 결론을_숫자보다_먼저_보여주고_신호를_묶음별로_있음만_자세히_그린다() {
        var base = content(ReportPart.SECRET, true, Map.of(), List.of(), List.of());
        var signals = new ReportContent.RiskSignals(List.of(
                new ReportChapter.Signal(ReportChapter.KEY_RISK, "진짜일 수 있는 테스트 키", true, 1, "개 키", "테스트 1", "<의미>"),
                new ReportChapter.Signal(ReportChapter.KEY_RISK, "유효한 키가 지금도 있음", false, 0, "개 키", null, "교체"),
                new ReportChapter.Signal(ReportChapter.COVERAGE, "검사가 멈춘 위치", true, 30, "곳", "미분류 30", "멈춤")),
                List.of(new ReportChapter.Attention(1, "키 1 (AWS · <테스트>)", List.of("진짜일 수 있는 테스트 키"))),
                new ReportChapter.Verdict("WARNING", "진짜일 수 있는 테스트 키가 1개 있어요", "검사가 불완전해요"));
        var remediation = new ReportContent.Remediation(List.of(
                new ReportContent.Action(1, "진짜일 수 있는 테스트 키 다시 검토", "확인하세요", "키 1개 (테스트 1)", "/secrets", List.of()),
                new ReportContent.Action(2, "검사가 멈춘 대상 다시 검사하기", "다시 넣으세요", "멈춘 키 29개", "/secrets/connections", List.of())),
                base.remediation().advice());
        var withSignals = new ReportContent(base.name(), base.part(), base.periodFrom(), base.periodTo(), base.createdAt(),
                base.createdBy(), base.overview(), base.vulnerabilities(), remediation, base.priorities(),
                base.appendix(), signals);
        String html = html(withSignals);
        assertThat(html).contains("class=\"verdict warning\"", "진짜일 수 있는 테스트 키가 1개 있어요",
                "먼저 할 일", "검사가 멈춘 대상 다시 검사하기", "멈춘 키 29개",
                "키가 위험한가", "검사 결과를 믿을 수 있나", "1개 신호", "30곳", "미분류 30",
                "없음: 유효한 키가 지금도 있음", "먼저 볼 키");
        assertThat(html).contains("&lt;의미&gt;", "키 1 (AWS · &lt;테스트&gt;)").doesNotContain("<의미>", "<테스트>");
        // 결론 → 운영 기준 집계(숫자) → 신호 순서. "결론"이 두 번 나오지 않는다
        assertThat(html.indexOf("class=\"verdict")).isLessThan(html.indexOf("운영 기준 집계"));
        assertThat(html.indexOf("운영 기준 집계")).isLessThan(html.indexOf("class=\"signals\""));
        assertThat(html).doesNotContain("먼저 읽는 결론");
        // 1 처리 우선순위가 비어도 "열린 항목이 없다"고만 끝내지 않고 위의 할 일로 안내한다
        int priorities = html.indexOf("처리 우선순위</h2>"), vulnerabilities = html.indexOf("발견된 취약점</h2>");
        String section1 = html.substring(priorities, vulnerabilities);
        assertThat(section1).contains("위의 결론과 먼저 할 일부터 확인하세요").doesNotContain("리포트에 열린 항목이 없습니다");
        // 관련 항목이 없는 조치에 "관련 항목 0건"을 적지 않는다
        assertThat(html).doesNotContain("관련 항목 0건");
    }

    @Test
    void 묶음과_결론이_없는_이전_형식_신호도_그린다() {
        var base = content(ReportPart.SECRET, true, Map.of(), List.of(), List.of());
        var old = new ReportContent(base.name(), base.part(), base.periodFrom(), base.periodTo(), base.createdAt(),
                base.createdBy(), base.overview(), base.vulnerabilities(), base.remediation(), base.priorities(),
                base.appendix(), new ReportContent.RiskSignals(List.of(
                        new ReportChapter.Signal(null, "검사에서 빠진 위치", true, 30, "곳", "운영 0 · 테스트 0 · 미분류 30", "m")),
                        List.of(), null));
        String html = html(old);
        assertThat(html).contains("위험 신호", "검사에서 빠진 위치", "30곳").doesNotContain("class=\"verdict");
    }

    @Test
    void 위험_신호가_없는_예전_리포트에는_신호_칸을_그리지_않는다() {
        String html = html(content(ReportPart.SECRET, true, Map.of(), List.of(), List.of()));
        assertThat(html).doesNotContain("class=\"signals\"").doesNotContain("먼저 볼 대상");
    }
}
