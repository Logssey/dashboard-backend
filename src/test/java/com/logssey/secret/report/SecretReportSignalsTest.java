package com.logssey.secret.report;

import static org.assertj.core.api.Assertions.assertThat;

import com.logssey.report.ReportChapter;
import com.logssey.secret.query.SecretLocationRepository;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class SecretReportSignalsTest {
    private static final OffsetDateTime NOW = OffsetDateTime.parse("2026-12-01T12:00:00Z");
    private static final String PRIVATE = "EXAMPLE_private_label_repo_path";

    private static SecretLocationRepository.Row row(long secret, long occurrence, long scope, String origin, String presence,
                                                    String exposure, String validity, String component, String action) {
        return new SecretLocationRepository.Row(secret, "AWS", "AWS_ACCESS_KEY_PAIR", component, PRIVATE, occurrence, 2, scope,
                "GITHUB", origin, "UNKNOWN", exposure, presence, NOW.minusDays(10), NOW.minusDays(6), null, 1, 1, null,
                action, null, null, validity, null, null, null, null, null, null, null, null, false, false, null);
    }

    private static ReportChapter.Signal signal(SecretReportSignals.Signals s, String label) {
        return s.items().stream().filter(i -> i.label().equals(label)).findFirst().orElseThrow();
    }

    /** 오늘 운영과 같은 모양: 검사 멈춤 2곳, 진짜일 수 있는 테스트 키, GitHub 끝까지 성공한 검사 없음 */
    private static SecretReportSignals.Signals today() {
        var rows = List.of(
                row(1, 11, 6, "UNCLASSIFIED", "UNKNOWN", "ABNORMAL", "UNCHECKED", "CONFIRMED", null),
                row(2, 12, 16, "UNCLASSIFIED", "UNKNOWN", "NORMAL", "UNCHECKED", "CONFIRMED", null),
                row(3, 13, 18, "UNCLASSIFIED", "PRESENT", "NORMAL", "UNCHECKED", "CONFIRMED", null),
                row(4, 14, 15, "TEST", "UNKNOWN", "NORMAL", "UNCHECKED", "CONFIRMED", null),
                // 키 목록 정보(메타데이터)는 노출 신호가 아니다
                row(5, 15, 10, "PRODUCTION", "PRESENT", "ABNORMAL", "VALID", "METADATA_ONLY", null));
        return SecretReportSignals.compute(rows, Map.of(4L, "POSSIBLE_REAL", 3L, "VERIFIED_SYNTHETIC"), Set.of(6L, 16L),
                List.of(new SecretReportSignals.ConnectionScan("GITHUB", null),
                        new SecretReportSignals.ConnectionScan("AWS", NOW.minusDays(1))), NOW);
    }

    @Test void 신호를_키_위험과_검사_신뢰도로_나누고_0인_출처는_적지_않는다() {
        var result = today();
        assertThat(result.items()).extracting(ReportChapter.Signal::group).containsExactly(
                ReportChapter.KEY_RISK, ReportChapter.KEY_RISK, ReportChapter.KEY_RISK,
                ReportChapter.COVERAGE, ReportChapter.COVERAGE, ReportChapter.COVERAGE);
        assertThat(signal(result, "진짜일 수 있는 테스트 키")).satisfies(s -> {
            assertThat(s.found()).isTrue();
            assertThat(s.origins()).isEqualTo("테스트 1");
        });
        assertThat(signal(result, "검사가 멈춘 위치")).satisfies(s -> {
            assertThat(s.count()).isEqualTo(2);
            assertThat(s.origins()).isEqualTo("미분류 2");
        });
        assertThat(signal(result, "있는지 없는지 모름").origins()).isEqualTo("테스트 1");
        assertThat(signal(result, "끝까지 성공한 검사 없음").origins()).isEqualTo("GITHUB");
        // 메타데이터의 VALID 는 노출된 키가 아니고, 없는 신호는 출처를 적지 않는다
        assertThat(signal(result, "유효한 키가 지금도 있음")).satisfies(s -> {
            assertThat(s.found()).isFalse();
            assertThat(s.origins()).isNull();
        });
        assertThat(signal(result, "있으면 안 되는 곳의 키").found()).isFalse();
    }

    @Test void 결론은_키_위험을_먼저_말하고_검사를_믿기_어려우면_덧붙인다() {
        var v = today().verdict();
        assertThat(v.level()).isEqualTo("WARNING");
        assertThat(v.title()).isEqualTo("진짜일 수 있는 테스트 키가 1개 있어요");
        assertThat(v.detail()).contains("운영 기준 0건도 믿기 어려워요", "검사가 멈춘 대상 2곳", "GITHUB 끝까지 성공한 검사 없음",
                "있는지 없는지 모르는 위치 1곳");
    }

    @Test void 먼저_할_일은_같은_원인을_하나로_묶어_급한_순으로_만든다() {
        var actions = today().actions();
        assertThat(actions).extracting(ReportChapter.Remediation::title).containsExactly(
                "진짜일 수 있는 테스트 키 다시 검토", "검사가 멈춘 대상 다시 검사하기", "전체 검사가 끝까지 성공하도록 정리");
        assertThat(actions.get(1).how()).contains("검사 대상 2곳");
        assertThat(actions.get(1).impact()).isEqualTo("멈춘 키 2개 · 위치 2곳");
        assertThat(actions.get(2).how()).startsWith("GITHUB 연결에");
        assertThat(actions).extracting(ReportChapter.Remediation::link).doesNotContainNull();
    }

    @Test void 먼저_볼_키에는_키_자체가_위험한_것만_올린다() {
        var attention = today().attention();
        // 검사가 멈춘 것만으로는 올리지 않는다 (먼저 할 일에서 한 번에 다룬다)
        assertThat(attention).hasSize(1);
        assertThat(attention.getFirst().label()).isEqualTo("키 1 (AWS · 테스트)");
        assertThat(attention.getFirst().reasons()).containsExactly("진짜일 수 있는 테스트 키", "있는지 모름 1곳");
    }

    @Test void 유효한_키는_가장_위험하다고_말한다() {
        var rows = List.of(
                row(1, 11, 18, "UNCLASSIFIED", "UNKNOWN", "NORMAL", "UNCHECKED", "CONFIRMED", null),
                row(2, 12, 18, "PRODUCTION", "PRESENT", "ABNORMAL", "VALID", "CONFIRMED", null));
        var result = SecretReportSignals.compute(rows, Map.of(), Set.of(), List.of(), NOW);
        assertThat(result.verdict().level()).isEqualTo("DANGER");
        assertThat(result.verdict().title()).isEqualTo("지금 쓸 수 있는 키가 1개 남아 있어요");
        assertThat(result.actions().getFirst().title()).isEqualTo("유효한 키 교체·폐기");
        assertThat(result.attention().getFirst().label()).isEqualTo("키 1 (AWS · 운영)");
        assertThat(result.attention().getFirst().reasons()).containsExactly("지금 쓸 수 있는 키", "있으면 안 되는 곳 1곳");
    }

    @Test void 키_위험_없이_검사만_불완전하면_0건을_믿기_어렵다고_말한다() {
        var rows = List.of(row(1, 11, 6, "UNCLASSIFIED", "UNKNOWN", "NORMAL", "UNCHECKED", "CONFIRMED", null));
        var result = SecretReportSignals.compute(rows, Map.of(), Set.of(6L), List.of(), NOW);
        assertThat(result.verdict().level()).isEqualTo("CAUTION");
        assertThat(result.verdict().title()).isEqualTo("이 리포트의 0건은 믿기 어려워요");
        assertThat(result.attention()).isEmpty();
        assertThat(result.coverageProblem()).isTrue();
    }

    @Test void 해결된_위치와_사라진_위치는_신호가_아니고_신호가_없으면_OK다() {
        var rows = List.of(
                row(1, 11, 18, "PRODUCTION", "PRESENT", "ABNORMAL", "VALID", "CONFIRMED", "RESOLVED"),
                row(2, 12, 6, "PRODUCTION", "MISSING", "ABNORMAL", "UNCHECKED", "CONFIRMED", null));
        var result = SecretReportSignals.compute(rows, Map.of(), Set.of(6L),
                List.of(new SecretReportSignals.ConnectionScan("GITHUB", NOW.minusHours(3))), NOW);
        assertThat(result.items()).allSatisfy(s -> assertThat(s.found()).isFalse());
        assertThat(result.attention()).isEmpty();
        assertThat(result.actions()).isEmpty();
        assertThat(result.verdict().level()).isEqualTo("OK");
        assertThat(result.coverageProblem()).isFalse();
    }

    @Test void 발급처가_사용_불가로_확인한_테스트_키는_급한_위험에서_빼고_뒤로_미룬다() {
        // 같은 키의 위치 하나는 발급처 확인 결과 INVALID, 다른 위치는 확인 전
        var rows = List.of(
                row(4, 14, 15, "TEST", "PRESENT", "NORMAL", "INVALID", "CONFIRMED", null),
                row(4, 15, 15, "TEST", "UNKNOWN", "NORMAL", "UNCHECKED", "CONFIRMED", null),
                row(7, 16, 15, "TEST", "PRESENT", "NORMAL", "UNCHECKED", "CONFIRMED", null));
        var result = SecretReportSignals.compute(rows, Map.of(4L, "POSSIBLE_REAL"), Set.of(),
                List.of(new SecretReportSignals.ConnectionScan("GITHUB", NOW.minusHours(3))), NOW);
        assertThat(signal(result, "진짜일 수 있는 테스트 키")).satisfies(s -> {
            assertThat(s.found()).isFalse();
            assertThat(s.meaning()).contains("사용할 수 없는 키 1개는 급하지 않아 따로 셌습니다");
        });
        assertThat(result.verdict().level()).isNotEqualTo("WARNING");
        assertThat(result.actions()).extracting(ReportChapter.Remediation::title)
                .containsExactly("전체 검사가 끝까지 성공하도록 정리", "사용할 수 없는 테스트 키 기록 정리 (급하지 않음)");
        assertThat(result.actions().getLast().impact()).isEqualTo("키 1개 (테스트 1)");
        assertThat(result.attention()).singleElement().satisfies(a -> assertThat(a.reasons())
                .containsExactly("진짜일 수 있지만 발급처 확인 결과 사용 불가", "있는지 모름 1곳"));
    }

    @Test void 쓸_수_있다는_결과가_하나라도_있으면_사용_불가로_보지_않는다() {
        var rows = List.of(
                row(4, 14, 15, "TEST", "PRESENT", "NORMAL", "INVALID", "CONFIRMED", null),
                row(4, 15, 15, "TEST", "PRESENT", "NORMAL", "VALID", "CONFIRMED", null));
        var result = SecretReportSignals.compute(rows, Map.of(4L, "POSSIBLE_REAL"), Set.of(), List.of(), NOW);
        assertThat(signal(result, "진짜일 수 있는 테스트 키").found()).isTrue();
        assertThat(result.verdict().level()).isEqualTo("DANGER");
    }

    @Test void 이름이나_위치를_싣지_않고_정해진_발급처_코드만_쓴다() {
        var odd = new SecretLocationRepository.Row(1, "acme-prod-key", "X", "CONFIRMED", PRIVATE, 1, 2, 6, "GITHUB",
                "TEST", "UNKNOWN", "NORMAL", "PRESENT", NOW, NOW, null, 1, 1, null, null, null, null, "VALID",
                null, null, null, null, null, null, null, null, false, false, null);
        var result = SecretReportSignals.compute(List.of(odd), Map.of(), Set.of(), List.of(), NOW);
        assertThat(result.attention().getFirst().label()).isEqualTo("키 1 (종류 미상 · 테스트)");
        assertThat(today().toString()).doesNotContain(PRIVATE).doesNotContain("AWS_ACCESS_KEY_PAIR");
    }
}
