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

    @Test void 오늘_운영과_같은_상황에서_검사_사각지대와_진짜_키_가능성을_드러낸다() {
        var rows = List.of(
                // 검사에서 빠진 저장소(6)의 위치 2곳
                row(1, 11, 6, "UNCLASSIFIED", "UNKNOWN", "ABNORMAL", "UNCHECKED", "CONFIRMED", null),
                row(2, 12, 6, "UNCLASSIFIED", "UNKNOWN", "ABNORMAL", "UNCHECKED", "CONFIRMED", null),
                // 검사 중인 저장소(18)의 위치: 지금도 있음
                row(3, 13, 18, "UNCLASSIFIED", "PRESENT", "ABNORMAL", "UNCHECKED", "CONFIRMED", null),
                // 테스트 표시지만 진짜일 수 있는 키
                row(4, 14, 15, "TEST", "PRESENT", "NORMAL", "UNCHECKED", "CONFIRMED", null),
                // 키 목록 정보(메타데이터)는 노출 신호가 아니다
                row(5, 15, 10, "PRODUCTION", "PRESENT", "ABNORMAL", "VALID", "METADATA_ONLY", null));
        var result = SecretReportSignals.compute(rows, Map.of(4L, "POSSIBLE_REAL", 3L, "VERIFIED_SYNTHETIC"), Set.of(6L),
                List.of(new SecretReportSignals.ConnectionScan("GITHUB", null),
                        new SecretReportSignals.ConnectionScan("AWS", NOW.minusDays(1))), NOW);

        assertThat(signal(result, "검사에서 빠진 위치")).satisfies(s -> {
            assertThat(s.found()).isTrue();
            assertThat(s.count()).isEqualTo(2);
            assertThat(s.origins()).isEqualTo("운영 0 · 테스트 0 · 미분류 2");
        });
        assertThat(signal(result, "진짜 키 가능성 (테스트 표시)").count()).isEqualTo(1);
        assertThat(signal(result, "진짜 키 가능성 (테스트 표시)").origins()).isEqualTo("운영 0 · 테스트 1 · 미분류 0");
        assertThat(signal(result, "이상 노출이 지금도 있음").count()).isEqualTo(1);
        // 메타데이터의 VALID 는 노출된 키가 아니다
        assertThat(signal(result, "유효한 키가 지금도 있음").found()).isFalse();
        // 판단 불가는 검사 중인 저장소만 센다 (빠진 저장소는 따로 센다)
        assertThat(signal(result, "있음·사라짐 판단 불가").found()).isFalse();
        assertThat(signal(result, "완전한 전체 검사가 오래됨")).satisfies(s -> {
            assertThat(s.count()).isEqualTo(1);
            assertThat(s.origins()).isEqualTo("GITHUB");
        });
        // 있음 신호가 먼저 온다
        assertThat(result.items().stream().map(ReportChapter.Signal::found).toList())
                .containsExactly(true, true, true, true, false, false);

        assertThat(result.attention()).hasSize(4);
        assertThat(result.attention().getFirst().label()).isEqualTo("키 1 (AWS · 테스트)");
        assertThat(result.attention().getFirst().reasons()).containsExactly("진짜 키 가능성");
        assertThat(result.attention().get(1).reasons()).containsExactly("이상 노출 1곳");
        assertThat(result.attention()).extracting(ReportChapter.Attention::rank).containsExactly(1, 2, 3, 4);
    }

    @Test void 유효한_키는_다른_신호보다_먼저_보여준다() {
        var rows = List.of(
                row(1, 11, 18, "UNCLASSIFIED", "UNKNOWN", "NORMAL", "UNCHECKED", "CONFIRMED", null),
                row(2, 12, 18, "PRODUCTION", "PRESENT", "NORMAL", "VALID", "CONFIRMED", null));
        var result = SecretReportSignals.compute(rows, Map.of(), Set.of(), List.of(), NOW);
        assertThat(signal(result, "유효한 키가 지금도 있음").origins()).isEqualTo("운영 1 · 테스트 0 · 미분류 0");
        assertThat(result.attention().getFirst().label()).isEqualTo("키 1 (AWS · 운영)");
        assertThat(result.attention().getFirst().reasons()).containsExactly("유효한 키가 지금도 있음");
        assertThat(result.attention().get(1).reasons()).containsExactly("판단 불가 위치 1곳");
    }

    @Test void 해결된_위치와_사라진_위치는_신호가_아니고_신호가_없으면_모두_없음이다() {
        var rows = List.of(
                row(1, 11, 18, "PRODUCTION", "PRESENT", "ABNORMAL", "VALID", "CONFIRMED", "RESOLVED"),
                row(2, 12, 6, "PRODUCTION", "MISSING", "ABNORMAL", "UNCHECKED", "CONFIRMED", null));
        var result = SecretReportSignals.compute(rows, Map.of(), Set.of(6L),
                List.of(new SecretReportSignals.ConnectionScan("GITHUB", NOW.minusHours(3))), NOW);
        assertThat(result.items()).allSatisfy(s -> assertThat(s.found()).isFalse());
        assertThat(result.attention()).isEmpty();
    }

    @Test void 먼저_볼_대상은_다섯_개까지이고_이름이나_위치를_싣지_않는다() {
        var rows = new java.util.ArrayList<SecretLocationRepository.Row>();
        for (long i = 1; i <= 8; i++) rows.add(row(i, 100 + i, 6, "UNCLASSIFIED", "UNKNOWN", "NORMAL", "UNCHECKED", "CONFIRMED", null));
        var result = SecretReportSignals.compute(rows, Map.of(), Set.of(6L), List.of(), NOW);
        assertThat(result.attention()).hasSize(SecretReportSignals.ATTENTION_LIMIT);
        String text = result.toString();
        assertThat(text).doesNotContain(PRIVATE).doesNotContain("AWS_ACCESS_KEY_PAIR");
    }

    @Test void 발급처가_정해진_코드가_아니면_싣지_않는다() {
        var odd = new SecretLocationRepository.Row(1, "acme-prod-key", "X", "CONFIRMED", PRIVATE, 1, 2, 6, "GITHUB",
                "TEST", "UNKNOWN", "NORMAL", "UNKNOWN", NOW, NOW, null, 1, 1, null, null, null, null, "UNCHECKED",
                null, null, null, null, null, null, null, null, false, false, null);
        var result = SecretReportSignals.compute(List.of(odd), Map.of(), Set.of(6L), List.of(), NOW);
        assertThat(result.attention().getFirst().label()).isEqualTo("키 1 (종류 미상 · 테스트)");
    }
}
