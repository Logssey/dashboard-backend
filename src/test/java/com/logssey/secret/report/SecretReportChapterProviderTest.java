package com.logssey.secret.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.logssey.common.error.ApiException;
import com.logssey.common.error.ErrorCode;
import com.logssey.report.ReportAdvice;
import com.logssey.report.ReportComposer;
import com.logssey.report.ReportChapter;
import com.logssey.report.ReportHtmlRenderer;
import com.logssey.secret.access.SecretAccessService;
import com.logssey.secret.access.SecretPrincipal;
import com.logssey.secret.query.SecretOverviewProjection;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

class SecretReportChapterProviderTest {
    private static class FakeAccess extends SecretAccessService {
        boolean allowed = true;
        int checks;
        FakeAccess() { super(null); }
        @Override public SecretPrincipal requirePrincipal(String login) { return new SecretPrincipal(42L); }
        @Override public void requireGlobalRead(SecretPrincipal principal) {
            checks++;
            if (!allowed) throw new ApiException(ErrorCode.FORBIDDEN);
        }
    }
    private static class FakeOverview extends SecretOverviewProjection {
        Result result;
        int reads;
        int productionReads;
        String productionEnvironment;
        FakeOverview() { super(null, null, null, null, null); }
        Result outside;
        int outsideReads;
        @Override public Result read(String login, String environment) { reads++; return result; }
        @Override public Result readOutsideProduction(String login, String environment) { outsideReads++; return outside; }
        @Override public Result readProduction(String login, String environment) {
            productionReads++;
            productionEnvironment = environment;
            return result;
        }
    }
    private final FakeAccess access = new FakeAccess();
    private final FakeOverview overview = new FakeOverview();
    private final SecretReportChapterProvider provider = new SecretReportChapterProvider(access, overview);
    private final OffsetDateTime from = OffsetDateTime.parse("2026-10-01T00:00:00Z");
    private final OffsetDateTime to = OffsetDateTime.parse("2026-12-01T00:00:00Z");
    private static final Instant OBSERVED = Instant.parse("2026-11-01T00:00:00Z");
    private static final String PRIVATE = "EXAMPLE_secret_arn_path_repository_PRIVATE";

    private SecretOverviewProjection.Case item(long id, String stage, String severity, String status) {
        return new SecretOverviewProjection.Case(id, "PRODUCTION", PRIVATE, PRIVATE, PRIVATE, stage, severity,
                status, PRIVATE, OBSERVED);
    }

    @Test void 시크릿_원문과_식별자를_제외하고_미평가를_분리한다() {
        var result = new SecretOverviewProjection.Result("AVAILABLE", false,
                List.of(item(9999, "OPEN", "HIGH", "ASSESSED"), item(8888, "IN_PROGRESS", null, "UNASSESSED"),
                        item(7777, "OPEN", null, "NOT_APPLICABLE")), OBSERVED);
        overview.result = result;
        var chapter = provider.chapter(from, to, "admin");
        assertThat(chapter.severityCounts()).containsEntry("HIGH", 1L).containsEntry("UNASSESSED", 1L);
        assertThat(chapter.findings()).hasSize(2).allSatisfy(f -> {
            assertThat(f.foundAt()).isNull();
            assertThat(f.dueAt()).isNull();
        });
        assertThat(chapter.toString()).doesNotContain(PRIVATE, "9999", "8888", "7777");
        assertThat(access.checks).isEqualTo(1);
        assertThat(overview.productionReads).isEqualTo(1);
        assertThat(overview.reads).isZero();
        assertThat(overview.productionEnvironment).isEqualTo("ALL");
    }

    @Test void 관측_시각이_없는_빈_결과는_안전한_영건으로_표시하지_않는다() {
        overview.result = new SecretOverviewProjection.Result("AVAILABLE", false, List.of(), null);
        assertThatThrownBy(() -> provider.chapter(from, to, "admin")).isInstanceOf(ApiException.class);
    }

    @Test void 제한된_범위나_인가되지_않은_결과는_생성을_중단한다() {
        overview.result = new SecretOverviewProjection.Result("NOT_AUTHORIZED", true, List.of(), OBSERVED);
        assertThatThrownBy(() -> provider.chapter(from, to, "admin")).isInstanceOf(ApiException.class);
        overview.result = new SecretOverviewProjection.Result("AVAILABLE", true, List.of(), OBSERVED);
        assertThatThrownBy(() -> provider.chapter(from, to, "admin")).isInstanceOf(ApiException.class);
    }

    @Test void 전체_권한이_없으면_시크릿_정보를_조회하지_않는다() {
        access.allowed = false;
        assertThatThrownBy(() -> provider.chapter(from, to, "admin")).isInstanceOf(ApiException.class);
        assertThat(overview.reads).isZero();
    }

    @Test void 동일_위험도는_케이스_생성_오래된_순서로_우선하며_기한은_추정하지_않는다() {
        var newest = new SecretOverviewProjection.Case(1, "PRODUCTION", PRIVATE, PRIVATE, PRIVATE,
                "OPEN", "HIGH", "ASSESSED", PRIVATE, Instant.parse("2026-11-03T00:00:00Z"));
        var oldest = new SecretOverviewProjection.Case(2, "PRODUCTION", PRIVATE, PRIVATE, PRIVATE,
                "OPEN", "HIGH", "ASSESSED", PRIVATE, Instant.parse("2026-11-01T00:00:00Z"));
        var middle = new SecretOverviewProjection.Case(3, "PRODUCTION", PRIVATE, PRIVATE, PRIVATE,
                "OPEN", "MEDIUM", "ASSESSED", PRIVATE, Instant.parse("2026-11-02T00:00:00Z"));
        overview.result = new SecretOverviewProjection.Result("AVAILABLE", false, List.of(newest, middle, oldest), OBSERVED);
        var chapter = provider.chapter(from, to, "admin");
        var content = ReportComposer.compose("test", from.toLocalDate(), to.toLocalDate(), to, "admin", chapter,
                ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null));
        assertThat(content.priorities()).extracting(p -> p.finding().id())
                .containsExactly("SECRET-F1", "SECRET-F3", "SECRET-F2");
        assertThat(content.vulnerabilities().findings()).allSatisfy(f -> assertThat(f.dueAt()).isNull());
        assertThat(chapter.criteria()).anyMatch(s -> s.contains("생성 시각은 최초 발견일과 다를 수"));
        String html = new String(ReportHtmlRenderer.render(1, content).content(), StandardCharsets.UTF_8);
        assertThat(html).contains("기한 초과 — · 7일 안 — · 기한 미지정 3건").doesNotContain("기한 초과 0건");
    }

    @Test void 인쇄본은_기한_있는_항목의_집계와_미지정_항목을_분리한다() {
        overview.result = new SecretOverviewProjection.Result("AVAILABLE", false,
                List.of(item(1, "OPEN", "HIGH", "ASSESSED"), item(2, "OPEN", "HIGH", "ASSESSED")), OBSERVED);
        var c = provider.chapter(from, to, "admin");
        var mixed = new ReportChapter(c.part(), c.dataAsOf(), c.headline(), c.unit(), c.keyMetric(), c.scope(),
                c.severityCounts(), List.of(c.findings().get(0).withDue(to.plusDays(4), false), c.findings().get(1)),
                c.remediations(), c.links(), c.criteria(), c.newInPeriod(), c.resolvedInPeriod(), c.note());
        var content = ReportComposer.compose("test", from.toLocalDate(), to.toLocalDate(), to, "admin", mixed,
                ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null));
        String html = new String(ReportHtmlRenderer.render(1, content).content(), StandardCharsets.UTF_8);
        assertThat(html).contains("기한 초과 0건 · 7일 안 1건 · 기한 미지정 1건")
                .contains("기한 초과와 7일 안은 기한이 있는 항목만 계산");
    }

    @Test void 마지막_관측은_한국시간으로_표시하고_영건_안내는_대상이_없을_때만_싣는다() {
        overview.result = new SecretOverviewProjection.Result("AVAILABLE", false,
                List.of(item(1, "OPEN", "HIGH", "ASSESSED")), OBSERVED);
        var withCases = provider.chapter(from, to, "admin");
        assertThat(withCases.scope()).anySatisfy(i -> {
            assertThat(i.label()).isEqualTo("마지막 관측");
            assertThat(i.value()).isEqualTo("2026-11-01 09:00 KST");
        });
        assertThat(withCases.note()).isNull();

        overview.result = new SecretOverviewProjection.Result("AVAILABLE", false,
                List.of(item(2, "OPEN", null, "NOT_APPLICABLE")), OBSERVED);
        var empty = provider.chapter(from, to, "admin");
        assertThat(empty.findings()).isEmpty();
        assertThat(empty.note()).startsWith("0건이어도");
    }

    private SecretOverviewProjection.Case graded(long id, String origin, String severity, boolean provisional) {
        return new SecretOverviewProjection.Case(id, origin, PRIVATE, PRIVATE, PRIVATE, "OPEN", severity, "ASSESSED",
                PRIVATE, OBSERVED, provisional);
    }

    @Test void 잠정_등급은_항목과_머리글에_잠정으로_표시한다() {
        overview.result = new SecretOverviewProjection.Result("AVAILABLE", false,
                List.of(graded(1, "PRODUCTION", "HIGH", true), item(2, "OPEN", "MEDIUM", "ASSESSED")), OBSERVED);
        var chapter = provider.chapter(from, to, "admin");
        assertThat(chapter.headline()).isEqualTo("운영 기준 조치 검토 2건 (잠정 1건) · 미평가 0건");
        assertThat(chapter.severityCounts()).containsEntry("HIGH", 1L).containsEntry("MEDIUM", 1L);
        assertThat(chapter.findings()).extracting(f -> f.title())
                .containsExactly("시크릿 노출 의심 항목 1 (잠정)", "시크릿 노출 의심 항목 2");
        assertThat(chapter.findings().getFirst().evidence()).contains("잠정");
        assertThat(chapter.criteria()).anyMatch(s -> s.startsWith("(잠정)은"));
    }

    @Test void 운영_외_출처의_등급은_건수에_넣지_않고_신호로_따로_보여_준다() {
        overview.result = new SecretOverviewProjection.Result("AVAILABLE", false, List.of(), OBSERVED);
        overview.outside = new SecretOverviewProjection.Result("AVAILABLE", false,
                List.of(graded(11, "UNCLASSIFIED", "HIGH", true), graded(12, "UNCLASSIFIED", "HIGH", true),
                        graded(13, "TEST", "MEDIUM", false), item(14, "OPEN", null, "UNASSESSED")), OBSERVED);
        var chapter = provider.chapter(from, to, "admin");

        assertThat(chapter.findings()).isEmpty();
        assertThat(chapter.severityCounts()).containsEntry("HIGH", 0L).containsEntry("MEDIUM", 0L);
        assertThat(chapter.signals()).singleElement().satisfies(s -> {
            assertThat(s.label()).isEqualTo("운영 외 출처의 위험도 판정");
            assertThat(s.found()).isTrue();
            assertThat(s.count()).isEqualTo(3);
            assertThat(s.origins()).isEqualTo("테스트 1 · 미분류 2");
            assertThat(s.meaning()).startsWith("High 2건(잠정 2) · Medium 1건.");
        });
        assertThat(chapter.verdict().level()).isEqualTo("WARNING");
        assertThat(chapter.verdict().title()).contains("3건");
        assertThat(chapter.toString()).doesNotContain(PRIVATE);
        // 운영 기준 건수는 계속 운영 출처 조회로만 센다
        assertThat(overview.reads).isZero();
        assertThat(overview.productionReads).isEqualTo(1);
        assertThat(overview.outsideReads).isEqualTo(1);
    }

    @Test void 운영_외_출처를_조회하지_못하면_신호를_0건으로_쓰지_않는다() {
        overview.result = new SecretOverviewProjection.Result("AVAILABLE", false, List.of(), OBSERVED);
        overview.outside = new SecretOverviewProjection.Result("AVAILABLE", true, List.of(), OBSERVED);
        assertThat(provider.chapter(from, to, "admin").signals()).isEmpty();
        overview.outside = new SecretOverviewProjection.Result("AVAILABLE", false, List.of(), OBSERVED);
        assertThat(provider.chapter(from, to, "admin").signals()).singleElement()
                .satisfies(s -> assertThat(s.found()).isFalse());
    }
}
