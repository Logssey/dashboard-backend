package com.logssey.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.logssey.common.error.ApiException;
import com.logssey.common.error.ErrorCode;
import com.logssey.secret.access.SecretAccessService;
import com.logssey.secret.access.SecretPrincipal;
import com.logssey.secret.access.SecretRole;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.SimpleTransactionStatus;

/** 가상 권한·저장소만 사용한다. 외부 네트워크, DB 또는 실제 AI에 접근하지 않는다. */
class SecretReportAuthorizationNoMockTest {
    private static final String ADMIN = "example-admin";
    private static final long SECRET_ID = 11L;
    private static final long IAC_ID = 22L;

    private static ReportChapter chapter(ReportPart part) {
        var finding = new ReportFinding("example-finding", "예시 발견", "HIGH", "확인 필요", null, null,
                "예시 근거", null, null, false, null, "예시 조치", null);
        return new ReportChapter(part, OffsetDateTime.now(), "예시 요약", "항목", null,
                List.of(), Map.of("HIGH", 1L), List.of(finding), List.of(), List.of(), List.of(), null, null, null);
    }

    private static ReportContent content(ReportPart part) {
        var today = LocalDate.now(ReportService.KST);
        return ReportComposer.compose("예시", today.minusDays(1), today, OffsetDateTime.now(), "예시 관리자", chapter(part),
                ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null));
    }

    private static ReportRepository.Row row(long id, ReportPart part) {
        var content = content(part);
        return new ReportRepository.Row(id, part, content.name(), content.periodFrom(), content.periodTo(), content.createdAt(), content);
    }

    private static ReportDtos.CreateRequest request(ReportPart part) {
        var today = LocalDate.now(ReportService.KST);
        return new ReportDtos.CreateRequest(null, today.minusDays(1), today, List.of(part.name()), null);
    }

    private static final class FakeRepository extends ReportRepository {
        final Map<Long, Row> rows = new LinkedHashMap<>();
        int inserts, audits, deletes, adviceReads, adviceWrites;
        FakeRepository() { super(null); rows.put(SECRET_ID, row(SECRET_ID, ReportPart.SECRET)); rows.put(IAC_ID, row(IAC_ID, ReportPart.IAC)); }
        @Override Optional<Admin> admin(String login) {
            return ADMIN.equals(login) ? Optional.of(new Admin(1L, "예시 관리자")) : Optional.empty();
        }
        @Override List<Row> latest(int limit, boolean includeSecret) {
            return rows.values().stream().filter(row -> includeSecret || row.part() != ReportPart.SECRET).limit(limit).toList();
        }
        @Override Optional<Row> find(long id) { return Optional.ofNullable(rows.get(id)); }
        @Override long insert(ReportContent content, long userId) {
            inserts++; long id = 100L + inserts;
            rows.put(id, new Row(id, content.part(), content.name(), content.periodFrom(), content.periodTo(), content.createdAt(), content));
            return id;
        }
        @Override boolean softDelete(long id, long userId) { deletes++; return rows.remove(id) != null; }
        @Override boolean updateContent(long id, ReportContent content) {
            var row = rows.get(id);
            if (row == null) return false;
            rows.put(id, new Row(id, row.part(), row.name(), row.periodFrom(), row.periodTo(), row.createdAt(), content));
            return true;
        }
        @Override void deleteFindingAdvice(long id, java.util.Collection<String> findingIds) {}
        @Override Long lockLatestLive(ReportPart part) { return null; }
        @Override void overwrite(long id, ReportContent content, long userId) {}
        @Override List<Long> retireOthers(ReportPart part, long keepId, long userId) { return List.of(); }
        @Override Map<String, ReportAdvice> findingAdvice(long id) { adviceReads++; return Map.of(); }
        @Override void saveFindingAdvice(long id, String findingId, ReportAdvice advice, long userId) { adviceWrites++; }
        @Override void audit(long id, long userId, String eventType) { audits++; }
    }

    private static final class FakeAccess extends SecretAccessService {
        boolean globalSecurity;
        FakeAccess() { super(null); }
        @Override public SecretPrincipal requirePrincipal(String loginId) { return new SecretPrincipal(1L); }
        @Override public boolean hasGlobalRole(SecretPrincipal principal, SecretRole role) {
            return globalSecurity && role == SecretRole.SECURITY;
        }
    }

    private static final class FakeAdvisor implements ReportAdvisor {
        int reportCalls, findingCalls;
        Runnable onReport = () -> {};
        Runnable onFinding = () -> {};
        @Override public boolean enabled() { return false; }
        @Override public ReportAdvice advise(ReportChapter chapter, String request) {
            reportCalls++; onReport.run(); return ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null);
        }
        @Override public ReportAdvice adviseFinding(ReportPart part, ReportFinding finding, List<ReportChapter.Remediation> actions, String request) {
            findingCalls++; onFinding.run(); return ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null);
        }
    }

    private static final class FakeTransactions implements PlatformTransactionManager {
        @Override public TransactionStatus getTransaction(TransactionDefinition definition) { return new SimpleTransactionStatus(); }
        @Override public void commit(TransactionStatus status) {}
        @Override public void rollback(TransactionStatus status) {}
    }

    private static ReportChapterProvider provider(ReportPart part) {
        return new ReportChapterProvider() {
            @Override public ReportPart part() { return part; }
            @Override public ReportChapter chapter(OffsetDateTime from, OffsetDateTime to, String loginId) {
                return SecretReportAuthorizationNoMockTest.chapter(part);
            }
        };
    }

    private static final class Fixture {
        final FakeRepository repository = new FakeRepository();
        final FakeAccess access = new FakeAccess();
        final FakeAdvisor advisor = new FakeAdvisor();
        final ReportService service = new ReportService(repository, List.of(provider(ReportPart.SECRET), provider(ReportPart.IAC)),
                advisor, new FakeTransactions(), access);
    }

    private static void expect(ErrorCode code, org.assertj.core.api.ThrowableAssert.ThrowingCallable operation) {
        assertThatThrownBy(operation).isInstanceOf(ApiException.class)
                .satisfies(error -> assertThat(((ApiException) error).errorCode()).isEqualTo(code));
    }

    @Test
    void 시크릿_리포트가_50개를_넘어도_접근_가능한_리포트는_목록에_보인다() {
        var f = new Fixture();
        f.repository.rows.clear();
        for (int i = 0; i < 55; i++) f.repository.rows.put((long) i, row(i, ReportPart.SECRET));
        f.repository.rows.put(IAC_ID + 100, row(IAC_ID + 100, ReportPart.IAC));
        assertThat(f.service.list(ADMIN)).extracting(ReportDtos.ListItem::reportId).containsExactly(IAC_ID + 100);
        f.access.globalSecurity = true;
        assertThat(f.service.list(ADMIN)).hasSize(50).allMatch(item -> item.part() == ReportPart.SECRET);
    }

    @Test
    void 전역_SECURITY가_없으면_시크릿_생성과_조회_조치가_차단된다() {
        var f = new Fixture();
        assertThat(f.service.options(ADMIN).connectedParts()).contains(ReportPart.SECRET);
        expect(ErrorCode.FORBIDDEN, () -> f.service.create(request(ReportPart.SECRET), ADMIN));
        assertThat(f.service.list(ADMIN)).extracting(ReportDtos.ListItem::reportId).containsExactly(IAC_ID);
        expect(ErrorCode.NOT_FOUND, () -> f.service.get(SECRET_ID, ADMIN));
        expect(ErrorCode.NOT_FOUND, () -> f.service.print(SECRET_ID, ADMIN));
        expect(ErrorCode.NOT_FOUND, () -> f.service.adviseFinding(SECRET_ID, "example-finding", ADMIN));
        expect(ErrorCode.NOT_FOUND, () -> f.service.delete(SECRET_ID, ADMIN));
        assertThat(f.repository.inserts).isZero();
        assertThat(f.repository.audits).isZero();
        assertThat(f.repository.deletes).isZero();
        assertThat(f.repository.adviceReads).isZero();
        assertThat(f.advisor.reportCalls).isZero();
        assertThat(f.advisor.findingCalls).isZero();
    }

    @Test
    void 전역_SECURITY_철회_이후_다음_요청부터_저장된_리포트도_차단된다() {
        var f = new Fixture(); f.access.globalSecurity = true;
        assertThat(f.service.get(SECRET_ID, ADMIN).reportId()).isEqualTo(SECRET_ID);
        assertThat(f.service.list(ADMIN)).extracting(ReportDtos.ListItem::reportId).contains(SECRET_ID);
        f.access.globalSecurity = false;
        assertThat(f.service.list(ADMIN)).extracting(ReportDtos.ListItem::reportId).doesNotContain(SECRET_ID);
        expect(ErrorCode.NOT_FOUND, () -> f.service.get(SECRET_ID, ADMIN));
        expect(ErrorCode.NOT_FOUND, () -> f.service.print(SECRET_ID, ADMIN));
        expect(ErrorCode.NOT_FOUND, () -> f.service.adviseFinding(SECRET_ID, "example-finding", ADMIN));
        expect(ErrorCode.NOT_FOUND, () -> f.service.delete(SECRET_ID, ADMIN));
        assertThat(f.repository.audits).isEqualTo(1);
        assertThat(f.repository.deletes).isZero();
        assertThat(f.advisor.findingCalls).isZero();
    }

    @Test
    void ADMIN과_전역_SECURITY가_있으면_시크릿_생성과_읽기가_가능하다() {
        var f = new Fixture(); f.access.globalSecurity = true;
        long id = f.service.create(request(ReportPart.SECRET), ADMIN).reportIds().getFirst();
        assertThat(f.service.get(id, ADMIN).content().part()).isEqualTo(ReportPart.SECRET);
        assertThat(f.service.print(id, ADMIN).content()).isNotEmpty();
        assertThat(f.service.adviseFinding(id, "example-finding", ADMIN).status()).isEqualTo(ReportAdvice.DISABLED);
        f.service.delete(id, ADMIN);
        assertThat(f.repository.find(id)).isEmpty();
    }

    @Test
    void 시크릿_전역_권한이_없어도_IAC_리포트는_기존처럼_동작한다() {
        var f = new Fixture();
        assertThat(f.service.get(IAC_ID, ADMIN).reportId()).isEqualTo(IAC_ID);
        assertThat(f.service.print(IAC_ID, ADMIN).content()).isNotEmpty();
        assertThat(f.service.adviseFinding(IAC_ID, "example-finding", ADMIN).status()).isEqualTo(ReportAdvice.DISABLED);
        f.service.delete(IAC_ID, ADMIN);
        assertThat(f.repository.find(IAC_ID)).isEmpty();
    }

    @Test
    void 목록의_미제공과_실제_0건과_미연결을_구분한다() {
        var f = new Fixture();
        var missing = f.service.list(ADMIN).stream().filter(item -> item.reportId() == IAC_ID).findFirst().orElseThrow();
        assertThat(missing.connected()).isTrue();
        assertThat(missing.critical()).isNull();
        var json = tools.jackson.databind.json.JsonMapper.builder().build();
        assertThat(json.readTree(json.writeValueAsString(missing)).path("critical").isNull()).isTrue();

        var original = chapter(ReportPart.IAC);
        var explicitZero = new ReportChapter(original.part(), original.dataAsOf(), original.headline(), original.unit(),
                original.keyMetric(), original.scope(), Map.of("CRITICAL", 0L, "HIGH", 1L), original.findings(),
                original.remediations(), original.links(), original.criteria(), null, null, null);
        var today = LocalDate.now(ReportService.KST);
        var content = ReportComposer.compose("예시", today.minusDays(1), today, OffsetDateTime.now(), "예시 관리자", explicitZero,
                ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null));
        f.repository.rows.put(IAC_ID, new ReportRepository.Row(IAC_ID, content.part(), content.name(),
                content.periodFrom(), content.periodTo(), content.createdAt(), content));
        var zero = f.service.list(ADMIN).stream().filter(item -> item.reportId() == IAC_ID).findFirst().orElseThrow();
        assertThat(zero.critical()).isEqualTo(0L);
        assertThat(json.readTree(json.writeValueAsString(zero)).path("critical").asLong()).isZero();

        var disconnected = ReportComposer.compose("미연결", today.minusDays(1), today, OffsetDateTime.now(), "예시 관리자",
                ReportChapter.notConnected(ReportPart.RUNTIME), ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null), false);
        f.repository.rows.put(33L, new ReportRepository.Row(33L, disconnected.part(), disconnected.name(),
                disconnected.periodFrom(), disconnected.periodTo(), disconnected.createdAt(), disconnected));
        var empty = f.service.list(ADMIN).stream().filter(item -> item.reportId() == 33L).findFirst().orElseThrow();
        assertThat(empty.connected()).isFalse();
        assertThat(empty.critical()).isNull();
    }

    @Test
    void 전체_추천_도중_권한이_철회되면_시크릿_리포트를_저장하지_않는다() {
        var f = new Fixture(); f.access.globalSecurity = true;
        f.advisor.onReport = () -> f.access.globalSecurity = false;
        expect(ErrorCode.FORBIDDEN, () -> f.service.create(request(ReportPart.SECRET), ADMIN));
        assertThat(f.advisor.reportCalls).isEqualTo(1);
        assertThat(f.repository.inserts).isZero();
        assertThat(f.repository.audits).isZero();
    }

    @Test
    void 개별_추천_도중_권한이_철회되면_조언을_저장하거나_반환하지_않는다() {
        var f = new Fixture(); f.access.globalSecurity = true;
        f.advisor.onFinding = () -> f.access.globalSecurity = false;
        expect(ErrorCode.NOT_FOUND, () -> f.service.adviseFinding(SECRET_ID, "example-finding", ADMIN));
        assertThat(f.advisor.findingCalls).isEqualTo(1);
        assertThat(f.repository.adviceWrites).isZero();
    }

    @Test
    void 관리자_아니면_SECURITY가_있어도_모든_리포트_접근이_거부된다() {
        var f = new Fixture(); f.access.globalSecurity = true;
        expect(ErrorCode.FORBIDDEN, () -> f.service.options("not-admin"));
        expect(ErrorCode.FORBIDDEN, () -> f.service.list("not-admin"));
        expect(ErrorCode.FORBIDDEN, () -> f.service.create(request(ReportPart.SECRET), "not-admin"));
        expect(ErrorCode.FORBIDDEN, () -> f.service.get(SECRET_ID, "not-admin"));
        expect(ErrorCode.FORBIDDEN, () -> f.service.print(SECRET_ID, "not-admin"));
        expect(ErrorCode.FORBIDDEN, () -> f.service.adviseFinding(SECRET_ID, "example-finding", "not-admin"));
        expect(ErrorCode.FORBIDDEN, () -> f.service.delete(SECRET_ID, "not-admin"));
    }
}
