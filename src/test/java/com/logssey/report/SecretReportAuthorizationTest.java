package com.logssey.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import com.logssey.common.error.ApiException;
import com.logssey.common.error.ErrorCode;
import com.logssey.secret.access.SecretAccessService;
import com.logssey.secret.access.SecretPrincipal;
import com.logssey.secret.access.SecretRole;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;

/** 메모리 모의 객체만 사용한다. 실제 비밀, DB, 외부 API에 접근하지 않는다. */
class SecretReportAuthorizationTest {
    private static final String ADMIN = "example-admin";
    private static final long SECRET_ID = 11L;
    private static final long IAC_ID = 22L;
    private final ReportRepository repository = mock(ReportRepository.class);
    private final ReportAdvisor advisor = mock(ReportAdvisor.class);
    private final SecretAccessService access = mock(SecretAccessService.class);
    private final PlatformTransactionManager transactionManager = mock(PlatformTransactionManager.class);
    private final SecretPrincipal principal = new SecretPrincipal(1L);
    private final AtomicBoolean globalSecurity = new AtomicBoolean(false);
    private ReportService service;

    private static ReportChapter chapter(ReportPart part) {
        var finding = new ReportFinding("example-finding", "예시 발견", "HIGH", "확인 필요", null, null,
                "예시 근거", null, null, false, null, "예시 조치", null);
        return new ReportChapter(part, OffsetDateTime.now(), "예시 요약", "항목", null,
                List.of(), Map.of("HIGH", 1L), List.of(finding), List.of(), List.of(), List.of(), null, null, null);
    }

    private static ReportRepository.Row row(long id, ReportPart part) {
        var today = LocalDate.now(ReportService.KST);
        var now = OffsetDateTime.now();
        var content = ReportComposer.compose("예시", today.minusDays(1), today, now, "예시 관리자", chapter(part),
                ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null));
        return new ReportRepository.Row(id, part, "예시", today.minusDays(1), today, now, content);
    }

    private static ReportChapterProvider provider(ReportPart part) {
        return new ReportChapterProvider() {
            @Override public ReportPart part() { return part; }
            @Override public ReportChapter chapter(OffsetDateTime from, OffsetDateTime to, String loginId) {
                return SecretReportAuthorizationTest.chapter(part);
            }
        };
    }

    private static ReportDtos.CreateRequest request(ReportPart part) {
        var today = LocalDate.now(ReportService.KST);
        return new ReportDtos.CreateRequest(null, today.minusDays(1), today, List.of(part.name()), null);
    }

    @BeforeEach
    void setup() {
        when(repository.admin(ADMIN)).thenReturn(Optional.of(new ReportRepository.Admin(1L, "예시 관리자")));
        when(access.requirePrincipal(ADMIN)).thenReturn(principal);
        when(access.hasGlobalRole(principal, SecretRole.SECURITY)).thenAnswer(ignored -> globalSecurity.get());
        when(transactionManager.getTransaction(any())).thenReturn(new SimpleTransactionStatus());
        when(repository.find(SECRET_ID)).thenReturn(Optional.of(row(SECRET_ID, ReportPart.SECRET)));
        when(repository.find(IAC_ID)).thenReturn(Optional.of(row(IAC_ID, ReportPart.IAC)));
        when(repository.latest(50, false)).thenReturn(List.of(row(IAC_ID, ReportPart.IAC)));
        when(repository.latest(50, true)).thenReturn(List.of(row(SECRET_ID, ReportPart.SECRET), row(IAC_ID, ReportPart.IAC)));
        when(repository.findingAdvice(anyLong())).thenReturn(Map.of());
        when(repository.insert(any(), eq(1L))).thenReturn(SECRET_ID);
        // 시크릿 리포트는 열 때 다시 계산해 저장한다
        when(repository.updateContent(anyLong(), any())).thenReturn(true);
        when(repository.lockLatestLive(any())).thenReturn(null);
        when(repository.softDelete(anyLong(), eq(1L))).thenReturn(true);
        when(advisor.advise(any(), isNull())).thenReturn(ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null));
        service = new ReportService(repository, List.of(provider(ReportPart.SECRET), provider(ReportPart.IAC)),
                advisor, transactionManager, access);
    }

    private static void forbidden(org.assertj.core.api.ThrowableAssert.ThrowingCallable operation) {
        assertThatThrownBy(operation).isInstanceOf(ApiException.class)
                .satisfies(error -> assertThat(((ApiException) error).errorCode()).isEqualTo(ErrorCode.FORBIDDEN));
    }

    private static void notFound(org.assertj.core.api.ThrowableAssert.ThrowingCallable operation) {
        assertThatThrownBy(operation).isInstanceOf(ApiException.class)
                .satisfies(error -> assertThat(((ApiException) error).errorCode()).isEqualTo(ErrorCode.NOT_FOUND));
    }

    @Test
    void 관리자라도_전역_SECURITY가_없으면_시크릿_생성과_모든_접근이_거부된다() {
        // 옵션은 제공자 유무만 알리고, 저장된 결과는 노출하지 않는다.
        assertThat(service.options(ADMIN).connectedParts()).contains(ReportPart.SECRET);
        forbidden(() -> service.create(request(ReportPart.SECRET), ADMIN));
        assertThat(service.list(ADMIN)).extracting(ReportDtos.ListItem::reportId).containsExactly(IAC_ID);
        notFound(() -> service.get(SECRET_ID, ADMIN));
        notFound(() -> service.print(SECRET_ID, ADMIN));
        notFound(() -> service.adviseFinding(SECRET_ID, "example-finding", ADMIN));
        notFound(() -> service.delete(SECRET_ID, ADMIN));
        verify(repository, never()).insert(any(), anyLong());
        verify(repository, never()).softDelete(eq(SECRET_ID), anyLong());
        verify(repository, never()).audit(eq(SECRET_ID), anyLong(), any());
        verify(advisor, never()).adviseFinding(any(), any(), any(), any());
    }

    @Test
    void 전역_SECURITY를_철회하면_다음_요청부터_저장된_리포트도_다시_차단한다() {
        globalSecurity.set(true);
        assertThat(service.get(SECRET_ID, ADMIN).reportId()).isEqualTo(SECRET_ID);
        assertThat(service.list(ADMIN)).extracting(ReportDtos.ListItem::reportId).contains(SECRET_ID);
        globalSecurity.set(false);
        assertThat(service.list(ADMIN)).extracting(ReportDtos.ListItem::reportId).doesNotContain(SECRET_ID);
        notFound(() -> service.get(SECRET_ID, ADMIN));
        notFound(() -> service.print(SECRET_ID, ADMIN));
        notFound(() -> service.adviseFinding(SECRET_ID, "example-finding", ADMIN));
        notFound(() -> service.delete(SECRET_ID, ADMIN));
        verify(repository, never()).softDelete(eq(SECRET_ID), anyLong());
        verify(advisor, never()).adviseFinding(any(), any(), any(), any());
    }

    @Test
    void 전역_SECURITY와_ADMIN이_모두_있으면_시크릿_리포트를_만들고_볼_수_있다() {
        globalSecurity.set(true);
        assertThat(service.create(request(ReportPart.SECRET), ADMIN).reportIds()).containsExactly(SECRET_ID);
        assertThat(service.get(SECRET_ID, ADMIN).reportId()).isEqualTo(SECRET_ID);
        assertThat(service.list(ADMIN)).extracting(ReportDtos.ListItem::reportId).contains(SECRET_ID);
    }

    @Test
    void 시크릿_전역_권한이_없어도_IAC_리포트는_기존처럼_접근한다() {
        assertThat(service.get(IAC_ID, ADMIN).reportId()).isEqualTo(IAC_ID);
        assertThat(service.list(ADMIN)).extracting(ReportDtos.ListItem::reportId).containsExactly(IAC_ID);
        service.delete(IAC_ID, ADMIN);
        verify(repository).softDelete(IAC_ID, 1L);
    }

    @Test
    void 전체_AI_호출_중_권한이_철회되면_생성된_결과를_저장하지_않는다() {
        globalSecurity.set(true);
        when(advisor.advise(any(), isNull())).thenAnswer(ignored -> {
            globalSecurity.set(false);
            return ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null);
        });
        forbidden(() -> service.create(request(ReportPart.SECRET), ADMIN));
        verify(repository, never()).insert(any(), anyLong());
        verify(repository, never()).audit(anyLong(), anyLong(), any());
    }

    @Test
    void 개별_AI_호출_중_권한이_철회되면_생성된_결과를_저장하거나_반환하지_않는다() {
        globalSecurity.set(true);
        when(advisor.adviseFinding(any(), any(), any(), isNull())).thenAnswer(ignored -> {
            globalSecurity.set(false);
            return new ReportAdvice(ReportAdvice.GENERATED, null, "example", null, List.of(), List.of(), OffsetDateTime.now());
        });
        notFound(() -> service.adviseFinding(SECRET_ID, "example-finding", ADMIN));
        verify(repository, never()).saveFindingAdvice(anyLong(), any(), any(), anyLong());
    }

    @Test
    void 관리자_권한이_없으면_전역_SECURITY가_있어도_리포트에_접근하지_못한다() {
        globalSecurity.set(true);
        when(repository.admin("example-not-admin")).thenReturn(Optional.empty());
        forbidden(() -> service.options("example-not-admin"));
        forbidden(() -> service.list("example-not-admin"));
        forbidden(() -> service.create(request(ReportPart.SECRET), "example-not-admin"));
        forbidden(() -> service.get(SECRET_ID, "example-not-admin"));
        forbidden(() -> service.print(SECRET_ID, "example-not-admin"));
        forbidden(() -> service.adviseFinding(SECRET_ID, "example-finding", "example-not-admin"));
        forbidden(() -> service.delete(SECRET_ID, "example-not-admin"));
    }
}
