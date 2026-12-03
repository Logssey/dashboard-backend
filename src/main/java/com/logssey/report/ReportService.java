package com.logssey.report;

import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

import com.logssey.common.error.ApiException;
import com.logssey.common.error.ErrorCode;
import com.logssey.secret.access.SecretAccessService;
import com.logssey.secret.access.SecretRole;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * 파트 리포트 만들기·목록·보기·인쇄·삭제. 모두 ADMIN 세션.
 * 파트를 여러 개 고르면 파트마다 리포트를 하나씩 만든다. 장을 아직 제공하지 않는 파트는 "데이터 연결 전" 리포트가 된다.
 */
@Service
public class ReportService {

    static final ZoneId KST = ZoneId.of("Asia/Seoul");
    static final int MAX_PERIOD_DAYS = 366;
    static final int LIST_LIMIT = 50;
    /** 열 때마다 최신 값으로 다시 계산하는 파트. 나머지 파트는 만든 시각의 스냅샷을 그대로 보여 준다 */
    static final java.util.Set<ReportPart> LIVE_PARTS = java.util.EnumSet.of(ReportPart.SECRET);

    private static final Logger log = LoggerFactory.getLogger(ReportService.class);

    private final ReportRepository repository;
    private final ReportAdvisor advisor;
    private final TransactionTemplate transaction;
    private final SecretAccessService secretAccess;
    private final Map<ReportPart, ReportChapterProvider> providers = new EnumMap<>(ReportPart.class);

    @Autowired
    public ReportService(ReportRepository repository, List<ReportChapterProvider> providers, ReportAdvisor advisor,
                         PlatformTransactionManager transactionManager, SecretAccessService secretAccess) {
        this.repository = repository;
        this.advisor = advisor;
        this.transaction = new TransactionTemplate(transactionManager);
        this.secretAccess = secretAccess;
        providers.forEach(p -> this.providers.put(p.part(), p));
    }

    // 기존 단위 테스트용 생성자. 시크릿 데이터는 서비스가 없으면 항상 접근을 거부한다.
    ReportService(ReportRepository repository, List<ReportChapterProvider> providers, ReportAdvisor advisor,
                  PlatformTransactionManager transactionManager) {
        this(repository, providers, advisor, transactionManager, null);
    }

    public ReportDtos.Options options(String loginId) {
        requireAdmin(loginId);
        return new ReportDtos.Options(List.copyOf(providers.keySet()), advisor.enabled());
    }

    /** AI 호출이 길 수 있어 트랜잭션 밖에서 만들고, 저장만 짧은 트랜잭션으로 한다 */
    public ReportDtos.Created create(ReportDtos.CreateRequest request, String loginId) {
        var admin = requireAdmin(loginId);
        var parts = parts(request);
        if (parts.contains(ReportPart.SECRET)) requireSecretAccess(loginId);
        LocalDate from = request.periodFrom(), to = request.periodTo();
        if (from == null || to == null || from.isAfter(to) || to.isAfter(LocalDate.now(KST))
                || ChronoUnit.DAYS.between(from, to) >= MAX_PERIOD_DAYS) {
            throw new ApiException(ErrorCode.INVALID_INPUT);
        }
        String custom = request.name() == null ? "" : request.name().strip();
        if (custom.length() > 100) {
            throw new ApiException(ErrorCode.INVALID_INPUT);
        }

        OffsetDateTime now = OffsetDateTime.now(KST).truncatedTo(ChronoUnit.SECONDS);
        OffsetDateTime periodStart = from.atStartOfDay(KST).toOffsetDateTime();
        OffsetDateTime periodEnd = to.plusDays(1).atStartOfDay(KST).toOffsetDateTime();
        List<ReportContent> contents = new ArrayList<>();
        for (ReportPart part : parts) {
            var provider = providers.get(part);
            ReportChapter chapter;
            try {
                chapter = provider == null ? ReportChapter.notConnected(part) : provider.chapter(periodStart, periodEnd, loginId);
            } catch (ApiException e) {
                throw e;
            } catch (RuntimeException e) {
                // 원인은 로그로만 남긴다 (식별자가 섞일 수 있어 응답에 쓰지 않는다)
                log.warn("report chapter failed: part={}", part, e);
                throw new ApiException(ErrorCode.INTERNAL_ERROR);
            }
            // 데이터가 없는 파트는 AI 에 보내지 않는다
            if (part == ReportPart.SECRET) requireSecretAccess(loginId);
            var advice = provider == null
                    ? ReportAdvice.notGenerated(ReportAdvice.DISABLED, "PART_NOT_CONNECTED", null, request.aiRequest())
                    : advisor.advise(chapter, request.aiRequest());
            String name = custom.isEmpty() ? "[" + part.label() + "] 보안 리포트 " + from + " ~ " + to
                    : (parts.size() > 1 ? "[" + part.label() + "] " + custom : custom);
            contents.add(ReportComposer.compose(name, from, to, now, admin.displayName(), chapter, advice, provider != null));
        }
        List<Long> ids = transaction.execute(status -> {
            // AI 호출 중 권한이 철회됐을 수 있으므로 저장 직전에 다시 확인한다.
            if (parts.contains(ReportPart.SECRET)) requireSecretAccess(loginId);
            return contents.stream().map(content -> {
                // 열 때마다 다시 계산하는 파트(시크릿)는 내용이 늘 같으므로 하나만 둔다: 있으면 그 리포트를 덮어쓴다
                Long existing = LIVE_PARTS.contains(content.part()) ? repository.lockLatestLive(content.part()) : null;
                long id = existing == null ? repository.insert(content, admin.userId()) : existing;
                if (existing != null) {
                    repository.overwrite(id, content, admin.userId());
                    repository.retireOthers(content.part(), id, admin.userId())
                            .forEach(old -> repository.audit(old, admin.userId(), "DELETED"));
                }
                repository.audit(id, admin.userId(), "CREATED");
                return id;
            }).toList();
        });
        return new ReportDtos.Created(ids);
    }

    /** 이 건을 해결하는 공통 조치만. 하나도 없으면 전부 */
    static List<ReportChapter.Remediation> relatedActions(ReportFinding finding, List<ReportContent.Action> actions) {
        var related = actions.stream().filter(a -> a.findingIds().contains(finding.id())).toList();
        return (related.isEmpty() ? actions : related).stream()
                .map(a -> new ReportChapter.Remediation(a.title(), a.how(), a.impact(), a.link())).toList();
    }

    private List<ReportPart> parts(ReportDtos.CreateRequest request) {
        if (request.parts() == null || request.parts().isEmpty()) {
            throw new ApiException(ErrorCode.INVALID_INPUT);
        }
        var selected = new LinkedHashSet<ReportPart>();
        for (String name : request.parts()) {
            try {
                selected.add(ReportPart.valueOf(name));
            } catch (IllegalArgumentException | NullPointerException e) {
                throw new ApiException(ErrorCode.INVALID_INPUT);
            }
        }
        return selected.stream().sorted().toList();
    }

    public List<ReportDtos.ListItem> list(String loginId) {
        requireAdmin(loginId);
        boolean secretVisible = hasSecretAccess(loginId);
        return repository.latest(LIST_LIMIT, secretVisible).stream().filter(row -> row.part() != ReportPart.SECRET || secretVisible)
                .map(row -> {
                    var content = row.content();
                    var counts = content.vulnerabilities().severityCounts();
                    Long critical = content.overview().connected() && counts != null ? counts.get("CRITICAL") : null;
                    return new ReportDtos.ListItem(row.reportId(), row.part(), row.name(), row.periodFrom(), row.periodTo(),
                            critical, content.vulnerabilities().overdue(), content.overview().connected(), row.createdAt(),
                            content.createdBy());
                }).toList();
    }

    public ReportDtos.Detail get(long reportId, String loginId) {
        var admin = requireAdmin(loginId);
        var row = repository.find(reportId).orElseThrow(() -> new ApiException(ErrorCode.NOT_FOUND));
        requireSecretAccessIfNeeded(row.part(), loginId);
        var refreshed = refresh(row, loginId);
        repository.audit(reportId, admin.userId(), "VIEWED");
        return new ReportDtos.Detail(reportId, refreshed == null ? row.content() : refreshed, repository.findingAdvice(reportId),
                refreshed != null);
    }

    /**
     * 같은 보고 기간으로 장을 다시 받아 숫자·신호를 새로 계산하고 저장된 본문을 바꾼다 (인쇄·PDF 가 마지막으로 본 내용과 같도록).
     * AI 전체 추천은 다시 부르지 않고 처음 만든 것을 그대로 둔다. 내용이 바뀐 항목의 AI 대응 방법은 지운다.
     * 다시 계산할 수 없으면(검사 근거 부족 등) null 을 돌려주고 저장된 스냅샷을 그대로 보여 준다.
     */
    private ReportContent refresh(ReportRepository.Row row, String loginId) {
        var old = row.content();
        var provider = providers.get(row.part());
        if (!LIVE_PARTS.contains(row.part()) || provider == null || !old.overview().connected()) return null;
        OffsetDateTime now = OffsetDateTime.now(KST).truncatedTo(ChronoUnit.SECONDS);
        ReportChapter chapter;
        try {
            chapter = provider.chapter(row.periodFrom().atStartOfDay(KST).toOffsetDateTime(),
                    row.periodTo().plusDays(1).atStartOfDay(KST).toOffsetDateTime(), loginId);
        } catch (RuntimeException e) {
            log.warn("report refresh failed, showing stored snapshot: reportId={} part={}", row.reportId(), row.part(), e);
            return null;
        }
        var fresh = ReportComposer.compose(old.name(), old.periodFrom(), old.periodTo(), now, old.createdBy(), chapter,
                old.remediation().advice(), true);
        var previous = new java.util.HashMap<String, ReportFinding>();
        old.vulnerabilities().findings().forEach(f -> previous.put(f.id(), f));
        fresh.vulnerabilities().findings().forEach(f -> { if (f.equals(previous.get(f.id()))) previous.remove(f.id()); });
        transaction.executeWithoutResult(status -> {
            // 다시 계산하는 동안 권한이 철회됐거나 리포트가 지워졌을 수 있다.
            requireSecretAccessIfNeeded(row.part(), loginId);
            if (!repository.updateContent(row.reportId(), fresh)) throw new ApiException(ErrorCode.NOT_FOUND);
            repository.deleteFindingAdvice(row.reportId(), previous.keySet());
        });
        return fresh;
    }

    /**
     * 취약점 한 건의 AI 대응 방법. 이미 만든 것이 있으면 그대로 돌려주고, 없으면 만들어 리포트에 붙인다.
     * 리포트에 실린 값(스냅샷)만 보낸다. 실패한 결과는 저장하지 않아 다시 누를 수 있다.
     */
    public ReportAdvice adviseFinding(long reportId, String findingId, String loginId) {
        var admin = requireAdmin(loginId);
        var row = repository.find(reportId).orElseThrow(() -> new ApiException(ErrorCode.NOT_FOUND));
        requireSecretAccessIfNeeded(row.part(), loginId);
        var existing = repository.findingAdvice(reportId).get(findingId);
        if (existing != null) {
            return existing;
        }
        var finding = row.content().vulnerabilities().findings().stream()
                .filter(f -> f.id().equals(findingId)).findFirst()
                .orElseThrow(() -> new ApiException(ErrorCode.NOT_FOUND));
        var advice = advisor.adviseFinding(row.part(), finding, relatedActions(finding, row.content().remediation().actions()),
                row.content().remediation().advice().request());
        // 호출 도중 권한이 철회됐다면 결과 저장과 반환을 모두 중단한다.
        requireSecretAccessIfNeeded(row.part(), loginId);
        if (ReportAdvice.GENERATED.equals(advice.status())) {
            repository.saveFindingAdvice(reportId, findingId, advice, admin.userId());
            return repository.findingAdvice(reportId).get(findingId);
        }
        return advice;
    }

    public ReportHtmlRenderer.Document print(long reportId, String loginId) {
        var admin = requireAdmin(loginId);
        var row = repository.find(reportId).orElseThrow(() -> new ApiException(ErrorCode.NOT_FOUND));
        requireSecretAccessIfNeeded(row.part(), loginId);
        repository.audit(reportId, admin.userId(), "PRINTED");
        return ReportHtmlRenderer.render(reportId, row.content(), repository.findingAdvice(reportId));
    }

    /** 목록에서 숨긴다. 본문은 비우고 삭제 기록을 남긴다 */
    public void delete(long reportId, String loginId) {
        var admin = requireAdmin(loginId);
        transaction.executeWithoutResult(status -> {
            var row = repository.find(reportId).orElseThrow(() -> new ApiException(ErrorCode.NOT_FOUND));
            requireSecretAccessIfNeeded(row.part(), loginId);
            if (!repository.softDelete(reportId, admin.userId())) {
                throw new ApiException(ErrorCode.NOT_FOUND);
            }
            repository.audit(reportId, admin.userId(), "DELETED");
        });
    }

    private ReportRepository.Admin requireAdmin(String loginId) {
        if (loginId == null) {
            throw new ApiException(ErrorCode.UNAUTHENTICATED);
        }
        return repository.admin(loginId).orElseThrow(() -> new ApiException(ErrorCode.FORBIDDEN));
    }

    private boolean hasSecretAccess(String loginId) {
        if (secretAccess == null) return false;
        return secretAccess.hasGlobalRole(secretAccess.requirePrincipal(loginId), SecretRole.SECURITY);
    }

    private void requireSecretAccess(String loginId) {
        if (!hasSecretAccess(loginId)) throw new ApiException(ErrorCode.FORBIDDEN);
    }

    private void requireSecretAccessIfNeeded(ReportPart part, String loginId) {
        // 존재하지 않는 ID와 접근 불가 시크릿 ID를 구별할 수 없도록 한다.
        if (part == ReportPart.SECRET && !hasSecretAccess(loginId)) throw new ApiException(ErrorCode.NOT_FOUND);
    }
}
