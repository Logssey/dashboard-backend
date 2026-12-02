package com.logssey.secret.report;

import com.logssey.common.error.ApiException;
import com.logssey.common.error.ErrorCode;
import com.logssey.report.ReportChapter;
import com.logssey.report.ReportChapterProvider;
import com.logssey.report.ReportFinding;
import com.logssey.report.ReportPart;
import com.logssey.secret.access.SecretAccessService;
import com.logssey.secret.query.SecretOverviewProjection;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Component;

/** 전체 SECURITY만 조회할 수 있고 운영(PRODUCTION) 출처만 집계하는 시크릿 리포트. 실제 시크릿·이름·위치·내부 ID는 싣지 않는다. */
@Component
public class SecretReportChapterProvider implements ReportChapterProvider {
    private static final Set<String> SEVERITIES = Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW");
    private static final List<String> GRADE_ORDER = List.of("CRITICAL", "HIGH", "MEDIUM", "LOW");
    private static final Map<String, String> GRADE_LABEL = Map.of("CRITICAL", "Critical", "HIGH", "High", "MEDIUM", "Medium", "LOW", "Low");
    private static final Map<String, String> ORIGIN_LABEL = Map.of("TEST", "테스트", "UNCLASSIFIED", "미분류");
    private static final String ACTION = "노출 의심 시크릿 검토 및 교체";
    private static final DateTimeFormatter OBSERVED_AT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'KST'")
            .withZone(ZoneId.of("Asia/Seoul"));
    private final SecretAccessService access;
    private final SecretOverviewProjection overview;
    private final SecretReportSignals signals;

    /** 위험 신호 없이 건수만 만드는 형태 (단위 테스트용) */
    public SecretReportChapterProvider(SecretAccessService access, SecretOverviewProjection overview) {
        this(access, overview, null);
    }

    @org.springframework.beans.factory.annotation.Autowired
    public SecretReportChapterProvider(SecretAccessService access, SecretOverviewProjection overview,
                                       SecretReportSignals signals) {
        this.access = access;
        this.overview = overview;
        this.signals = signals;
    }

    @Override public ReportPart part() { return ReportPart.SECRET; }

    @Override
    public ReportChapter chapter(OffsetDateTime from, OffsetDateTime to, String loginId) {
        var actor = access.requirePrincipal(loginId);
        access.requireGlobalRead(actor);
        var result = overview.readProduction(loginId, "ALL");
        // 빈 결과는 성공적인 전체 검사 0건을 증명하지 않는다.
        if (!"AVAILABLE".equals(result.status()) || result.restrictedCoverage() || result.lastObservedAt() == null) {
            throw new ApiException(ErrorCode.EVIDENCE_REQUIRED);
        }
        // 케이스 생성 시각은 최초 탐지 시각과 다를 수 있으므로 발견일에 넣지 않는다.
        // 단 같은 위험도의 항목끼리는 생성 시각이 빠른 순서를 기본 정렬로 보존한다.
        var open = result.cases().stream().filter(SecretOverviewProjection.Case::needsAction)
                .filter(c -> !"NOT_APPLICABLE".equals(c.assessmentStatus()))
                .sorted(Comparator.comparing(SecretOverviewProjection.Case::openedAt,
                        Comparator.nullsLast(Comparator.naturalOrder())).thenComparingLong(SecretOverviewProjection.Case::id))
                .toList();
        Map<String, Long> counts = new LinkedHashMap<>();
        List.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNASSESSED").forEach(s -> counts.put(s, 0L));
        List<ReportFinding> findings = new ArrayList<>();
        long inPeriod = 0, provisional = 0;
        for (var item : open) {
            String severity = "ASSESSED".equals(item.assessmentStatus()) && item.severity() != null && SEVERITIES.contains(item.severity())
                    ? item.severity() : "UNASSESSED";
            counts.merge(severity, 1L, Long::sum);
            if (item.openedAt() != null && !item.openedAt().isBefore(from.toInstant()) && item.openedAt().isBefore(to.toInstant())) inPeriod++;
            int index = findings.size() + 1;
            boolean tentative = !"UNASSESSED".equals(severity) && item.provisional();
            if (tentative) provisional++;
            findings.add(new ReportFinding("SECRET-F" + index, "시크릿 노출 의심 항목 " + index + (tentative ? " (잠정)" : ""), severity,
                    "조치 검토 필요", null, null,
                    "UNASSESSED".equals(severity) ? "시크릿 케이스가 확인됐으나 위험도는 미평가입니다."
                            : tentative ? "확인된 근거만으로 매긴 잠정 위험도입니다. 확인하지 못한 칸은 위험한 쪽으로 가정했고, 근거를 보완하면 다시 평가해 확정합니다."
                            : "시크릿 케이스의 현재 위험도 판정 결과입니다.",
                    null, null, false, null, ACTION, "/secrets"));
        }
        long unassessed = counts.get("UNASSESSED");
        // 건수는 운영 출처만 세지만, 위험 신호는 모든 출처에서 본다. 0건이 안전으로 읽히지 않게 요약에 함께 쓴다.
        var risk = signals == null ? SecretReportSignals.Signals.NONE : signals.read(actor, loginId, OffsetDateTime.now(ZoneOffset.UTC));
        // 결론(verdict)이 신호를 한 문장으로 말하므로 머리글은 운영 기준 건수만 짧게 둔다.
        String headline = "운영 기준 조치 검토 " + findings.size() + "건" + (provisional > 0 ? " (잠정 " + provisional + "건)" : "")
                + " · 미평가 " + unassessed + "건";
        // 운영 외 출처의 등급은 운영 기준 건수에 넣지 않고 위험 신호 한 줄로 따로 보여 준다.
        List<ReportChapter.Signal> items = new ArrayList<>(risk.items());
        var outside = outsideProduction(loginId);
        if (outside != null) items.add(outside);
        List<ReportChapter.Remediation> actions = new ArrayList<>();
        if (!findings.isEmpty()) actions.add(new ReportChapter.Remediation(ACTION,
                "사용 여부와 영향 범위를 확인하고 필요한 경우 자격 증명을 교체·폐기한 뒤 재검증하세요.",
                "현재 조치 검토 대상 " + findings.size() + "건", "/secrets"));
        actions.addAll(risk.actions());
        return new ReportChapter(ReportPart.SECRET, result.lastObservedAt().atOffset(ZoneOffset.UTC),
                headline,
                "현재 조회된 시크릿 케이스 중 열린 조치 대상",
                new ReportChapter.Metric("운영 기준 조치 검토", findings.size()),
                List.of(new ReportChapter.Item("조회 범위", "전체 SECURITY 권한에 보이는 운영(PRODUCTION) 시크릿 케이스"),
                        new ReportChapter.Item("마지막 관측", OBSERVED_AT.format(result.lastObservedAt())),
                        new ReportChapter.Item("현재 열린 케이스 중 기간 내 생성", inPeriod + "건"),
                        new ReportChapter.Item("주의", "관측 시각은 전체 검사의 성공·완료를 보장하지 않습니다.")),
                counts, findings, actions, List.of(new ReportChapter.Link("시크릿 화면", "/secrets")),
                List.of("현재 열린 케이스 중 조치가 필요한 항목을 셉니다. 위험도 미평가는 안전함을 뜻하지 않습니다.",
                        "케이스 미평가 0건이어도 각 케이스의 모든 발견 위치가 평가됐다는 뜻은 아닙니다.",
                        "적용 대상 아님으로 판정된 케이스와 위험 수용 또는 종료된 케이스는 제외합니다.",
                        "시크릿 값·이름·경로·계정 및 내부 식별자는 싣지 않습니다.",
                        "동일 위험도는 케이스 생성이 오래된 순서입니다. 생성 시각은 최초 발견일과 다를 수 있어 발견일이나 기한으로 쓰지 않습니다.",
                        "기간 내 신규는 현재 열린 케이스 중 기간 내 생성된 수이며, 해결 건수는 제공하지 않습니다.",
                        "위험 신호는 운영·테스트·미분류 모든 출처에서 보며, 출처별 수를 함께 적습니다. 키 목록 정보(메타데이터)와 해결된 위치는 노출 신호에서 뺍니다.",
                        "먼저 볼 키의 이름은 순번·발급처·출처로만 표시하며 실제 키 이름이나 위치는 싣지 않습니다.",
                        "먼저 할 일은 운영 케이스 조치와 위험 신호에서 나온 조치를 급한 순으로 함께 보여 줍니다.",
                        "(잠정)은 확인하지 못한 근거를 위험한 쪽으로 가정해 매긴 등급입니다. 근거를 보완하면 다시 평가해 확정합니다.",
                        "테스트·미분류 출처 케이스의 위험도는 운영 기준 건수에 넣지 않고 위험 신호에 따로 적습니다."),
                // 0건 안내는 실제로 조치 대상이 없을 때만 보여 준다. 결론이 이미 검사 신뢰도를 말하면 반복하지 않는다.
                null, null, findings.isEmpty() && !risk.coverageProblem()
                        ? "0건이어도 전체 검사 완료 또는 안전을 보장하지 않습니다. 최신 검사 범위를 시크릿 화면에서 확인하세요."
                        : null,
                items, risk.attention(), verdict(risk.verdict(), outside));
    }

    /** 다른 신호가 없다는 결론이어도, 운영 외 출처에 등급이 매겨진 건이 있으면 '신호 없음'으로 쓰지 않는다 */
    private static ReportChapter.Verdict verdict(ReportChapter.Verdict base, ReportChapter.Signal outside) {
        if (outside == null || !outside.found() || (base != null && !"OK".equals(base.level()))) return base;
        return new ReportChapter.Verdict("WARNING", "운영 외 출처에 위험도가 매겨진 대응 건이 " + outside.count() + "건 있어요",
                "운영 기준 건수에는 넣지 않았어요. 실제로 쓰는 키인지 확인하세요.");
    }

    /** 테스트·미분류 출처에서 위험도가 매겨진 열린 케이스. 조회할 수 없으면 신호를 싣지 않는다 (0건으로 쓰지 않는다) */
    private ReportChapter.Signal outsideProduction(String loginId) {
        var result = overview.readOutsideProduction(loginId, "ALL");
        if (result == null || !"AVAILABLE".equals(result.status()) || result.restrictedCoverage()) return null;
        var graded = result.cases().stream().filter(SecretOverviewProjection.Case::needsAction)
                .filter(c -> "ASSESSED".equals(c.assessmentStatus()) && c.severity() != null && SEVERITIES.contains(c.severity()))
                .toList();
        List<String> grades = new ArrayList<>();
        for (String grade : GRADE_ORDER) {
            var same = graded.stream().filter(c -> grade.equals(c.severity())).toList();
            if (same.isEmpty()) continue;
            long tentative = same.stream().filter(SecretOverviewProjection.Case::provisional).count();
            grades.add(GRADE_LABEL.get(grade) + " " + same.size() + "건" + (tentative > 0 ? "(잠정 " + tentative + ")" : ""));
        }
        List<String> origins = new ArrayList<>();
        for (String origin : List.of("TEST", "UNCLASSIFIED")) {
            long n = graded.stream().filter(c -> origin.equals(c.caseOrigin())).count();
            if (n > 0) origins.add(ORIGIN_LABEL.get(origin) + " " + n);
        }
        String meaning = graded.isEmpty()
                ? "테스트·미분류 출처에서 위험도가 매겨진 열린 대응 건이 없습니다."
                : String.join(" · ", grades) + ". 운영 기준 건수에는 넣지 않았습니다. 실제로 쓰는 키라면 출처를 운영으로 분류하고 조치하세요.";
        return new ReportChapter.Signal(ReportChapter.KEY_RISK, "운영 외 출처의 위험도 판정", !graded.isEmpty(), graded.size(), "건",
                origins.isEmpty() ? null : String.join(" · ", origins), meaning);
    }
}
