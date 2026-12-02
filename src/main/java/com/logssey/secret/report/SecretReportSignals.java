package com.logssey.secret.report;

import com.logssey.report.ReportChapter;
import com.logssey.secret.access.SecretPrincipal;
import com.logssey.secret.connection.SecretCoverageService;
import com.logssey.secret.query.SecretInventoryFilters;
import com.logssey.secret.query.SecretLocationRepository;
import com.logssey.secret.query.SecretRemediationSummary;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * 시크릿 리포트의 위험 신호. 건수(운영 출처 케이스)와 달리 모든 출처를 보고, 출처는 신호마다 따로 밝힌다.
 * 신호는 결론(verdict)과 먼저 할 일(remediation)로도 바꿔 준다.
 * 시크릿 값·이름·경로·계정·내부 ID는 싣지 않는다. 호출자는 전체 SECURITY 권한을 이미 확인했다.
 */
@Component
public class SecretReportSignals {
    static final Duration FULL_SCAN_STALE_AFTER = Duration.ofDays(7);
    static final int ATTENTION_LIMIT = 5;
    private static final List<String> ORIGINS = List.of("PRODUCTION", "TEST", "UNCLASSIFIED");
    private static final Map<String, String> ORIGIN_LABEL = Map.of("PRODUCTION", "운영", "TEST", "테스트", "UNCLASSIFIED", "미분류");
    private static final String KEY = ReportChapter.KEY_RISK;
    private static final String COVERAGE = ReportChapter.COVERAGE;

    /** 신호 계산에 쓰는 연결별 검사 상태. lastSuccessfulFullScan 이 null 이면 완전히 성공한 전체 검사가 없다 */
    public record ConnectionScan(String provider, OffsetDateTime lastSuccessfulFullScan) {
    }

    /**
     * @param actions 신호에서 나온 먼저 할 일 (급한 순). 리포트의 공통 조치 칸에 들어간다
     */
    public record Signals(List<ReportChapter.Signal> items, List<ReportChapter.Attention> attention,
                          ReportChapter.Verdict verdict, List<ReportChapter.Remediation> actions) {
        static final Signals NONE = new Signals(List.of(), List.of(), null, List.of());

        boolean coverageProblem() {
            return items.stream().anyMatch(s -> COVERAGE.equals(s.group()) && s.found());
        }
    }

    private final SecretLocationRepository locations;
    private final JdbcTemplate jdbc;
    private final SecretCoverageService coverage;

    public SecretReportSignals(SecretLocationRepository locations, JdbcTemplate jdbc, SecretCoverageService coverage) {
        this.locations = locations;
        this.jdbc = jdbc;
        this.coverage = coverage;
    }

    public Signals read(SecretPrincipal actor, String login, OffsetDateTime now) {
        var rows = locations.visible(actor.userId(), null,
                new SecretInventoryFilters("ALL", "ALL", "ALL", "ALL", "ALL", "ALL", "ALL", "ALL", "ALL"));
        Map<Long, String> fixture = new HashMap<>();
        jdbc.query("SELECT credential_set_id,fixture_status FROM secret_test_fixture_status", rs -> {
            String status = rs.getString(2);
            // 진짜일 가능성이 더 높은 판정을 남긴다
            fixture.merge(rs.getLong(1), status, (a, b) -> "CONFIRMED_REAL".equals(a) || "CONFIRMED_REAL".equals(b)
                    ? "CONFIRMED_REAL" : "POSSIBLE_REAL".equals(a) || "POSSIBLE_REAL".equals(b) ? "POSSIBLE_REAL" : a);
        });
        Set<Long> notScanned = new HashSet<>(jdbc.queryForList(
                "SELECT scope_id FROM secret_connection_scopes WHERE NOT enabled", Long.class));
        List<ConnectionScan> scans = new ArrayList<>();
        var listed = coverage.connections(login, "ACTIVE", "ALL", 0, 100);
        if (listed.get("items") instanceof List<?> items) {
            for (var value : items) {
                if (!(value instanceof Map<?, ?> item)) continue;
                var success = item.get("lastSuccessfulFullScan") instanceof Map<?, ?> run
                        ? SecretRemediationSummary.time(run.get("finishedAt")) : null;
                scans.add(new ConnectionScan(String.valueOf(item.get("provider")), success));
            }
        }
        return compute(rows, fixture, notScanned, scans, now);
    }

    /** DB 없이 계산만 한다 */
    static Signals compute(List<SecretLocationRepository.Row> allRows, Map<Long, String> fixture, Set<Long> notScannedScopes,
                           List<ConnectionScan> scans, OffsetDateTime now) {
        // 메타데이터(키 목록)와 이미 해결된 위치는 노출 신호가 아니다
        var rows = allRows.stream().filter(r -> !"METADATA_ONLY".equals(r.componentState()))
                .filter(r -> !"RESOLVED".equals(r.actionStatus())).toList();
        Map<Long, Set<String>> secretOrigins = new HashMap<>();
        allRows.forEach(r -> secretOrigins.computeIfAbsent(r.secretId(), k -> new LinkedHashSet<>()).add(r.origin()));

        Set<Long> possibleReal = new LinkedHashSet<>();
        fixture.forEach((id, status) -> {
            if (secretOrigins.containsKey(id) && Set.of("POSSIBLE_REAL", "CONFIRMED_REAL").contains(status)) possibleReal.add(id);
        });
        // 발급처에 물어봐 '사용할 수 없는 키'로 확인됐고 쓸 수 있다는 결과가 하나도 없으면 급한 위험에서 뺀다
        Set<Long> unusable = new LinkedHashSet<>();
        possibleReal.forEach(id -> {
            var validity = allRows.stream().filter(r -> r.secretId() == id).map(SecretLocationRepository.Row::validity).toList();
            if (validity.contains("INVALID") && !validity.contains("VALID")) unusable.add(id);
        });
        possibleReal.removeAll(unusable);
        var validPresent = rows.stream().filter(r -> "VALID".equals(r.validity()) && "PRESENT".equals(r.presence())).toList();
        var abnormalPresent = rows.stream().filter(r -> "ABNORMAL".equals(r.exposure()) && "PRESENT".equals(r.presence())).toList();
        var stopped = rows.stream().filter(r -> notScannedScopes.contains(r.scopeId()) && !"MISSING".equals(r.presence())).toList();
        var unknown = rows.stream().filter(r -> !notScannedScopes.contains(r.scopeId()) && "UNKNOWN".equals(r.presence())).toList();
        var staleScans = scans.stream().filter(s -> s.lastSuccessfulFullScan() == null
                || s.lastSuccessfulFullScan().isBefore(now.minus(FULL_SCAN_STALE_AFTER))).toList();
        long validKeys = distinct(validPresent);
        long stoppedScopes = stopped.stream().map(SecretLocationRepository.Row::scopeId).distinct().count();
        long stoppedKeys = distinct(stopped);
        String staleProviders = staleScans.stream().map(ConnectionScan::provider).distinct().sorted()
                .reduce((a, b) -> a + "·" + b).orElse(null);

        List<ReportChapter.Signal> items = new ArrayList<>();
        items.add(signal(KEY, "유효한 키가 지금도 있음", validKeys, "개 키", originsOfSecrets(validPresent),
                "실제로 쓸 수 있는 키가 아직 남아 있습니다. 가장 먼저 교체·폐기하세요."));
        items.add(signal(KEY, "진짜일 수 있는 테스트 키", possibleReal.size(), "개 키", originsOf(possibleReal, secretOrigins),
                "테스트용으로 표시됐지만 진짜 키일 수 있습니다."
                        + (unusable.isEmpty() ? "" : " 발급처 확인 결과 사용할 수 없는 키 " + unusable.size() + "개는 급하지 않아 따로 셌습니다.")));
        items.add(signal(KEY, "있으면 안 되는 곳의 키", abnormalPresent.size(), "곳", originsOfRows(abnormalPresent),
                "허용되지 않은 위치에 키가 지금도 남아 있습니다."));
        items.add(signal(COVERAGE, "검사가 멈춘 위치", stopped.size(), "곳", originsOfRows(stopped),
                "검사 대상에서 빠져 마지막으로 본 상태에 멈춰 있습니다. 지금 상태는 알 수 없습니다."));
        items.add(new ReportChapter.Signal(COVERAGE, "끝까지 성공한 검사 없음", !staleScans.isEmpty(), staleScans.size(),
                "개 연결", staleProviders,
                "최근 " + FULL_SCAN_STALE_AFTER.toDays() + "일 안에 끝까지 성공한 전체 검사가 없어, 키가 사라졌는지 확정하지 못합니다."));
        items.add(signal(COVERAGE, "있는지 없는지 모름", unknown.size(), "곳", originsOfRows(unknown),
                "검사가 불완전해 키가 아직 있는지 확정하지 못한 위치입니다."));

        // 먼저 할 일: 키 위험 → 검사 신뢰도 순. 같은 원인은 하나로 묶는다
        List<ReportChapter.Remediation> actions = new ArrayList<>();
        if (validKeys > 0) actions.add(new ReportChapter.Remediation("유효한 키 교체·폐기",
                "실제로 쓸 수 있는 키가 남아 있습니다. 사용처를 확인하고 키를 교체·폐기한 뒤 다시 검사하세요.",
                "유효한 키 " + validKeys + "개", "/secrets"));
        if (!possibleReal.isEmpty()) actions.add(new ReportChapter.Remediation("진짜일 수 있는 테스트 키 다시 검토",
                "테스트용으로 표시된 키 중 진짜일 수 있는 키가 있습니다. 실제로 쓰는 키인지 확인하고, 진짜라면 교체·폐기하세요.",
                "키 " + possibleReal.size() + "개 (" + originsOf(possibleReal, secretOrigins) + ")", "/secrets"));
        if (!abnormalPresent.isEmpty()) actions.add(new ReportChapter.Remediation("허용되지 않은 위치의 키 정리",
                "있으면 안 되는 위치에 키가 남아 있습니다. 위치에서 지우고 키를 교체하세요.",
                "위치 " + abnormalPresent.size() + "곳", "/secrets"));
        if (!stopped.isEmpty()) actions.add(new ReportChapter.Remediation("검사가 멈춘 대상 다시 검사하기",
                "검사 대상 " + stoppedScopes + "곳이 검사에서 빠져 있습니다. 일부러 뺀 것인지 확인하고, 아니라면 다시 검사 대상에 넣으세요.",
                "멈춘 키 " + stoppedKeys + "개 · 위치 " + stopped.size() + "곳", "/secrets/connections"));
        if (!staleScans.isEmpty() || !unknown.isEmpty()) actions.add(new ReportChapter.Remediation("전체 검사가 끝까지 성공하도록 정리",
                (staleProviders == null ? "" : staleProviders + " 연결에 ")
                        + "최근 " + FULL_SCAN_STALE_AFTER.toDays() + "일 안에 끝까지 성공한 검사가 없습니다. 검사 기록에서 부분 성공·실패 이유를 확인하세요.",
                unknown.isEmpty() ? null : "있는지 없는지 모르는 위치 " + unknown.size() + "곳", "/secrets/history"));
        if (!unusable.isEmpty()) actions.add(new ReportChapter.Remediation("사용할 수 없는 테스트 키 기록 정리 (급하지 않음)",
                "진짜일 수 있다고 표시됐지만 발급처에 확인한 결과 지금은 사용할 수 없는 키입니다. 테스트용 가짜 키로 등록하거나 파일에서 지워 기록을 정리하세요.",
                "키 " + unusable.size() + "개 (" + originsOf(unusable, secretOrigins) + ")", "/secrets"));

        var verdict = verdict(validKeys, possibleReal.size(), abnormalPresent.size(), stoppedScopes, staleProviders, unknown.size());
        return new Signals(List.copyOf(items), attention(rows, possibleReal, unusable, notScannedScopes, secretOrigins), verdict,
                List.copyOf(actions));
    }

    /** 신호를 한 문장으로 읽는다. 키 위험을 먼저 말하고, 검사를 믿기 어려우면 덧붙인다 */
    static ReportChapter.Verdict verdict(long valid, long possibleReal, long abnormal, long stoppedScopes,
                                         String staleProviders, long unknown) {
        List<String> blind = new ArrayList<>();
        if (stoppedScopes > 0) blind.add("검사가 멈춘 대상 " + stoppedScopes + "곳");
        if (staleProviders != null) blind.add(staleProviders + " 끝까지 성공한 검사 없음");
        if (unknown > 0) blind.add("있는지 없는지 모르는 위치 " + unknown + "곳");
        String blindText = String.join(" · ", blind);
        if (valid > 0) {
            return new ReportChapter.Verdict("DANGER", "지금 쓸 수 있는 키가 " + valid + "개 남아 있어요",
                    "가장 먼저 교체·폐기하세요." + (blind.isEmpty() ? "" : " 검사가 불완전해 더 있을 수 있어요 (" + blindText + ")."));
        }
        if (possibleReal > 0 || abnormal > 0) {
            String title = possibleReal > 0 ? "진짜일 수 있는 테스트 키가 " + possibleReal + "개 있어요"
                    : "있으면 안 되는 곳에 키가 " + abnormal + "곳 남아 있어요";
            return new ReportChapter.Verdict("WARNING", title,
                    blind.isEmpty() ? "아래 '먼저 할 일' 순서대로 확인하세요."
                            : "검사가 불완전해 운영 기준 0건도 믿기 어려워요 (" + blindText + ").");
        }
        if (!blind.isEmpty()) {
            return new ReportChapter.Verdict("CAUTION", "이 리포트의 0건은 믿기 어려워요",
                    blindText + ". 검사를 바로잡은 뒤 다시 확인하세요.");
        }
        return new ReportChapter.Verdict("OK", "확인된 위험 신호가 없어요",
                "검사가 끝까지 성공했고 위험 신호가 없습니다. 점검 범위는 부록에서 확인하세요.");
    }

    /** 키 자체에 위험 신호가 있는 키만 올린다. 검사 신뢰도 문제는 '먼저 할 일'에서 한 번에 다룬다 */
    private static List<ReportChapter.Attention> attention(List<SecretLocationRepository.Row> rows, Set<Long> possibleReal,
                                                           Set<Long> unusable, Set<Long> notScannedScopes, Map<Long, Set<String>> secretOrigins) {
        record Score(long secretId, String issuer, int score, List<String> reasons) {
        }
        Map<Long, List<SecretLocationRepository.Row>> bySecret = new LinkedHashMap<>();
        rows.forEach(r -> bySecret.computeIfAbsent(r.secretId(), k -> new ArrayList<>()).add(r));
        possibleReal.forEach(id -> bySecret.computeIfAbsent(id, k -> new ArrayList<>()));
        unusable.forEach(id -> bySecret.computeIfAbsent(id, k -> new ArrayList<>()));
        List<Score> scored = new ArrayList<>();
        for (var entry : bySecret.entrySet()) {
            var list = entry.getValue();
            int score = 0;
            List<String> reasons = new ArrayList<>();
            if (list.stream().anyMatch(r -> "VALID".equals(r.validity()) && "PRESENT".equals(r.presence()))) {
                score += 100; reasons.add("지금 쓸 수 있는 키");
            }
            if (possibleReal.contains(entry.getKey())) { score += 80; reasons.add("진짜일 수 있는 테스트 키"); }
            if (unusable.contains(entry.getKey())) { score += 10; reasons.add("진짜일 수 있지만 발급처 확인 결과 사용 불가"); }
            long abnormal = list.stream().filter(r -> "ABNORMAL".equals(r.exposure()) && "PRESENT".equals(r.presence())).count();
            if (abnormal > 0) { score += 50; reasons.add("있으면 안 되는 곳 " + abnormal + "곳"); }
            if (score == 0) continue;
            long stopped = list.stream().filter(r -> notScannedScopes.contains(r.scopeId()) && !"MISSING".equals(r.presence())).count();
            if (stopped > 0) reasons.add("검사 멈춤 " + stopped + "곳");
            long unknown = list.stream().filter(r -> !notScannedScopes.contains(r.scopeId()) && "UNKNOWN".equals(r.presence())).count();
            if (unknown > 0) reasons.add("있는지 모름 " + unknown + "곳");
            String issuer = list.isEmpty() ? null : list.getFirst().issuer();
            scored.add(new Score(entry.getKey(), issuer, score, reasons));
        }
        scored.sort(Comparator.comparingInt((Score s) -> -s.score()).thenComparingLong(Score::secretId));
        List<ReportChapter.Attention> result = new ArrayList<>();
        for (int i = 0; i < Math.min(ATTENTION_LIMIT, scored.size()); i++) {
            var s = scored.get(i);
            String origin = secretOrigins.getOrDefault(s.secretId(), Set.of()).stream().filter(ORIGIN_LABEL::containsKey)
                    .map(ORIGIN_LABEL::get).distinct().reduce((a, b) -> a + "·" + b).orElse("출처 미상");
            result.add(new ReportChapter.Attention(i + 1, "키 " + (i + 1) + " (" + issuerLabel(s.issuer()) + " · " + origin + ")",
                    s.reasons()));
        }
        return result;
    }

    /** 발급처는 정해진 코드만 그대로 쓴다. 그 밖의 값은 이름이 섞일 수 있어 싣지 않는다 */
    private static String issuerLabel(String issuer) {
        return issuer != null && issuer.matches("[A-Z][A-Z0-9_]{1,30}") ? issuer : "종류 미상";
    }

    private static ReportChapter.Signal signal(String group, String label, long count, String unit, String origins, String meaning) {
        return new ReportChapter.Signal(group, label, count > 0, count, unit, origins, meaning);
    }

    private static long distinct(List<SecretLocationRepository.Row> rows) {
        return rows.stream().map(SecretLocationRepository.Row::secretId).distinct().count();
    }

    private static String originsOfRows(List<SecretLocationRepository.Row> rows) {
        Map<String, Long> counts = new LinkedHashMap<>();
        ORIGINS.forEach(o -> counts.put(o, 0L));
        rows.forEach(r -> counts.computeIfPresent(r.origin(), (k, v) -> v + 1));
        return format(counts);
    }

    private static String originsOfSecrets(List<SecretLocationRepository.Row> rows) {
        Map<String, Set<Long>> ids = new LinkedHashMap<>();
        ORIGINS.forEach(o -> ids.put(o, new HashSet<>()));
        rows.forEach(r -> { if (ids.containsKey(r.origin())) ids.get(r.origin()).add(r.secretId()); });
        Map<String, Long> counts = new LinkedHashMap<>();
        ids.forEach((k, v) -> counts.put(k, (long) v.size()));
        return format(counts);
    }

    private static String originsOf(Set<Long> secrets, Map<Long, Set<String>> secretOrigins) {
        Map<String, Long> counts = new LinkedHashMap<>();
        ORIGINS.forEach(o -> counts.put(o, 0L));
        secrets.forEach(id -> secretOrigins.getOrDefault(id, Set.of()).forEach(o -> counts.computeIfPresent(o, (k, v) -> v + 1)));
        return format(counts);
    }

    /** 0이 아닌 출처만 적는다. 모두 0이면 null */
    private static String format(Map<String, Long> counts) {
        List<String> parts = new ArrayList<>();
        counts.forEach((origin, n) -> { if (n > 0) parts.add(ORIGIN_LABEL.get(origin) + " " + n); });
        return parts.isEmpty() ? null : String.join(" · ", parts);
    }
}
