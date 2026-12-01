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
 * 시크릿 값·이름·경로·계정·내부 ID는 싣지 않는다. 호출자는 전체 SECURITY 권한을 이미 확인했다.
 */
@Component
public class SecretReportSignals {
    static final Duration FULL_SCAN_STALE_AFTER = Duration.ofDays(7);
    static final int ATTENTION_LIMIT = 5;
    private static final List<String> ORIGINS = List.of("PRODUCTION", "TEST", "UNCLASSIFIED");
    private static final Map<String, String> ORIGIN_LABEL = Map.of("PRODUCTION", "운영", "TEST", "테스트", "UNCLASSIFIED", "미분류");

    /** 신호 계산에 쓰는 연결별 검사 상태. lastSuccessfulFullScan 이 null 이면 완전히 성공한 전체 검사가 없다 */
    public record ConnectionScan(String provider, OffsetDateTime lastSuccessfulFullScan) {
    }

    public record Signals(List<ReportChapter.Signal> items, List<ReportChapter.Attention> attention) {
        static final Signals NONE = new Signals(List.of(), List.of());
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
        var validPresent = rows.stream().filter(r -> "VALID".equals(r.validity()) && "PRESENT".equals(r.presence())).toList();
        var abnormalPresent = rows.stream().filter(r -> "ABNORMAL".equals(r.exposure()) && "PRESENT".equals(r.presence())).toList();
        var stopped = rows.stream().filter(r -> notScannedScopes.contains(r.scopeId()) && !"MISSING".equals(r.presence())).toList();
        var unknown = rows.stream().filter(r -> !notScannedScopes.contains(r.scopeId()) && "UNKNOWN".equals(r.presence())).toList();
        var staleScans = scans.stream().filter(s -> s.lastSuccessfulFullScan() == null
                || s.lastSuccessfulFullScan().isBefore(now.minus(FULL_SCAN_STALE_AFTER))).toList();

        List<ReportChapter.Signal> items = new ArrayList<>();
        items.add(signal("유효한 키가 지금도 있음", distinct(validPresent), "개 키", originsOfSecrets(validPresent),
                "실제로 쓸 수 있는 키가 아직 남아 있습니다. 가장 먼저 교체·폐기하세요."));
        items.add(new ReportChapter.Signal("진짜 키 가능성 (테스트 표시)", !possibleReal.isEmpty(), possibleReal.size(), "개 키",
                originsOf(possibleReal, secretOrigins),
                "테스트용으로 표시됐지만 진짜 키일 수 있습니다. 테스트 표시를 다시 검토하세요."));
        items.add(signal("이상 노출이 지금도 있음", abnormalPresent.size(), "곳", originsOfRows(abnormalPresent),
                "있으면 안 되는 위치에 키가 남아 있습니다. 위치에서 제거하고 키를 교체하세요."));
        items.add(signal("검사에서 빠진 위치", stopped.size(), "곳", originsOfRows(stopped),
                "검사 대상에서 빠진 저장소라 마지막 관측 상태로 멈춰 있습니다. 실제 상태는 알 수 없습니다."));
        items.add(signal("있음·사라짐 판단 불가", unknown.size(), "곳", originsOfRows(unknown),
                "검사가 완전하지 않아 키가 아직 있는지 확정하지 못했습니다. 0건이어도 안전하다는 뜻이 아닙니다."));
        String providers = staleScans.stream().map(ConnectionScan::provider).distinct().sorted().reduce((a, b) -> a + "·" + b).orElse(null);
        items.add(new ReportChapter.Signal("완전한 전체 검사가 오래됨", !staleScans.isEmpty(), staleScans.size(), "개 연결",
                providers,
                "최근 " + FULL_SCAN_STALE_AFTER.toDays() + "일 안에 완전히 성공한 전체 검사가 없습니다. 이 연결의 '없음'은 믿을 수 없습니다."));
        // 있음을 위로, 그 안에서는 정한 순서를 유지한다
        items.sort(Comparator.comparing((ReportChapter.Signal s) -> !s.found()));
        return new Signals(List.copyOf(items), attention(rows, possibleReal, notScannedScopes, secretOrigins));
    }

    private static List<ReportChapter.Attention> attention(List<SecretLocationRepository.Row> rows, Set<Long> possibleReal,
                                                           Set<Long> notScannedScopes, Map<Long, Set<String>> secretOrigins) {
        record Score(long secretId, String issuer, int score, List<String> reasons) {
        }
        Map<Long, List<SecretLocationRepository.Row>> bySecret = new LinkedHashMap<>();
        rows.forEach(r -> bySecret.computeIfAbsent(r.secretId(), k -> new ArrayList<>()).add(r));
        possibleReal.forEach(id -> bySecret.computeIfAbsent(id, k -> new ArrayList<>()));
        List<Score> scored = new ArrayList<>();
        for (var entry : bySecret.entrySet()) {
            var list = entry.getValue();
            int score = 0;
            List<String> reasons = new ArrayList<>();
            if (list.stream().anyMatch(r -> "VALID".equals(r.validity()) && "PRESENT".equals(r.presence()))) {
                score += 100; reasons.add("유효한 키가 지금도 있음");
            }
            if (possibleReal.contains(entry.getKey())) { score += 80; reasons.add("진짜 키 가능성"); }
            long abnormal = list.stream().filter(r -> "ABNORMAL".equals(r.exposure()) && "PRESENT".equals(r.presence())).count();
            if (abnormal > 0) { score += 50; reasons.add("이상 노출 " + abnormal + "곳"); }
            long stopped = list.stream().filter(r -> notScannedScopes.contains(r.scopeId()) && !"MISSING".equals(r.presence())).count();
            if (stopped > 0) { score += 20; reasons.add("검사에서 빠진 위치 " + stopped + "곳"); }
            long unknown = list.stream().filter(r -> !notScannedScopes.contains(r.scopeId()) && "UNKNOWN".equals(r.presence())).count();
            if (unknown > 0) { score += 10; reasons.add("판단 불가 위치 " + unknown + "곳"); }
            if (score == 0) continue;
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

    private static ReportChapter.Signal signal(String label, long count, String unit, String origins, String meaning) {
        return new ReportChapter.Signal(label, count > 0, count, unit, origins, meaning);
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

    private static String format(Map<String, Long> counts) {
        List<String> parts = new ArrayList<>();
        counts.forEach((origin, n) -> parts.add(ORIGIN_LABEL.get(origin) + " " + n));
        return String.join(" · ", parts);
    }
}
