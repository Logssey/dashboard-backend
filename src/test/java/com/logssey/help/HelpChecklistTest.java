package com.logssey.help;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import org.junit.jupiter.api.Test;

import tools.jackson.databind.json.JsonMapper;

/** Design doc 12.3: only a fully valid card JSON becomes cards; everything else falls back to playbook text. */
class HelpChecklistTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    static HelpDocument playbook() {
        return new HelpDocumentLibrary().documents().stream()
                .filter(doc -> doc.file().equals(HelpChecklist.PLAYBOOK_FILE)).findFirst().orElseThrow();
    }

    static Map<String, Object> card(String screen, String focus, Integer... checks) {
        var card = new LinkedHashMap<String, Object>();
        card.put("checks", List.of(checks));
        card.put("screen", screen);
        card.put("focus", focus);
        return card;
    }

    /** A valid ten-check answer: nine cards, checks 9 and 10 merged on the same screen. */
    static List<Map<String, Object>> validCards() {
        return new ArrayList<>(List.of(
                card("VULN_FINDINGS", "CVE 검색 칸에 44228을 넣어 Log4j가 나오는지 봅니다.", 1),
                card("VULN_SUMMARY", "상태 × 심각도 표에서 영향 받는 Finding을 봅니다.", 2),
                card("VULN_WORKLOADS", "스캔 없음 · 불일치 카드가 있으면 스캔 요청을 누릅니다.", 3),
                card("IAC", "지금 열린 공격 경로로 바깥에서 닿는지 봅니다.", 4),
                card("RUNTIME", "탐지 결과에서 사고 이후 이상 탐지를 봅니다.", 5),
                card("OUTSIDE", "보안 그룹이나 방화벽으로 막고 서버를 격리합니다.", 6),
                card("SECRET_FINDINGS", "그 서버가 쓰던 키를 찾아 대응 건으로 교체합니다.", 7),
                card("COMPLIANCE", "새 점검 결과에서 새로 실패한 항목을 봅니다.", 8),
                card("VULN_FINDINGS", "수정 버전으로 올린 뒤 새 스캔하고 검토 저장에 남깁니다.", 9, 10)));
    }

    static String modelReply(Object payload) {
        String text = payload instanceof String raw ? raw : JSON.writeValueAsString(payload);
        String block = JSON.writeValueAsString(Map.of("type", "text", "text", text));
        return HelpAnswerFilterTest.message("end_turn", "[" + block + "]");
    }

    static Map<String, Object> answer(List<Map<String, Object>> cards) {
        return Map.of("cards", cards);
    }

    private static HelpChecklist.Result parse(String reply) {
        return HelpChecklist.parse(reply.getBytes(StandardCharsets.UTF_8), playbook());
    }

    private static HelpChecklist.Result parseWith(Consumer<List<Map<String, Object>>> change) {
        var cards = validCards();
        change.accept(cards);
        return parse(modelReply(answer(cards)));
    }

    private static void assertFallback(HelpChecklist.Result result) {
        assertThat(result.fallback()).as(String.valueOf(result.reasonCode())).isTrue();
        assertThat(result.cards()).isNull();
        assertThat(result.text()).startsWith(HelpChecklist.FALLBACK_INTRO).endsWith(HelpChecklist.CLOSING);
        for (int i = 1; i <= 10; i++) assertThat(result.text()).contains("\n" + i + ". ");
        assertThat(result.sources()).hasSize(10);
    }

    @Test
    void validJsonBecomesCardsWithServerTitlesAndSources() {
        var result = parse(modelReply(answer(validCards())));

        assertThat(result.fallback()).isFalse();
        assertThat(result.cards()).hasSize(9);
        var first = result.cards().get(0);
        assertThat(first.checks()).containsExactly(1);
        assertThat(first.titles()).containsExactly("1. 무엇이 터졌나");
        assertThat(first.screen()).isEqualTo("VULN_FINDINGS");
        assertThat(result.cards().get(8).titles()).containsExactly("9. 고치고 다시 확인", "10. 기록·보고");
        assertThat(result.text()).contains("1. 무엇이 터졌나 (이미지 보안 > 취약점 목록)", "Logssey 밖", "볼 수 없어요");
        assertThat(result.sources()).hasSize(10)
                .allSatisfy(source -> assertThat(source.doc()).isEqualTo(HelpChecklist.PLAYBOOK_FILE));
    }

    @Test
    void malformedJsonFallsBack() {
        assertFallback(parse(modelReply("{\"cards\": [ {\"checks\": [1], \"screen\": ")));
        assertFallback(parse(modelReply("체크리스트입니다: 1. CVE 검색")));
        assertFallback(parse(modelReply(Map.of("cards", validCards(), "closing", "x"))));          // closing is not the model's
        assertFallback(parseWith(cards -> cards.get(0).put("extra", "x")));                     // unknown field
        assertFallback(parseWith(cards -> cards.get(0).put("checks", List.of("1"))));           // not a number
        assertFallback(parse(HelpAnswerFilterTest.message("max_tokens", "[]")));               // cut off
    }

    @Test
    void screenKeyOutsideTheAllowListFallsBack() {
        assertFallback(parseWith(cards -> cards.get(0).put("screen", "ADMIN_SETTINGS")));
        assertFallback(parseWith(cards -> cards.get(0).put("screen", "/vulnerabilities/findings")));
        // A known key on a check it does not serve (RUNTIME is only for check 5).
        assertFallback(parseWith(cards -> cards.get(0).put("screen", "RUNTIME")));
    }

    @Test
    void missingOrReorderedChecksFallBack() {
        assertFallback(parseWith(cards -> cards.remove(7)));                                     // check 8 dropped
        assertFallback(parseWith(cards -> cards.set(8, card("VULN_FINDINGS", "수정 버전을 봅니다.", 9))));  // 10 dropped
        assertFallback(parseWith(cards -> {                                                      // 2 before 1
            var first = cards.remove(0);
            cards.add(1, first);
        }));
        assertFallback(parseWith(cards -> cards.add(card("VULN_FINDINGS", "한 번 더", 10))));     // 10 repeated
    }

    @Test
    void linksHtmlKeysAndLongTextFallBack() {
        assertFallback(parseWith(cards -> cards.get(0).put("focus", "https://example.invalid 에서 확인하세요.")));
        assertFallback(parseWith(cards -> cards.get(0).put("focus", "www.example.invalid 를 엽니다.")));
        assertFallback(parseWith(cards -> cards.get(0).put("focus", "<a href=x>여기</a>를 누릅니다.")));
        assertFallback(parseWith(cards -> cards.get(0).put("focus", "키 " + HelpTestKeys.githubLike())));
        assertFallback(parseWith(cards -> cards.get(0).put("focus", "가".repeat(HelpChecklist.MAX_FOCUS_CHARS + 1))));
        assertFallback(parse(modelReply(Map.of("cards", validCards(), "closing", "https://example.invalid"))));  // extra field
    }

    @Test
    void fallbackUsesOnlyPlaybookLines() {
        var result = HelpChecklist.fallback(playbook(), "TEST", HelpAnswerFilter.Usage.EMPTY);
        String playbookText = playbook().text();
        for (String line : result.text().split("\n")) {
            String trimmed = line.strip();
            if (trimmed.isEmpty() || trimmed.equals(HelpChecklist.FALLBACK_INTRO) || trimmed.equals(HelpChecklist.CLOSING)) continue;
            assertThat(playbookText).as(trimmed).contains(trimmed);
        }
    }

    @Test
    void cardModeOnlyForTheButtonOrACveNumber() {
        assertThat(HelpChecklist.wanted("checklist", "Log4Shell 터졌어 뭐부터 봐?")).isTrue();
        assertThat(HelpChecklist.wanted(null, "CVE-2021-44228 터졌어")).isTrue();
        assertThat(HelpChecklist.wanted(null, "cve-2024-4577 대응은?")).isTrue();
        assertThat(HelpChecklist.wanted(null, "Log4Shell 터졌어 뭐부터 봐?")).isFalse();
        assertThat(HelpChecklist.wanted(null, "우리 서버 뚫렸어?")).isFalse();
        assertThat(HelpChecklist.wanted("text", "CVE 검색은 어떻게 해요?")).isFalse();
    }

    @Test
    void screenKeysMatchTheSchemaAndTheFrontendTable() {
        // Same list as HELP_SCREEN_ROUTES in the frontend (tests/helpChat.test.mjs checks the other side).
        var expected = List.of("COMPLIANCE", "IAC", "OUTSIDE", "RUNTIME", "SECRET_CASES", "SECRET_FINDINGS",
                "VULN_FINDINGS", "VULN_SCANS", "VULN_SUMMARY", "VULN_WORKLOADS");
        assertThat(HelpChecklist.SCREENS.keySet()).containsExactlyInAnyOrderElementsOf(expected);
        String schema = JSON.writeValueAsString(HelpChecklist.schema());
        expected.forEach(key -> assertThat(schema).contains("\"" + key + "\""));
        assertThat(schema).contains("\"additionalProperties\":false");
    }

    /** Design doc 18.8: a fallback says which format check failed; acceptance itself is unchanged. */
    @Test
    void fallbackNamesTheFormatCheckThatFailed() {
        assertThat(parseWith(cards -> cards.get(0).put("screen", "RUNTIME")).reasonCode())
                .isEqualTo("CHECKLIST_INVALID_FORMAT:SCREEN_NOT_ALLOWED");
        assertThat(parseWith(cards -> cards.get(0).put("screen", "ADMIN_SETTINGS")).reasonCode())
                .isEqualTo("CHECKLIST_INVALID_FORMAT:SCREEN_UNKNOWN");
        assertThat(parseWith(cards -> cards.remove(7)).reasonCode()).isEqualTo("CHECKLIST_INVALID_FORMAT:CHECK_ORDER");
        assertThat(parseWith(cards -> cards.set(8, card("VULN_FINDINGS", "수정 버전을 봅니다.", 9))).reasonCode())
                .isEqualTo("CHECKLIST_INVALID_FORMAT:CHECKS_MISSING");
        assertThat(parseWith(cards -> cards.get(0).put("focus", "https://example.invalid")).reasonCode())
                .isEqualTo("CHECKLIST_INVALID_FORMAT:FOCUS_INVALID");
        assertThat(parseWith(cards -> cards.get(0).put("extra", "x")).reasonCode()).isEqualTo("CHECKLIST_INVALID_FORMAT:CARD_SHAPE");
        assertThat(parse(modelReply(Map.of("cards", validCards(), "closing", "x"))).reasonCode())
                .isEqualTo("CHECKLIST_INVALID_FORMAT:ROOT_SHAPE");
        assertThat(parse(modelReply("체크리스트입니다")).reasonCode()).isEqualTo("CHECKLIST_INVALID_FORMAT:NOT_JSON");
        assertThat(parse(HelpAnswerFilterTest.message("max_tokens", "[]")).reasonCode())
                .isEqualTo("CHECKLIST_INVALID_RESPONSE:STOP_max_tokens");
        assertThat(parse(modelReply(answer(validCards()))).fallback()).isFalse();
    }

    /**
     * Design doc 18.16: half of the live checklist replies split one check over two screens (5 on RUNTIME, then 5 on
     * OUTSIDE) and fell back to text. A check may now continue on the very next card at a screen not used for it yet.
     */
    @Test
    void aCheckMayContinueOnTheNextCardAtAnotherScreen() {
        // Shapes of the four live fallbacks (CARD_COUNT x3, CHECK_ORDER x1).
        var split = new ArrayList<>(List.of(
                card("VULN_FINDINGS", "CVE 검색", 1), card("VULN_FINDINGS", "위험도와 실행 중", 2),
                card("VULN_WORKLOADS", "검사 없음 · 불일치", 3), card("IAC", "지금 열린 공격 경로", 4),
                card("RUNTIME", "탐지 결과와 Sensor 상태", 5), card("OUTSIDE", "웹 서버 접근 로그", 5),
                card("OUTSIDE", "보안 그룹으로 막기", 6), card("SECRET_FINDINGS", "발견된 키", 7),
                card("COMPLIANCE", "새 점검", 8), card("IAC", "코드 밖 설정 변경", 8), card("OUTSIDE", "클라우드 감사 로그", 8),
                card("VULN_SCANS", "새 검사", 9), card("SECRET_CASES", "대응 건 기록", 10), card("OUTSIDE", "담당 부서 확인", 10)));
        var result = parse(modelReply(answer(split)));
        assertThat(result.fallback()).as(String.valueOf(result.reasonCode())).isFalse();
        // 8 on COMPLIANCE and IAC fold into one card (18.17); 5, 8 and 10 keep their OUTSIDE card.
        assertThat(result.cards()).hasSize(13);
        assertThat(result.cards().get(5).titles()).containsExactly("5. 이미 뚫렸나");
        assertThat(result.cards().get(5).screen()).isEqualTo("OUTSIDE");
        assertThat(result.cards().get(8).screen()).isEqualTo("COMPLIANCE");
        assertThat(result.cards().get(8).focus()).isEqualTo("새 점검 / 코드 밖 설정 변경");
        assertThat(result.sources()).hasSize(10);

        var merged = validCards();
        merged.set(5, card("OUTSIDE", "로그를 보고 보안 그룹으로 막습니다.", 5, 6));  // 5 continues, then 6
        assertThat(parse(modelReply(answer(merged))).fallback()).isFalse();
    }

    @Test
    void continuingACheckStillNeedsOrderAndANewScreen() {
        // Same screen again: should have been one card.
        assertThat(parseWith(cards -> cards.add(5, card("RUNTIME", "한 번 더", 5))).reasonCode())
                .isEqualTo("CHECKLIST_INVALID_FORMAT:CHECK_ORDER");
        // Going back to an older check.
        assertThat(parseWith(cards -> cards.add(6, card("RUNTIME", "다시 5번", 5))).reasonCode())
                .isEqualTo("CHECKLIST_INVALID_FORMAT:CHECK_ORDER");
        // A repeat inside one card.
        assertThat(parseWith(cards -> cards.set(4, card("RUNTIME", "5번 두 번", 5, 5))).reasonCode())
                .isEqualTo("CHECKLIST_INVALID_FORMAT:CHECK_ORDER");
        // The continued check must still be served by its screen (check 5 is not on COMPLIANCE).
        assertThat(parseWith(cards -> cards.add(5, card("COMPLIANCE", "5번 이어서", 5))).reasonCode())
                .isEqualTo("CHECKLIST_INVALID_FORMAT:SCREEN_NOT_ALLOWED");
        // More than MAX_MODEL_CARDS cards.
        assertThat(parseWith(cards -> {
            for (int i = 0; i < HelpChecklist.MAX_MODEL_CARDS; i++) cards.add(card("OUTSIDE", "더", 10));
        }).reasonCode()).isEqualTo("CHECKLIST_INVALID_FORMAT:CARD_COUNT");
    }

    /**
     * Design doc 18.17: the live site got exactly 20 cards (nine checks split over two or three screens), one card
     * away from falling back. Splits over Logssey screens now fold into one card; only an OUTSIDE card stays apart.
     */
    @Test
    void liveTwentyCardReplyFoldsToOneLogsseyAndOneOutsideCardPerCheck() {
        var live = new ArrayList<>(List.of(
                card("VULN_FINDINGS", "a1", 1), card("VULN_FINDINGS", "a2", 2),
                card("VULN_WORKLOADS", "a3", 3), card("VULN_SCANS", "b3", 3),
                card("VULN_FINDINGS", "a4", 4), card("IAC", "b4", 4),
                card("RUNTIME", "a5", 5), card("OUTSIDE", "b5", 5),
                card("OUTSIDE", "a6", 6), card("IAC", "b6", 6),
                card("SECRET_FINDINGS", "a7", 7), card("SECRET_CASES", "b7", 7), card("IAC", "c7", 7),
                card("COMPLIANCE", "a8", 8), card("IAC", "b8", 8), card("OUTSIDE", "c8", 8),
                card("VULN_FINDINGS", "a9", 9), card("VULN_SCANS", "b9", 9),
                card("VULN_FINDINGS", "a10", 10), card("COMPLIANCE", "b10", 10)));
        var result = parse(modelReply(answer(live)));
        assertThat(result.fallback()).as(String.valueOf(result.reasonCode())).isFalse();
        var cards = result.cards();
        assertThat(cards).hasSize(13).hasSizeLessThanOrEqualTo(HelpChecklist.MAX_CARDS);
        assertThat(cards.stream().map(c -> c.checks().get(0) + ":" + c.screen() + ":" + c.focus()).toList()).containsExactly(
                "1:VULN_FINDINGS:a1", "2:VULN_FINDINGS:a2", "3:VULN_WORKLOADS:a3 / b3", "4:VULN_FINDINGS:a4 / b4",
                "5:RUNTIME:a5", "5:OUTSIDE:b5", "6:OUTSIDE:a6", "6:IAC:b6", "7:SECRET_FINDINGS:a7 / b7 / c7",
                "8:COMPLIANCE:a8 / b8", "8:OUTSIDE:c8", "9:VULN_FINDINGS:a9 / b9", "10:VULN_FINDINGS:a10 / b10");
        assertThat(result.sources()).hasSize(10);
    }

    /** However the model splits, a check never shows more than one Logssey card and one OUTSIDE card. */
    @Test
    void mergedCardsNeverExceedTheShownLimit() {
        var worst = new ArrayList<Map<String, Object>>();
        String[][] screens = {{"VULN_FINDINGS"}, {"VULN_FINDINGS", "VULN_SUMMARY"}, {"VULN_WORKLOADS", "VULN_SCANS"},
                {"VULN_FINDINGS", "IAC"}, {"RUNTIME", "OUTSIDE"}, {"IAC", "OUTSIDE"}, {"SECRET_FINDINGS", "SECRET_CASES", "IAC"},
                {"COMPLIANCE", "IAC", "OUTSIDE"}, {"VULN_FINDINGS", "VULN_SCANS"}, {"VULN_FINDINGS", "SECRET_CASES", "COMPLIANCE", "OUTSIDE"}};
        for (int check = 1; check <= 10; check++) {
            for (String screen : screens[check - 1]) worst.add(card(screen, "f", check));
        }
        var result = parse(modelReply(answer(worst)));
        assertThat(result.fallback()).as(String.valueOf(result.reasonCode())).isFalse();
        assertThat(result.cards()).hasSizeLessThanOrEqualTo(HelpChecklist.MAX_CARDS);
        for (int check = 1; check <= 10; check++) {
            int n = check;
            var forCheck = result.cards().stream().filter(c -> c.checks().contains(n)).toList();
            assertThat(forCheck.stream().filter(c -> !c.screen().equals("OUTSIDE")).count()).as("check " + n).isLessThanOrEqualTo(1);
            assertThat(forCheck.stream().filter(c -> c.screen().equals("OUTSIDE")).count()).as("check " + n).isLessThanOrEqualTo(1);
        }
    }

    /** Design doc 18.8.1: valid cards always come back as cards, ending with the fixed closing sentence. */
    @Test
    void validCardsAlwaysBecomeCardsWithTheFixedClosing() {
        var result = parse(modelReply(answer(validCards())));
        assertThat(result.fallback()).isFalse();
        assertThat(result.cards()).hasSize(9);
        assertThat(result.text()).endsWith(HelpChecklist.CLOSING);
        // The model is no longer asked for a closing sentence at all.
        String schema = JSON.writeValueAsString(HelpChecklist.schema());
        assertThat(schema).doesNotContain("closing");
        assertThat(HelpChecklist.SYSTEM_PROMPT).doesNotContain("closing");
        // Card checks are unchanged: a bad screen key or an unsafe focus still falls back.
        assertFallback(parseWith(cards -> cards.get(0).put("screen", "RUNTIME")));
        assertFallback(parseWith(cards -> cards.get(0).put("focus", "가".repeat(HelpChecklist.MAX_FOCUS_CHARS + 1))));
    }
}
