package com.logssey.help;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * Design doc 18.15: the guides and checklist cards use the menu names of the current screens. The frontend renamed its
 * navigation (보안 점검 group, 이미지 보안, 조치 관리, 발견된 키, 검사 …), so the old names must not come back.
 */
class HelpGuideNamesTest {

    /** Old menu and screen names that no longer exist in the frontend. */
    private static final List<String> OLD_NAMES = List.of(
            "인프라 보안", "취약점 관리", "키·노출 위치", "대응 관리", "Finding 목록", "Finding 상세", "스캔 이력",
            "연결 관리\" >", "신원·권한", "State 속 실제 시크릿", "실제 드리프트", "State·드리프트", "새 스캔",
            "스캔 요청", "스캔 없음 · 불일치", "사람 확인 필요", "도달 가능", "레포 커밋");

    @Test
    void guidesUseTheCurrentMenuNames() {
        for (HelpDocument doc : new HelpDocumentLibrary().documents()) {
            assertThat(doc.text()).as(doc.file()).doesNotContain(OLD_NAMES);
        }
    }

    @Test
    void checklistCardsPointToTheCurrentMenus() {
        assertThat(String.join("\n", HelpChecklist.SCREEN_LABELS.values())).doesNotContain(OLD_NAMES);
        assertThat(HelpChecklist.SCREEN_LABELS).containsEntry("VULN_FINDINGS", "이미지 보안 > 취약점 목록")
                .containsEntry("SECRET_FINDINGS", "시크릿 보안 > 발견된 키")
                .containsEntry("SECRET_CASES", "시크릿 보안 > 조치 관리")
                .containsEntry("RUNTIME", "보안 점검 > 런타임 보안");
    }

    /**
     * The signal names reach the model, which repeats them in answers and cards (a live card said "스캔하지 않은 …").
     * The screens now say 검사 and 코드 밖 설정 변경, so the signal names do too.
     */
    @Test
    void signalNamesUseTheScreenWords() {
        String names = String.join("\n", HelpSignals.LABELS.values());
        assertThat(names).doesNotContain(OLD_NAMES).doesNotContain("스캔", "드리프트");
        assertThat(HelpSignals.LABELS).containsEntry("unscanned", "검사하지 않은 실행 중 워크로드")
                .containsEntry("drifts", "코드 밖 설정 변경(코드와 다르게 바뀐 설정)");
    }

    @Test
    void startGuideListsTheCurrentSidebar() {
        String start = new HelpDocumentLibrary().documents().stream().filter(doc -> doc.file().equals("01-start.md"))
                .findFirst().orElseThrow().text();
        assertThat(start).contains("\"보안 점검\"", "\"시크릿 보안\"", "\"IaC 보안\"", "\"이미지 보안\"", "\"코드 보안\"",
                "\"런타임 보안\"", "\"컴플라이언스\"", "\"조치 관리\"", "\"리포트\"");
    }
}
