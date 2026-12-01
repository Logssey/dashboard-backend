package com.logssey.help;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;

class HelpAnswerFilterTest {

    private static final List<HelpDocument> DOCS = List.of(
            new HelpDocument("a.md", "로그인 가이드", "# 로그인 가이드\n\n## 로그인하기\n아이디로 로그인한다.\n"),
            new HelpDocument("b.md", "시크릿 가이드", "# 시크릿 가이드\n\n## 개요\n소개\n\n## 대응 건 만들기\n버튼을 누른다.\n"));

    static String message(String stopReason, String contentJson) {
        return """
                {"id":"msg_test","type":"message","role":"assistant","model":"claude-sonnet-5-5",
                 "stop_reason":"%s","content":%s,
                 "usage":{"input_tokens":120,"cache_read_input_tokens":3000,"cache_creation_input_tokens":0,"output_tokens":80}}
                """.formatted(stopReason, contentJson);
    }

    static String citedText(String text, int documentIndex, int start) {
        return """
                {"type":"text","text":"%s","citations":[{"type":"char_location","cited_text":"x",
                 "document_index":%d,"document_title":"t","start_char_index":%d,"end_char_index":%d}]}
                """.formatted(text, documentIndex, start, start + 5);
    }

    private static HelpAnswerFilter.Result parse(String json) {
        return HelpAnswerFilter.parse(json.getBytes(StandardCharsets.UTF_8), DOCS);
    }

    @Test
    void keepsCitedAnswerAndResolvesSection() {
        int start = DOCS.get(1).text().indexOf("버튼");
        var result = parse(message("end_turn", "[" + citedText("대응 관리에서 버튼을 누르세요.", 1, start) + "]"));

        assertThat(result.ok()).isTrue();
        assertThat(result.answer()).isEqualTo("대응 관리에서 버튼을 누르세요.");
        assertThat(result.sources()).containsExactly(new HelpAnswerFilter.Source("b.md", "시크릿 가이드", "대응 건 만들기"));
        assertThat(result.usage().cacheRead()).isEqualTo(3000);
    }

    @Test
    void answerWithoutCitationIsNotGrounded() {
        var result = parse(message("end_turn", "[{\"type\":\"text\",\"text\":\"문서에 없는 내용이에요.\"}]"));
        assertThat(result.reasonCode()).isEqualTo("NO_GROUNDED_ANSWER");
        assertThat(result.answer()).isNull();
    }

    @Test
    void rejectsRefusalTruncationUrlsAndKeys() {
        assertThat(parse(message("refusal", "[]")).reasonCode()).isEqualTo("PROVIDER_REFUSED");
        assertThat(parse(message("max_tokens", "[" + citedText("잘린 답", 0, 0) + "]")).reasonCode())
                .isEqualTo("PROVIDER_INVALID_RESPONSE");
        assertThat(parse(message("end_turn", "[" + citedText("https://example.invalid 로 가세요", 0, 0) + "]")).reasonCode())
                .isEqualTo("ANSWER_BLOCKED");
        assertThat(parse(message("end_turn", "[" + citedText("키는 " + HelpTestKeys.githubLike(), 0, 0) + "]")).reasonCode())
                .isEqualTo("ANSWER_BLOCKED");
        assertThat(parse(message("end_turn", "[{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"x\",\"input\":{}}]")).reasonCode())
                .isEqualTo("PROVIDER_INVALID_RESPONSE");
        assertThat(parse("not json").reasonCode()).isEqualTo("PROVIDER_INVALID_RESPONSE");
    }

    @Test
    void dropsAParagraphThatRepeatsAnEarlierOne() {
        String first = "대응 관리 목록에는 만들기 버튼이 없고, 위치 확인 화면에서 결정을 저장하면 만들어집니다. "
                + "가능한 결정 선택에서 노출 확인 및 조치 요청을 고르고 결정 저장을 누르면 대응 건이 새로 만들어집니다.";
        String reworded = "대응 관리 목록에는 만들기 버튼이 없습니다. 위치 확인 화면으로 가서 가능한 결정 선택에서 "
                + "노출 확인 및 조치 요청을 고릅니다. 결정 저장을 누르면 대응 건이 새로 만들어집니다.";
        String other = "권한이 없으면 보안 담당자의 확인이 필요하다는 안내가 보입니다.";
        int start = DOCS.get(1).text().indexOf("버튼");
        var result = parse(message("end_turn", "[" + citedText(first + "\\n\\n" + other + "\\n\\n" + reworded, 1, start) + "]"));

        assertThat(result.ok()).isTrue();
        assertThat(result.answer()).isEqualTo(first + "\n\n" + other);
    }

    @Test
    void removesMarkdownMarksButKeepsWordsAndNumbers() {
        int start = DOCS.get(1).text().indexOf("버튼");
        String raw = "## 순서\\n1. **무엇이 터졌나**: __CVE 검색__ 칸을 봅니다.\\n2. **Logssey 밖**: 접근 로그를 봅니다.";
        var result = parse(message("end_turn", "[" + citedText(raw, 1, start) + "]"));

        assertThat(result.ok()).isTrue();
        assertThat(result.answer()).isEqualTo("순서\n1. 무엇이 터졌나: CVE 검색 칸을 봅니다.\n2. Logssey 밖: 접근 로그를 봅니다.");
    }

    @Test
    void keepsDifferentParagraphs() {
        String answer = "대응 건은 위치 확인 화면에서 결정을 저장하면 만들어집니다.\n\n"
                + "로그인은 아이디와 비밀번호를 넣고 로그인 버튼을 누르면 됩니다.";
        assertThat(HelpAnswerFilter.withoutRepeatedParagraphs(answer)).isEqualTo(answer);
    }

    /** Design doc 18.14: the live answers explained a step and then quoted the guide for the same step. */
    @Test
    void dropsASentenceThatRestatesThePreviousOneInTheSameParagraph() {
        String step2 = "2. \"탐지 결과\"에서 Namespace, 검토 상태(\"미확인\"/\"확인함\"), 규칙으로 거릅니다. "
                + "\"탐지 결과\"는 Namespace, 검토 상태(\"미확인\"/\"확인함\"), 규칙으로 거를 수 있습니다. "
                + "컨테이너 이름이 보이면 Namespace 필터와 함께 찾아보세요.";
        String step4 = "4. 찾은 Finding은 눌러서 \"조사 정보\"에 \"검토 상태\", \"조치 상태\", \"판정\", \"메모\"를 적고 \"조사 내용 저장\"을 누릅니다. "
                + "Finding을 누르고 \"조사 정보\"에서 \"검토 상태\", \"조치 상태\", \"판정\", \"메모\"를 입력한 뒤 \"조사 내용 저장\"을 누릅니다.";
        String answer = "런타임 보안 화면에서 확인할 수 있습니다.\n\n" + step2 + "\n\n" + step4;

        String kept = HelpAnswerFilter.withoutRepeatedParagraphs(answer);
        assertThat(kept).isEqualTo("런타임 보안 화면에서 확인할 수 있습니다.\n\n"
                + "2. \"탐지 결과\"에서 Namespace, 검토 상태(\"미확인\"/\"확인함\"), 규칙으로 거릅니다. "
                + "컨테이너 이름이 보이면 Namespace 필터와 함께 찾아보세요.\n\n"
                + "4. 찾은 Finding은 눌러서 \"조사 정보\"에 \"검토 상태\", \"조치 상태\", \"판정\", \"메모\"를 적고 \"조사 내용 저장\"을 누릅니다.");
    }

    @Test
    void keepsDifferentSentencesLineBreaksAndNumbers() {
        String lines = "1. 사이드바 \"인프라 보안\" > \"런타임 보안\"을 엽니다. 실행 중인 워크로드의 이벤트를 탐지하는 화면입니다.\n"
                + "2. \"Sensor 상태\" 표에서 센서가 연결돼 있는지 봅니다. 센서가 없으면 Logssey로는 확인할 수 없습니다.\n"
                + "3. 버전 2.17.1로 올린 뒤 새 스캔을 요청합니다.";
        assertThat(HelpAnswerFilter.withoutRepeatedSentences(lines)).isEqualTo(lines);
        assertThat(HelpAnswerFilter.withoutRepeatedParagraphs(lines)).isEqualTo(lines);
        // Short sentences that share words are not repeats.
        String short_ = "키를 교체합니다. 키를 삭제합니다.";
        assertThat(HelpAnswerFilter.withoutRepeatedSentences(short_)).isEqualTo(short_);
    }

    @Test
    void systemPromptAsksForEachStepOnce() {
        assertThat(ClaudeHelpProvider.SYSTEM_PROMPT).contains("State each step or fact once");
    }

    @Test
    void ignoresCitationsToUnknownDocuments() {
        var result = parse(message("end_turn", "[" + citedText("답", 9, 0) + "]"));
        assertThat(result.reasonCode()).isEqualTo("NO_GROUNDED_ANSWER");
    }
}
