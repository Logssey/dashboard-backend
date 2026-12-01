package com.logssey.report;

import static org.assertj.core.api.Assertions.assertThat;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/** 가상 민감 문자열만 사용한다. 소켓을 열거나 외부 API를 호출하지 않는다. */
class ClaudeReportPrivacyTest {
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String CANARY = "EXAMPLE_SECRET_canary_8397";
    private static final String PATH = "/example/private/repository/config.yml";
    private static final String ARN = "arn:aws:iam::111122223333:role/example-role";
    private static final String IP = "192.0.2.42";
    private static final String CVE = "CVE-2099-12345";
    private static final String PKG = "example-package-9.9.9";
    private static final String REQUEST = "운영 조건 " + CANARY + " " + PATH;
    private static final String PRIVATE = CANARY + " " + PATH + " " + ARN + " " + IP + " " + CVE + " " + PKG;

    /** 어떠한 요청도 전송하지 않는 테스트 전용 transport. */
    private static class NoSendClient extends HttpClient {
        int calls;
        @Override public Optional<java.net.CookieHandler> cookieHandler() { return Optional.empty(); }
        @Override public Optional<java.time.Duration> connectTimeout() { return Optional.empty(); }
        @Override public Redirect followRedirects() { return Redirect.NEVER; }
        @Override public Optional<java.net.ProxySelector> proxy() { return Optional.empty(); }
        @Override public javax.net.ssl.SSLContext sslContext() { throw new UnsupportedOperationException(); }
        @Override public javax.net.ssl.SSLParameters sslParameters() { throw new UnsupportedOperationException(); }
        @Override public Optional<java.net.Authenticator> authenticator() { return Optional.empty(); }
        @Override public Version version() { return Version.HTTP_1_1; }
        @Override public Optional<Executor> executor() { return Optional.empty(); }
        @Override public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler) { calls++; throw new AssertionError("unexpected send"); }
        @Override public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, HttpResponse.BodyHandler<T> handler) { calls++; throw new AssertionError("unexpected sendAsync"); }
        @Override public <T> CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, HttpResponse.BodyHandler<T> handler, HttpResponse.PushPromiseHandler<T> push) { calls++; throw new AssertionError("unexpected sendAsync"); }
    }

    /** HTTP 요청의 본문만 메모리에서 수집하고 소켓 없이 오류 응답을 돌려준다. */
    private static final class CaptureClient extends NoSendClient {
        String body;
        @Override public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler) {
            calls++;
            var bytes = new java.io.ByteArrayOutputStream();
            var complete = new CompletableFuture<Void>();
            request.bodyPublisher().orElseThrow().subscribe(new java.util.concurrent.Flow.Subscriber<java.nio.ByteBuffer>() {
                @Override public void onSubscribe(java.util.concurrent.Flow.Subscription s) { s.request(Long.MAX_VALUE); }
                @Override public void onNext(java.nio.ByteBuffer buffer) { byte[] part = new byte[buffer.remaining()]; buffer.get(part); bytes.writeBytes(part); }
                @Override public void onError(Throwable e) { complete.completeExceptionally(e); }
                @Override public void onComplete() { complete.complete(null); }
            });
            complete.join();
            body = bytes.toString(java.nio.charset.StandardCharsets.UTF_8);
            return new HttpResponse<>() {
                @Override public int statusCode() { return 500; }
                @Override public HttpRequest request() { return request; }
                @Override public Optional<HttpResponse<T>> previousResponse() { return Optional.empty(); }
                @Override public java.net.http.HttpHeaders headers() { return java.net.http.HttpHeaders.of(Map.of(), (name, value) -> true); }
                @Override public T body() { return null; }
                @Override public Optional<javax.net.ssl.SSLSession> sslSession() { return Optional.empty(); }
                @Override public java.net.URI uri() { return request.uri(); }
                @Override public Version version() { return Version.HTTP_1_1; }
            };
        }
    }

    private static ClaudeReportAdvisor advisor(HttpClient http) {
        return new ClaudeReportAdvisor(true, "sk-ant-api03-" + java.util.UUID.randomUUID(), "https://api.anthropic.com/v1/messages",
                "claude-opus-5-5", http, 5_000, false);
    }

    private static ReportFinding finding(String severity) {
        return new ReportFinding(PRIVATE, PRIVATE, severity, PRIVATE, PRIVATE, PRIVATE, PRIVATE,
                OffsetDateTime.now(), null, false, PRIVATE, PRIVATE, PRIVATE);
    }

    private static ReportChapter chapter(Map<String, Long> counts) {
        return new ReportChapter(ReportPart.IAC, OffsetDateTime.now(), PRIVATE, PRIVATE, null,
                List.of(new ReportChapter.Item(PRIVATE, PRIVATE)), counts, List.of(finding("HIGH")),
                List.of(new ReportChapter.Remediation(PRIVATE, PRIVATE, PRIVATE, PRIVATE)),
                List.of(new ReportChapter.Link(PRIVATE, PRIVATE)), List.of(PRIVATE), 1L, 1L, PRIVATE);
    }

    private static void containsNoPrivateData(String body) {
        assertThat(body).doesNotContain(CANARY, PATH, ARN, IP, CVE, PKG, REQUEST);
    }

    @Test
    void 리포트_발신_본문은_허용된_파트와_위험도_집계만_포함한다() {
        var advisor = advisor(new NoSendClient());
        String body = advisor.sanitizedReportBody(chapter(Map.of("HIGH", 3L)));
        containsNoPrivateData(body);
        var payload = JSON.readTree(JSON.readTree(body).path("messages").get(0).path("content").asString());
        assertThat(payload.path("mode").asString()).isEqualTo("report");
        assertThat(payload.path("part").asString()).isEqualTo("IAC");
        assertThat(payload.path("severityCounts").path("HIGH").asLong()).isEqualTo(3L);
        assertThat(payload.has("operatorRequest")).isFalse();
        assertThat(payload.has("topFindings")).isFalse();
    }

    @Test
    void 개별_발신_본문도_허용된_파트와_위험도만_포함한다() {
        var advisor = advisor(new NoSendClient());
        String body = advisor.sanitizedFindingBody(ReportPart.VULNERABILITY, finding("CRITICAL"));
        containsNoPrivateData(body);
        var payload = JSON.readTree(JSON.readTree(body).path("messages").get(0).path("content").asString());
        assertThat(payload.path("mode").asString()).isEqualTo("finding");
        assertThat(payload.path("part").asString()).isEqualTo("VULNERABILITY");
        assertThat(payload.path("severity").asString()).isEqualTo("CRITICAL");
        assertThat(payload.has("ruleActions")).isFalse();
    }

    @Test
    void 알_수_없는_위험도는_전체와_개별_모두_발신을_차단한다() {
        var http = new NoSendClient();
        var advisor = advisor(http);
        var report = advisor.advise(chapter(Map.of(CANARY, 1L)), REQUEST);
        var single = advisor.adviseFinding(ReportPart.IAC, finding(CANARY), List.of(), REQUEST);
        assertThat(report.status()).isEqualTo(ReportAdvice.FAILED);
        assertThat(report.reason()).isEqualTo("DATA_SANITIZATION_FAILED");
        assertThat(single.status()).isEqualTo(ReportAdvice.FAILED);
        assertThat(single.reason()).isEqualTo("DATA_SANITIZATION_FAILED");
        assertThat(http.calls).isZero();
    }

    @Test
    void 실제_전송_경로의_본문도_민감정보를_제외한다() {
        var http = new CaptureClient();
        var advisor = advisor(http);
        advisor.advise(chapter(Map.of("HIGH", 3L)), REQUEST);
        assertThat(http.calls).isEqualTo(1);
        containsNoPrivateData(http.body);
        advisor.adviseFinding(ReportPart.IAC, finding("HIGH"), List.of(new ReportChapter.Remediation(PRIVATE, PRIVATE, PRIVATE, PRIVATE)), REQUEST);
        assertThat(http.calls).isEqualTo(2);
        containsNoPrivateData(http.body);
    }
}
