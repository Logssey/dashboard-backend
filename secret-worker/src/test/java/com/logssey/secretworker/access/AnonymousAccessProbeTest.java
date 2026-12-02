package com.logssey.secretworker.access;

import static org.assertj.core.api.Assertions.assertThat;

import com.logssey.secretworker.access.AnonymousAccessProbe.Result;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class AnonymousAccessProbeTest {
  private static final String PAGE = "416cd4de-4c31-80ca-b312-e8e097bbd329";

  private HttpServer server;
  private final List<String> authorizationHeaders = new CopyOnWriteArrayList<>();
  private volatile int status;
  private volatile String body;

  @BeforeEach
  void start() throws Exception {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext(
        "/",
        exchange -> {
          authorizationHeaders.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
          authorizationHeaders.add(String.valueOf(exchange.getRequestHeaders().getFirst("Cookie")));
          byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
          if (bytes.length > 0) exchange.getResponseBody().write(bytes);
          exchange.close();
        });
    server.start();
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  private AnonymousAccessProbe probe() {
    String base = "http://127.0.0.1:" + server.getAddress().getPort();
    return new AnonymousAccessProbe(true, base, base);
  }

  private void respond(int status, String body) {
    this.status = status;
    this.body = body;
  }

  @Test
  void githubPublicRepositoryIsPublic() {
    respond(200, "{\"private\":false,\"name\":\"repo\"}");
    assertThat(probe().githubRepository("owner", "repo")).isEqualTo(Result.PUBLIC);
  }

  @Test
  void githubNotFoundForAnonymousCallerIsNotPublic() {
    respond(404, "{\"message\":\"Not Found\"}");
    assertThat(probe().githubRepository("owner", "repo")).isEqualTo(Result.NOT_PUBLIC);
  }

  @Test
  void githubRateLimitIsUndecided() {
    respond(403, "{\"message\":\"API rate limit exceeded\"}");
    assertThat(probe().githubRepository("owner", "repo")).isEqualTo(Result.UNKNOWN);
  }

  @Test
  void redirectsAreNotFollowed() {
    respond(301, "");
    assertThat(probe().githubRepository("owner", "repo")).isEqualTo(Result.UNKNOWN);
  }

  @Test
  void notionReaderRoleIsPublic() {
    respond(
        200,
        "{\"recordMap\":{\"block\":{\""
            + PAGE
            + "\":{\"value\":{\"role\":\"reader\",\"value\":{\"id\":\""
            + PAGE
            + "\"}}}}}}");
    assertThat(probe().notionPage(PAGE)).isEqualTo(Result.PUBLIC);
  }

  @Test
  void notionNoneRoleIsNotPublic() {
    respond(200, "{\"recordMap\":{\"block\":{\"" + PAGE + "\":{\"value\":{\"role\":\"none\"}}}}}");
    assertThat(probe().notionPage(PAGE)).isEqualTo(Result.NOT_PUBLIC);
  }

  @Test
  void notionUnexpectedAnswerIsUndecided() {
    respond(200, "{\"recordMap\":{}}");
    assertThat(probe().notionPage(PAGE)).isEqualTo(Result.UNKNOWN);
    respond(500, "oops");
    assertThat(probe().notionPage(PAGE)).isEqualTo(Result.UNKNOWN);
  }

  @Test
  void neverSendsCredentialsOrCookies() {
    respond(404, "");
    probe().githubRepository("owner", "repo");
    respond(200, "{}");
    probe().notionPage(PAGE);
    assertThat(authorizationHeaders).isNotEmpty().containsOnly("null");
  }

  @Test
  void disabledProbeMakesNoRequest() {
    var disabled = new AnonymousAccessProbe(false, "http://127.0.0.1:1", "http://127.0.0.1:1");
    assertThat(disabled.githubRepository("owner", "repo")).isEqualTo(Result.DISABLED);
    assertThat(disabled.notionPage(PAGE)).isEqualTo(Result.DISABLED);
  }

  @Test
  void rangePrefersPublicAndKeepsFallbackWhenUndecided() {
    assertThat(AnonymousAccessProbe.range(Result.PUBLIC, false, "BOUNDED")).isEqualTo("BROAD");
    assertThat(AnonymousAccessProbe.range(Result.NOT_PUBLIC, true, "BOUNDED")).isEqualTo("BROAD");
    assertThat(AnonymousAccessProbe.range(Result.NOT_PUBLIC, false, null)).isEqualTo("BOUNDED");
    assertThat(AnonymousAccessProbe.range(Result.UNKNOWN, false, "BOUNDED")).isEqualTo("BOUNDED");
    assertThat(AnonymousAccessProbe.range(Result.UNKNOWN, false, null)).isNull();
  }
}
