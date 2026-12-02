package com.logssey.secretworker.access;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Opens a discovered location from outside, the way an anonymous internet user would.
 *
 * <p>No credential, cookie or token is ever sent, redirects are not followed and the discovered
 * secret is never used. Only the reachability of the location is classified; response bodies are
 * read up to a small limit, inspected for the access role and discarded (never logged or stored).
 */
public class AnonymousAccessProbe {

  /** What an anonymous outsider could do with the location. */
  public enum Result {
    /** Anyone on the internet can read the location. */
    PUBLIC,
    /** An anonymous request was refused: the location is not public. */
    NOT_PUBLIC,
    /** The probe could not decide (rate limit, outage, unexpected response). */
    UNKNOWN,
    /** Probing is turned off. Callers keep their previous behavior. */
    DISABLED
  }

  public static final String GITHUB_API = "https://api.github.com";
  public static final String NOTION_WEB = "https://www.notion.so";
  static final String USER_AGENT = "Logssey-Access-Probe";
  private static final int MAX_BODY_BYTES = 262_144;
  private static final Set<String> NOTION_READ_ROLES =
      Set.of("reader", "comment_only", "read_and_write", "editor");
  private static final Logger log = LoggerFactory.getLogger(AnonymousAccessProbe.class);

  private final boolean enabled;
  private final String githubBase;
  private final String notionBase;
  private final HttpClient http;
  private final JsonMapper json = new JsonMapper();

  public AnonymousAccessProbe(boolean enabled, String githubBase, String notionBase) {
    this.enabled = enabled;
    this.githubBase = trim(Objects.requireNonNull(githubBase));
    this.notionBase = trim(Objects.requireNonNull(notionBase));
    this.http =
        HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(5))
            .build();
  }

  public static AnonymousAccessProbe disabled() {
    return new AnonymousAccessProbe(false, GITHUB_API, NOTION_WEB);
  }

  public boolean enabled() {
    return enabled;
  }

  /** 200 with {@code private:false} means public; 404 to an anonymous caller means not public. */
  public Result githubRepository(String owner, String repository) {
    if (!enabled) return Result.DISABLED;
    var request =
        HttpRequest.newBuilder(URI.create(githubBase + "/repos/" + owner + "/" + repository))
            .timeout(Duration.ofSeconds(8))
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", USER_AGENT)
            .GET()
            .build();
    Result result;
    try {
      var response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
      int status = response.statusCode();
      String body = read(response.body());
      if (status == 404) result = Result.NOT_PUBLIC;
      else if (status == 200) result = classifyGitHub(json.readTree(body));
      else result = Result.UNKNOWN;
      log.info("Anonymous access probe finished. provider=GITHUB, status={}, result={}", status, result);
    } catch (IOException | RuntimeException e) {
      result = Result.UNKNOWN;
      log.info("Anonymous access probe failed. provider=GITHUB, reason={}", e.getClass().getSimpleName());
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      result = Result.UNKNOWN;
    }
    return result;
  }

  /**
   * Asks Notion, without any session, for the page record. Notion answers {@code role:none} when an
   * anonymous visitor cannot read the page, and a read role when the page (or a published parent)
   * is open to the web.
   */
  public Result notionPage(String canonicalPageId) {
    if (!enabled) return Result.DISABLED;
    if (canonicalPageId == null
        || !canonicalPageId.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"))
      return Result.UNKNOWN;
    String payload =
        "{\"requests\":[{\"pointer\":{\"table\":\"block\",\"id\":\""
            + canonicalPageId
            + "\"},\"version\":-1}]}";
    var request =
        HttpRequest.newBuilder(URI.create(notionBase + "/api/v3/syncRecordValuesMain"))
            .timeout(Duration.ofSeconds(8))
            .header("Content-Type", "application/json")
            .header("User-Agent", USER_AGENT)
            .POST(HttpRequest.BodyPublishers.ofString(payload))
            .build();
    Result result;
    try {
      var response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
      int status = response.statusCode();
      String body = read(response.body());
      result = status == 200 ? classifyNotion(json.readTree(body), canonicalPageId) : Result.UNKNOWN;
      log.info("Anonymous access probe finished. provider=NOTION, status={}, result={}", status, result);
    } catch (IOException | RuntimeException e) {
      result = Result.UNKNOWN;
      log.info("Anonymous access probe failed. provider=NOTION, reason={}", e.getClass().getSimpleName());
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      result = Result.UNKNOWN;
    }
    return result;
  }

  static Result classifyGitHub(JsonNode root) {
    JsonNode privateNode = root.path("private");
    if (!privateNode.isBoolean()) return Result.UNKNOWN;
    return privateNode.asBoolean() ? Result.NOT_PUBLIC : Result.PUBLIC;
  }

  static Result classifyNotion(JsonNode root, String pageId) {
    JsonNode value = root.path("recordMap").path("block").path(pageId).path("value");
    if (!value.isObject()) return Result.UNKNOWN;
    String role = value.path("role").asText("");
    if ("none".equals(role)) return Result.NOT_PUBLIC;
    if (NOTION_READ_ROLES.contains(role)
        && pageId.equals(value.path("value").path("id").asText("")))
      return Result.PUBLIC;
    return Result.UNKNOWN;
  }

  /**
   * Exposure range from what was actually observed. Public wins over any other signal; a refused
   * anonymous request proves the location is not open to the internet.
   */
  public static String range(Result probe, boolean providerSaysPublic, String fallback) {
    if (probe == Result.PUBLIC || providerSaysPublic) return "BROAD";
    if (probe == Result.NOT_PUBLIC) return "BOUNDED";
    return fallback;
  }

  private static String read(InputStream in) throws IOException {
    try (in) {
      return new String(in.readNBytes(MAX_BODY_BYTES), StandardCharsets.UTF_8);
    }
  }

  private static String trim(String base) {
    return base.endsWith("/") ? base.substring(0, base.length() - 1) : base;
  }
}
