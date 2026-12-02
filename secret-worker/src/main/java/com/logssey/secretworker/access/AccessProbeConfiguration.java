package com.logssey.secretworker.access;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
class AccessProbeConfiguration {
  @Bean
  AnonymousAccessProbe anonymousAccessProbe(
      @Value("${logssey.secret.access-probe.enabled:false}") boolean enabled,
      @Value("${logssey.secret.access-probe.github-base-url:" + AnonymousAccessProbe.GITHUB_API + "}")
          String githubBase,
      @Value("${logssey.secret.access-probe.notion-base-url:" + AnonymousAccessProbe.NOTION_WEB + "}")
          String notionBase) {
    return new AnonymousAccessProbe(enabled, githubBase, notionBase);
  }
}
