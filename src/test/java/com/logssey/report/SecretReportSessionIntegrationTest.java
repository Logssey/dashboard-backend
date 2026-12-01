package com.logssey.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.testcontainers.postgresql.PostgreSQLContainer;

/** Uses a real isolated PostgreSQL database and an authenticated Spring Security session. */
@SpringBootTest(properties = {
        "spring.config.import=",
        "logssey.admin.login-id=admin",
        "logssey.admin.password=admin-pass",
        "logssey.admin.display-name=Security Admin",
        "logssey.secret.bootstrap-security-login-id=",
        "logssey.secret.bootstrap-operations-login-id=",
        "logssey.secret.bootstrap-remediator-login-id=",
        "logssey.secret.bootstrap-remediator-team="
})
class SecretReportSessionIntegrationTest {
    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:18.6");
    static { POSTGRES.start(); }

    @DynamicPropertySource
    static void datasource(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        properties.add("spring.datasource.username", POSTGRES::getUsername);
        properties.add("spring.datasource.password", POSTGRES::getPassword);
    }

    @AfterAll static void stop() { POSTGRES.stop(); }

    @Autowired WebApplicationContext context;
    @Autowired JdbcTemplate jdbc;
    @Autowired ReportRepository repository;

    @Test
    void sessionEnforcesLiveGlobalSecretGrantForListDetailAndPrint() throws Exception {
        MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
        Cookie csrf = mvc.perform(get("/api/v1/auth/me"))
                .andReturn().getResponse().getCookie("XSRF-TOKEN");
        assertThat(csrf).isNotNull();
        var login = mvc.perform(post("/api/v1/auth/login")
                .cookie(csrf).header("X-XSRF-TOKEN", csrf.getValue())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"loginId\":\"admin\",\"password\":\"admin-pass\"}"))
                .andExpect(status().isOk()).andReturn();
        var session = (MockHttpSession) login.getRequest().getSession(false);
        assertThat(session).isNotNull();

        long userId = jdbc.queryForObject("SELECT user_id FROM dashboard_users WHERE login_id='admin'", Long.class);
        long secretId = repository.insert(snapshot(ReportPart.SECRET, "synthetic secret report"), userId);
        long iacId = repository.insert(snapshot(ReportPart.IAC, "synthetic iac report"), userId);

        assertDenied(mvc, session, secretId, iacId);
        jdbc.update("INSERT INTO secret_role_grants(user_id,role,granted_by_user_id,grant_source) VALUES (?,'SECURITY',?,'MANUAL')", userId, userId);
        var visible = mvc.perform(get("/api/v1/reports").session(session)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(visible).contains("synthetic secret report", "synthetic iac report");
        mvc.perform(get("/api/v1/reports/{id}", secretId).session(session)).andExpect(status().isOk());
        var print = mvc.perform(get("/api/v1/reports/{id}/print", secretId).session(session))
                .andExpect(status().isOk()).andReturn().getResponse();
        assertThat(print.getContentAsString(StandardCharsets.UTF_8)).contains("synthetic secret report");
        assertThat(print.getHeader("Cache-Control")).contains("no-store");

        jdbc.update("UPDATE secret_role_grants SET revoked_at=now() WHERE user_id=? AND role='SECURITY'", userId);
        assertDenied(mvc, session, secretId, iacId);
    }

    private static void assertDenied(MockMvc mvc, MockHttpSession session, long secretId, long iacId) throws Exception {
        var list = mvc.perform(get("/api/v1/reports").session(session)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(list).contains("synthetic iac report").doesNotContain("synthetic secret report");
        mvc.perform(get("/api/v1/reports/{id}", secretId).session(session)).andExpect(status().isNotFound());
        mvc.perform(get("/api/v1/reports/{id}/print", secretId).session(session)).andExpect(status().isNotFound());
        mvc.perform(get("/api/v1/reports/{id}", iacId).session(session)).andExpect(status().isOk());
    }

    private static ReportContent snapshot(ReportPart part, String name) {
        var now = OffsetDateTime.now();
        var chapter = new ReportChapter(part, now, "synthetic summary", "items", null,
                List.of(), Map.of(), List.of(), List.of(), List.of(), List.of(), null, null, null);
        return ReportComposer.compose(name, LocalDate.now().minusDays(1), LocalDate.now(), now,
                "Synthetic Admin", chapter, ReportAdvice.notGenerated(ReportAdvice.DISABLED, "TEST", null, null));
    }
}
