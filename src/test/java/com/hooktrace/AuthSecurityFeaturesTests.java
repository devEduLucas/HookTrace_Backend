package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import com.hooktrace.security.TokenDigests;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

@SpringBootTest(properties = {
        "app.security.login.account.max-failures=3",
        "app.security.login.ip.max-failures=5"
})
@AutoConfigureMockMvc
class AuthSecurityFeaturesTests {

    @Autowired private MockMvc mockMvc;
    @Autowired private JdbcTemplate jdbcTemplate;

    @Test
    void shouldBlockRepeatedLoginFailuresByAccountAndReturnRetryAfter() throws Exception {
        String email = uniqueEmail();
        String ip = uniqueIp();

        for (int attempt = 0; attempt < 3; attempt++) {
            mockMvc.perform(post("/api/v1/auth/login")
                            .with(remoteAddress(ip))
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"email":"%s","password":"wrong-password"}
                                    """.formatted(email)))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/api/v1/auth/login")
                        .with(remoteAddress(ip))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"wrong-password"}
                                """.formatted(email)))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    void shouldApplyLoginLimitByIpAcrossDifferentEmails() throws Exception {
        String ip = uniqueIp();

        for (int attempt = 0; attempt < 5; attempt++) {
            mockMvc.perform(post("/api/v1/auth/login")
                            .with(remoteAddress(ip))
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"email":"%s","password":"wrong-password"}
                                    """.formatted(uniqueEmail())))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/api/v1/auth/login")
                        .with(remoteAddress(ip))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"wrong-password"}
                                """.formatted(uniqueEmail())))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    void successfulLoginMustNotResetIpLimit() throws Exception {
        String ip = uniqueIp();
        String validEmail = uniqueEmail();
        register(validEmail, "senha-segura");

        // Failures against different accounts must accumulate in the IP bucket.
        for (int attempt = 0; attempt < 4; attempt++) {
            mockMvc.perform(post("/api/v1/auth/login")
                            .with(remoteAddress(ip))
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"email":"%s","password":"wrong-password"}
                                    """.formatted(uniqueEmail())))
                    .andExpect(status().isUnauthorized());
        }

        // A successful login clears only this account's counter, not the shared IP counter.
        login(validEmail, "senha-segura", ip);

        mockMvc.perform(post("/api/v1/auth/login")
                        .with(remoteAddress(ip))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"wrong-password"}
                                """.formatted(uniqueEmail())))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/v1/auth/login")
                        .with(remoteAddress(ip))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"wrong-password"}
                                """.formatted(uniqueEmail())))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    void shouldRotateRefreshTokensAndRevokeFamilyWhenOldTokenIsReused() throws Exception {
        String email = uniqueEmail();
        register(email, "senha-segura");
        String login = login(email, "senha-segura", uniqueIp());
        String firstRefreshToken = JsonPath.read(login, "$.refreshToken");

        String storedHash = jdbcTemplate.queryForObject(
                "SELECT token_hash FROM refresh_tokens WHERE token_hash = ?",
                String.class, TokenDigests.sha256(firstRefreshToken));
        assertEquals(TokenDigests.sha256(firstRefreshToken), storedHash);
        assertNotEquals(firstRefreshToken, storedHash);

        String rotated = mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(firstRefreshToken)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        String secondRefreshToken = JsonPath.read(rotated, "$.refreshToken");
        assertNotEquals(firstRefreshToken, secondRefreshToken);

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(firstRefreshToken)))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(secondRefreshToken)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldRejectExpiredRefreshToken() throws Exception {
        String email = uniqueEmail();
        register(email, "senha-segura");
        String login = login(email, "senha-segura", uniqueIp());
        String refreshToken = JsonPath.read(login, "$.refreshToken");

        jdbcTemplate.update(
                "UPDATE refresh_tokens SET expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 1 SECOND) WHERE token_hash = ?",
                TokenDigests.sha256(refreshToken));

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(refreshToken)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldRevokeRefreshFamilyOnLogout() throws Exception {
        String email = uniqueEmail();
        register(email, "senha-segura");
        String login = login(email, "senha-segura", uniqueIp());
        String accessToken = JsonPath.read(login, "$.accessToken");
        String refreshToken = JsonPath.read(login, "$.refreshToken");

        mockMvc.perform(post("/api/v1/auth/logout")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(refreshToken)))
                .andExpect(status().isNoContent());

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(refreshToken)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void formerPasswordResetRoutesAreNoLongerMapped() throws Exception {
        String email = uniqueEmail();
        register(email, "senha-segura");
        String loginResponse = login(email, "senha-segura", uniqueIp());
        String accessToken = JsonPath.read(loginResponse, "$.accessToken");

        mockMvc.perform(post("/api/v1/auth/password/forgot")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s"}
                                """.formatted(email)))
                .andExpect(status().isNotFound());

        mockMvc.perform(post("/api/v1/auth/password/reset")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"token":"opaque-token","newPassword":"new-secure-password"}
                                """))
                .andExpect(status().isNotFound());
    }

    private void register(String email, String password) throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Teste","email":"%s","password":"%s"}
                                """.formatted(email, password)))
                .andExpect(status().isCreated());
    }

    private String login(String email, String password, String ip) throws Exception {
        return mockMvc.perform(post("/api/v1/auth/login")
                        .with(remoteAddress(ip))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"%s"}
                                """.formatted(email, password)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
    }

    private static RequestPostProcessor remoteAddress(String ip) {
        return request -> {
            request.setRemoteAddr(ip);
            return request;
        };
    }

    private static String uniqueEmail() {
        return UUID.randomUUID() + "@example.com";
    }

    private static String uniqueIp() {
        return "198.51." + ThreadLocalRandom.current().nextInt(1, 255)
                + "." + ThreadLocalRandom.current().nextInt(1, 255);
    }
}
