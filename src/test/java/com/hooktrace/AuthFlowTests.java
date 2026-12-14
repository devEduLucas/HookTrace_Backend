package com.hooktrace;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Locale;
import java.util.UUID;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class AuthFlowTests {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void shouldRegisterLoginAndProtectRoutes() throws Exception {
        String normalizedEmail = UUID.randomUUID() + "@example.com";
        String submittedEmail = normalizedEmail.toUpperCase(Locale.ROOT);

        String register = """
                {"name":"Teste","email":"%s","password":"senha-segura"}
                """.formatted(submittedEmail);

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(register))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.email").value(normalizedEmail))
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.passwordHash").doesNotExist());

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(register))
                .andExpect(status().isConflict());

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"errada"}
                                """.formatted(submittedEmail)))
                .andExpect(status().isUnauthorized());

        String body = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"senha-segura"}
                                """.formatted(submittedEmail)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andReturn()
                .getResponse()
                .getContentAsString();

        String token = JsonPath.read(body, "$.accessToken");

        mockMvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer invalid.token.value"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(normalizedEmail));

        mockMvc.perform(get("/api/v1/nao-existe")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isNotFound());

        // External Webhook senders must not be forced to use a HookTrace JWT.
        mockMvc.perform(post("/api/v1/ingest/qualquer")
                        .header("Authorization", "Bearer token-externo"))
                .andExpect(status().isNotFound());
    }

    @Test
    void shouldRejectPasswordsOutsideBcryptLimits() throws Exception {
        String shortPassword = """
                {"name":"Teste","email":"%s","password":"1234567"}
                """.formatted(UUID.randomUUID() + "@example.com");

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(shortPassword))
                .andExpect(status().isBadRequest());

        String passwordTooLong = "a".repeat(73);
        String longPassword = """
                {"name":"Teste","email":"%s","password":"%s"}
                """.formatted(UUID.randomUUID() + "@example.com", passwordTooLong);

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(longPassword))
                .andExpect(status().isBadRequest());
    }

    @Test
    void shouldRejectOversizedLoginEmailAndRefreshToken() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"senha-segura"}
                                """.formatted("a".repeat(255))))
                .andExpect(status().isBadRequest());

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted("a".repeat(101))))
                .andExpect(status().isBadRequest());
    }
}
