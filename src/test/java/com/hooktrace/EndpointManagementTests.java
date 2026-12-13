package com.hooktrace;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.time.Instant;
import java.util.UUID;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import com.hooktrace.security.TokenDigests;

@SpringBootTest
@AutoConfigureMockMvc
class EndpointManagementTests {
    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void shouldCreateListUpdateAndDeleteOwnedEndpoint() throws Exception {
        String token = registerAndLogin();
        String body = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Pagamentos","description":"Webhook de pagamentos"}
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value("Pagamentos"))
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.captureUrl").isString())
                .andReturn().getResponse().getContentAsString();
        long id = ((Number) JsonPath.read(body, "$.id")).longValue();
        Instant createdAt = Instant.parse(JsonPath.read(body, "$.createdAt"));
        String captureUrl = JsonPath.read(body, "$.captureUrl");
        String publicToken = captureUrl.substring(captureUrl.lastIndexOf('/') + 1);
        org.junit.jupiter.api.Assertions.assertTrue(publicToken.matches("[A-Za-z0-9_-]{43}"));

        String storedDigest = jdbcTemplate.queryForObject(
                "SELECT LOWER(HEX(public_token_hash)) FROM webhook_endpoints WHERE id = ?",
                String.class,
                id
        );
        assertEquals(TokenDigests.sha256(publicToken), storedDigest.toLowerCase(Locale.ROOT));

        mockMvc.perform(get("/api/v1/endpoints").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk()).andExpect(jsonPath("$[0].id").value(id))
                .andExpect(jsonPath("$[0].captureUrl").doesNotExist());

        mockMvc.perform(put("/api/v1/endpoints/" + id).header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Pagamentos v2","description":"Atualizado","active":false}
                                """))
                .andExpect(status().isOk()).andExpect(jsonPath("$.name").value("Pagamentos v2"))
                .andExpect(jsonPath("$.active").value(false))
                .andExpect(result -> {
                    Instant updatedAt = Instant.parse(JsonPath.read(
                            result.getResponse().getContentAsString(), "$.updatedAt"));
                    assertTrue(updatedAt.isAfter(createdAt), "updatedAt must advance after an update");
                });

        mockMvc.perform(delete("/api/v1/endpoints/" + id).header("Authorization", "Bearer " + token))
                .andExpect(status().isNoContent());
        mockMvc.perform(get("/api/v1/endpoints/" + id).header("Authorization", "Bearer " + token))
                .andExpect(status().isNotFound());
    }

    @Test
    void shouldNotExposeAnotherUsersEndpoint() throws Exception {
        String owner = registerAndLogin();
        String other = registerAndLogin();
        String body = mockMvc.perform(post("/api/v1/endpoints").header("Authorization", "Bearer " + owner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Privado","description":null}
                                """))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        long id = ((Number) JsonPath.read(body, "$.id")).longValue();

        mockMvc.perform(get("/api/v1/endpoints/" + id).header("Authorization", "Bearer " + other))
                .andExpect(status().isNotFound());
        mockMvc.perform(put("/api/v1/endpoints/" + id).header("Authorization", "Bearer " + other)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Invasão","description":null,"active":false}
                                """))
                .andExpect(status().isNotFound());
        mockMvc.perform(delete("/api/v1/endpoints/" + id).header("Authorization", "Bearer " + other))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/endpoints").header("Authorization", "Bearer " + other))
                .andExpect(status().isOk()).andExpect(jsonPath("$").isEmpty());
    }

    @Test
    void shouldRequireAuthenticationAndValidateInput() throws Exception {
        mockMvc.perform(get("/api/v1/endpoints")).andExpect(status().isUnauthorized());
        String token = registerAndLogin();
        mockMvc.perform(post("/api/v1/endpoints").header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":" ","description":"x"}
                                """))
                .andExpect(status().isBadRequest());
    }

    private String registerAndLogin() throws Exception {
        String email = UUID.randomUUID() + "@hooktrace.test";
        mockMvc.perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Endpoint Test","email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isCreated());
        String body = mockMvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.accessToken");
    }
}
