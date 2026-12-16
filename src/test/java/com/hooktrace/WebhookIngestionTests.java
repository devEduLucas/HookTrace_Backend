package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.hooktrace.webhook.SensitiveHeaderEncryptionService;
import com.hooktrace.webhook.QueryStringEncryptionService;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = "app.ingest.max-body-bytes=64")
@AutoConfigureMockMvc
class WebhookIngestionTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private SensitiveHeaderEncryptionService headerEncryption;

    @Autowired
    private QueryStringEncryptionService queryEncryption;

    @Test
    void shouldCaptureRawRequestAndEncryptSensitiveHeaders() throws Exception {
        CaptureEndpoint endpoint = createEndpoint();
        byte[] payload = "{\"payment\":\"approved\"}".getBytes(StandardCharsets.UTF_8);

        String response = mockMvc.perform(post("/api/v1/ingest/" + endpoint.publicToken())
                        .with(request -> {
                            request.setQueryString("reference=one%2Ftwo&api_key=private-query-secret&tag=a&tag=b");
                            return request;
                        })
                        .header("Authorization", "Bearer incoming-secret")
                        .header("Cookie", "session=private-cookie")
                        .header("X-Api-Key", "private-api-key")
                        .header("X-Request-Id", "request-123")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.eventId").isNumber())
                .andExpect(jsonPath("$.contentLength").value(payload.length))
                .andReturn().getResponse().getContentAsString();

        long eventId = ((Number) JsonPath.read(response, "$.eventId")).longValue();
        String legacyRawQuery = jdbcTemplate.queryForObject(
                "SELECT raw_query_string FROM webhook_events WHERE id = ?", String.class, eventId);
        assertNull(legacyRawQuery);
        byte[] encryptedQuery = jdbcTemplate.queryForObject(
                "SELECT raw_query_ciphertext FROM webhook_events WHERE id = ?", byte[].class, eventId);
        assertFalse(new String(encryptedQuery, StandardCharsets.UTF_8).contains("private-query-secret"));
        assertEquals("reference=one%2Ftwo&api_key=private-query-secret&tag=a&tag=b",
                queryEncryption.decrypt(encryptedQuery));

        String eventDetails = mockMvc.perform(get("/api/v1/events/" + eventId)
                        .header("Authorization", "Bearer " + endpoint.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.rawQueryString").value(
                        "reference=one%2Ftwo&api_key=[REDACTED]&tag=a&tag=b"))
                .andReturn().getResponse().getContentAsString();
        assertFalse(eventDetails.contains("private-query-secret"));

        byte[] storedPayload = jdbcTemplate.queryForObject(
                "SELECT payload FROM webhook_events WHERE id = ?", byte[].class, eventId);
        assertArrayEquals(payload, storedPayload);

        String storedHeaders = jdbcTemplate.queryForObject(
                "SELECT CAST(headers AS CHAR) FROM webhook_events WHERE id = ?", String.class, eventId);
        assertTrue(storedHeaders.contains("[ENCRYPTED]"));
        assertTrue(storedHeaders.contains("request-123"));
        assertFalse(storedHeaders.contains("incoming-secret"));
        assertFalse(storedHeaders.contains("private-cookie"));
        assertFalse(storedHeaders.contains("private-api-key"));

        byte[] encryptedHeaders = jdbcTemplate.queryForObject(
                "SELECT sensitive_headers_ciphertext FROM webhook_events WHERE id = ?", byte[].class, eventId);
        String cipherAsText = new String(encryptedHeaders, StandardCharsets.UTF_8);
        assertFalse(cipherAsText.contains("incoming-secret"));

        Map<String, List<String>> decrypted = headerEncryption.decrypt(encryptedHeaders);
        assertEquals(List.of("Bearer incoming-secret"), decrypted.get("Authorization"));
        assertEquals(List.of("session=private-cookie"), decrypted.get("Cookie"));
        assertEquals(List.of("private-api-key"), decrypted.get("X-Api-Key"));
    }

    @Test
    void shouldAcceptWebhookWithoutAuthenticationAndSupportDifferentMethods() throws Exception {
        CaptureEndpoint endpoint = createEndpoint();

        String response = mockMvc.perform(get("/api/v1/ingest/" + endpoint.publicToken() + "?health=check"))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();

        long eventId = ((Number) JsonPath.read(response, "$.eventId")).longValue();
        assertEquals("GET", jdbcTemplate.queryForObject(
                "SELECT http_method FROM webhook_events WHERE id = ?", String.class, eventId));
    }

    @Test
    void shouldRejectUnknownAndInactiveCaptureTokens() throws Exception {
        mockMvc.perform(post("/api/v1/ingest/" + "A".repeat(43)))
                .andExpect(status().isNotFound());

        CaptureEndpoint endpoint = createEndpoint();
        mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put(
                        "/api/v1/endpoints/" + endpoint.id())
                        .header("Authorization", "Bearer " + endpoint.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Disabled\",\"description\":null,\"active\":false}"))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/v1/ingest/" + endpoint.publicToken()))
                .andExpect(status().isNotFound());
    }

    @Test
    void shouldRejectPayloadAboveConfiguredLimitWithoutPersistingAnEvent() throws Exception {
        CaptureEndpoint endpoint = createEndpoint();
        Integer before = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM webhook_events WHERE endpoint_id = ?", Integer.class, endpoint.id());

        mockMvc.perform(post("/api/v1/ingest/" + endpoint.publicToken())
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("x".repeat(65)))
                .andExpect(status().isPayloadTooLarge());

        Integer after = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM webhook_events WHERE endpoint_id = ?", Integer.class, endpoint.id());
        assertEquals(before, after);
    }

    @Test
    void shouldListAndInspectOnlyEventsOwnedByTheAuthenticatedUser() throws Exception {
        CaptureEndpoint owner = createEndpoint();
        byte[] payload = "{\"event\":\"created\"}".getBytes(StandardCharsets.UTF_8);
        String captured = mockMvc.perform(post("/api/v1/ingest/" + owner.publicToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();
        long eventId = ((Number) JsonPath.read(captured, "$.eventId")).longValue();

        mockMvc.perform(get("/api/v1/endpoints/" + owner.id() + "/events?page=0&size=1")
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].id").value(eventId));

        mockMvc.perform(get("/api/v1/events/" + eventId)
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.payloadBase64").value(Base64.getEncoder().encodeToString(payload)));

        CaptureEndpoint other = createEndpoint();
        mockMvc.perform(get("/api/v1/endpoints/" + owner.id() + "/events")
                        .header("Authorization", "Bearer " + other.accessToken()))
                .andExpect(status().isNotFound());

        mockMvc.perform(get("/api/v1/events/" + eventId)
                        .header("Authorization", "Bearer " + other.accessToken()))
                .andExpect(status().isNotFound());
    }

    @Test
    void shouldValidatePaginationLimits() throws Exception {
        CaptureEndpoint endpoint = createEndpoint();
        mockMvc.perform(get("/api/v1/endpoints/" + endpoint.id() + "/events?size=101")
                        .header("Authorization", "Bearer " + endpoint.accessToken()))
                .andExpect(status().isBadRequest());
    }

    private CaptureEndpoint createEndpoint() throws Exception {
        String email = UUID.randomUUID() + "@hooktrace.test";
        String registration = """
                {"name":"Webhook test","email":"%s","password":"senha-segura"}
                """.formatted(email);
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registration))
                .andExpect(status().isCreated());

        String login = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String accessToken = JsonPath.read(login, "$.accessToken");

        String created = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Test endpoint\",\"description\":null}"))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        long id = ((Number) JsonPath.read(created, "$.id")).longValue();
        String captureUrl = JsonPath.read(created, "$.captureUrl");
        String publicToken = captureUrl.substring(captureUrl.lastIndexOf('/') + 1);
        return new CaptureEndpoint(id, accessToken, publicToken);
    }

    private record CaptureEndpoint(long id, String accessToken, String publicToken) {
    }
}
