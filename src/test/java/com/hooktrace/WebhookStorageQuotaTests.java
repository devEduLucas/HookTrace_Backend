package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest(properties = {
        "app.ingest.storage-quota.max-events-per-user=2",
        "app.ingest.storage-quota.max-payload-bytes-per-user=5"
})
@AutoConfigureMockMvc
class WebhookStorageQuotaTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void shouldLimitStoredPayloadBytesPerUserAndReleaseQuotaWhenEventsAreDeleted() throws Exception {
        Fixture owner = registerAndCreateEndpoint();
        String first = capture(owner.publicToken(), "12345");
        long firstEventId = ((Number) JsonPath.read(first, "$.eventId")).longValue();

        capture(owner.publicToken(), "x", status().isInsufficientStorage());

        assertEquals(1, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM webhook_events WHERE endpoint_id = ?",
                Integer.class, owner.endpointId()));

        mockMvc.perform(delete("/api/v1/events/" + firstEventId)
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isNoContent());

        capture(owner.publicToken(), "x", status().isAccepted());
        assertEquals(1, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM webhook_events WHERE endpoint_id = ?",
                Integer.class, owner.endpointId()));
    }

    @Test
    void shouldLimitEventCountPerUserEvenWhenPayloadQuotaRemains() throws Exception {
        Fixture owner = registerAndCreateEndpoint();
        String first = capture(owner.publicToken(), "a", status().isAccepted());
        capture(owner.publicToken(), "b", status().isAccepted());
        capture(owner.publicToken(), "c", status().isInsufficientStorage());

        assertEquals(2, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM webhook_events WHERE endpoint_id = ?",
                Integer.class, owner.endpointId()));
    }

    private String capture(String publicToken, String body) throws Exception {
        return capture(publicToken, body, status().isAccepted());
    }

    private String capture(String publicToken, String body,
                           org.springframework.test.web.servlet.ResultMatcher expected) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/ingest/" + publicToken)
                        .contentType(MediaType.TEXT_PLAIN)
                        .content(body.getBytes(StandardCharsets.UTF_8)))
                .andExpect(expected)
                .andReturn();
        return result.getResponse().getContentAsString();
    }

    private Fixture registerAndCreateEndpoint() throws Exception {
        String email = UUID.randomUUID() + "@hooktrace.test";
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Quota Test","email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isCreated());

        String login = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String accessToken = JsonPath.read(login, "$.accessToken");

        String endpoint = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Quota endpoint\"}"))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        long endpointId = ((Number) JsonPath.read(endpoint, "$.id")).longValue();
        String captureUrl = JsonPath.read(endpoint, "$.captureUrl");
        return new Fixture(
                endpointId,
                accessToken,
                captureUrl.substring(captureUrl.lastIndexOf('/') + 1)
        );
    }

    private record Fixture(long endpointId, String accessToken, String publicToken) {
    }
}
