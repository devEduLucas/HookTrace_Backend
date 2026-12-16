package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;

import com.hooktrace.webhook.LegacyWebhookQueryMigration;
import com.hooktrace.webhook.QueryStringEncryptionService;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class LegacyWebhookQueryMigrationTests {

    private static final String MIGRATION_KEY = "encrypted-webhook-query-strings-v1";

    @Autowired private MockMvc mockMvc;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private LegacyWebhookQueryMigration migration;
    @Autowired private QueryStringEncryptionService queryEncryption;

    @Test
    void shouldEncryptLegacyEventQueriesAndMaskPreviouslyPersistedReplayUrls() throws Exception {
        Fixture fixture = createEndpoint();
        String captured = mockMvc.perform(post("/api/v1/ingest/" + fixture.publicToken()))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();
        long eventId = ((Number) JsonPath.read(captured, "$.eventId")).longValue();

        String legacyQuery = "api_key=legacy-query-secret&source=old-provider";
        String legacyDestination = "https://receiver.example/hooks?api_key=legacy-replay-secret&source=old-provider";

        jdbcTemplate.update("""
                UPDATE webhook_events
                   SET raw_query_string = ?, raw_query_ciphertext = NULL
                 WHERE id = ?
                """, legacyQuery, eventId);
        jdbcTemplate.update("""
                INSERT INTO replay_attempts (event_id, destination_url, successful, attempted_at)
                VALUES (?, ?, FALSE, UTC_TIMESTAMP(6))
                """, eventId, legacyDestination);
        long attemptId = jdbcTemplate.queryForObject(
                "SELECT id FROM replay_attempts WHERE event_id = ?", Long.class, eventId);
        jdbcTemplate.update("DELETE FROM hooktrace_data_migrations WHERE migration_key = ?", MIGRATION_KEY);

        String inspectedBeforeBackfill = mockMvc.perform(get("/api/v1/replays/" + attemptId)
                        .header("Authorization", "Bearer " + fixture.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.destinationUrl").value(
                        "https://receiver.example/hooks?api_key=[REDACTED]&source=old-provider"))
                .andReturn().getResponse().getContentAsString();
        assertFalse(inspectedBeforeBackfill.contains("legacy-replay-secret"));

        mockMvc.perform(get("/api/v1/events/" + eventId + "/replays?page=0&size=25")
                        .header("Authorization", "Bearer " + fixture.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].destinationUrl").value(
                        "https://receiver.example/hooks?api_key=[REDACTED]&source=old-provider"));

        ApplicationArguments args = new DefaultApplicationArguments(new String[0]);
        migration.run(args);

        assertNull(jdbcTemplate.queryForObject(
                "SELECT raw_query_string FROM webhook_events WHERE id = ?", String.class, eventId));
        byte[] ciphertext = jdbcTemplate.queryForObject(
                "SELECT raw_query_ciphertext FROM webhook_events WHERE id = ?", byte[].class, eventId);
        assertFalse(new String(ciphertext, java.nio.charset.StandardCharsets.UTF_8)
                .contains("legacy-query-secret"));
        assertEquals(legacyQuery, queryEncryption.decrypt(ciphertext));

        String storedDestination = jdbcTemplate.queryForObject(
                "SELECT destination_url FROM replay_attempts WHERE event_id = ?",
                String.class, eventId);
        assertEquals(
                "https://receiver.example/hooks?api_key=[REDACTED]&source=old-provider",
                storedDestination
        );
        assertFalse(storedDestination.contains("legacy-replay-secret"));
        assertEquals(1, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM hooktrace_data_migrations WHERE migration_key = ?",
                Integer.class, MIGRATION_KEY));
    }

    private Fixture createEndpoint() throws Exception {
        String email = UUID.randomUUID() + "@hooktrace.test";
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Legacy migration test","email":"%s","password":"senha-segura"}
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
                        .content("{\"name\":\"Legacy migration endpoint\"}"))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        String captureUrl = JsonPath.read(endpoint, "$.captureUrl");
        return new Fixture(accessToken, captureUrl.substring(captureUrl.lastIndexOf('/') + 1));
    }

    private record Fixture(String accessToken, String publicToken) {
    }
}
