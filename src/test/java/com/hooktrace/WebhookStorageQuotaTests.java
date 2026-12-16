package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import com.hooktrace.webhook.WebhookEventRetentionCleanup;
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

    @Autowired
    private WebhookEventRetentionCleanup retentionCleanup;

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
    void shouldReleaseQuotaWhenEndpointAndItsEventsAreDeleted() throws Exception {
        Fixture owner = registerAndCreateEndpoint();
        String secondEndpointToken = createAdditionalEndpoint(owner.accessToken());

        capture(owner.publicToken(), "12345");
        capture(secondEndpointToken, "x", status().isInsufficientStorage());

        mockMvc.perform(delete("/api/v1/endpoints/" + owner.endpointId())
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isNoContent());

        capture(secondEndpointToken, "x", status().isAccepted());
    }

    @Test
    void shouldReleaseQuotaWhenRetentionDeletesExpiredEvents() throws Exception {
        Fixture owner = registerAndCreateEndpoint();
        capture(owner.publicToken(), "12345");
        capture(owner.publicToken(), "x", status().isInsufficientStorage());

        jdbcTemplate.update("""
                UPDATE webhook_events
                   SET received_at = TIMESTAMPADD(DAY, -91, UTC_TIMESTAMP(6))
                 WHERE endpoint_id = ?
                """, owner.endpointId());

        assertTrue(retentionCleanup.purgeExpiredEvents() >= 1);
        capture(owner.publicToken(), "x", status().isAccepted());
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


    @Test
    void shouldEnforceThePerUserQuotaAcrossConcurrentRequestsToDifferentEndpoints() throws Exception {
        Fixture owner = registerAndCreateEndpoint();
        String secondToken = createAdditionalEndpoint(owner.accessToken());
        int requestCount = 10;
        ExecutorService executor = Executors.newFixedThreadPool(requestCount);
        CountDownLatch ready = new CountDownLatch(requestCount);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Integer>> results = new ArrayList<>();

        try {
            for (int index = 0; index < requestCount; index++) {
                String token = index % 2 == 0 ? owner.publicToken() : secondToken;
                results.add(executor.submit(() -> {
                    ready.countDown();
                    if (!start.await(5, TimeUnit.SECONDS)) {
                        throw new IllegalStateException("Concurrent quota test did not start.");
                    }
                    return mockMvc.perform(post("/api/v1/ingest/" + token)
                                    .with(request -> {
                                        request.setRemoteAddr("198.51.100.155");
                                        return request;
                                    })
                                    .contentType(MediaType.TEXT_PLAIN)
                                    .content("x".getBytes(StandardCharsets.UTF_8)))
                            .andReturn()
                            .getResponse()
                            .getStatus();
                }));
            }

            assertTrue(ready.await(5, TimeUnit.SECONDS), "All ingestion requests should be ready.");
            start.countDown();

            List<Integer> statuses = new ArrayList<>();
            for (Future<Integer> result : results) {
                statuses.add(result.get(30, TimeUnit.SECONDS));
            }

            assertEquals(2, statuses.stream().filter(status -> status == 202).count(), statuses.toString());
            assertEquals(8, statuses.stream().filter(status -> status == 507).count(), statuses.toString());

            Integer storedEvents = jdbcTemplate.queryForObject("""
                    SELECT COUNT(*)
                      FROM webhook_events event
                      JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                     WHERE endpoint.user_id = (
                         SELECT user_id FROM webhook_endpoints WHERE id = ?
                     )
                    """, Integer.class, owner.endpointId());
            assertEquals(2, storedEvents);
        } finally {
            start.countDown();
            executor.shutdownNow();
        }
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


    private String createAdditionalEndpoint(String accessToken) throws Exception {
        String endpoint = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Second quota endpoint"}
                                """))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        String captureUrl = JsonPath.read(endpoint, "$.captureUrl");
        return captureUrl.substring(captureUrl.lastIndexOf('/') + 1);
    }

    private record Fixture(long endpointId, String accessToken, String publicToken) {
    }
}
