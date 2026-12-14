package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

import com.hooktrace.security.ExpiredDataCleanup;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

@SpringBootTest(properties = {
        "app.security.register.ip.max-requests=3",
        "app.ingest.rate-limit.max-requests=3",
        "app.endpoints.max-per-user=2"
})
@AutoConfigureMockMvc
class HardeningTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private ExpiredDataCleanup cleanup;

    @Test
    void shouldLimitRegistrationsPerIp() throws Exception {
        String ip = uniqueIp();
        for (int i = 0; i < 3; i++) {
            register(email(), ip).andExpect(status().isCreated());
        }
        register(email(), ip).andExpect(status().isTooManyRequests())
                .andExpect(header().exists(HttpHeaders.RETRY_AFTER));
    }

    @Test
    void shouldNotExceedRegistrationLimitWhenRequestsArriveConcurrently() throws Exception {
        String ip = uniqueIp();
        int requestCount = 8;
        ExecutorService executor = Executors.newFixedThreadPool(requestCount);
        CountDownLatch ready = new CountDownLatch(requestCount);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Integer>> results = new ArrayList<>();

        try {
            for (int index = 0; index < requestCount; index++) {
                String submittedEmail = email();
                results.add(executor.submit(() -> {
                    ready.countDown();
                    if (!start.await(5, TimeUnit.SECONDS)) {
                        throw new IllegalStateException("Concurrent registration test did not start.");
                    }
                    return register(submittedEmail, ip).andReturn().getResponse().getStatus();
                }));
            }

            assertTrue(ready.await(5, TimeUnit.SECONDS), "All registration requests should be ready.");
            start.countDown();

            List<Integer> statuses = new ArrayList<>();
            for (Future<Integer> result : results) {
                statuses.add(result.get(20, TimeUnit.SECONDS));
            }

            long created = statuses.stream().filter(status -> status == 201).count();
            assertTrue(created <= 3, "Concurrent requests must not exceed the configured limit: " + statuses);
            assertTrue(statuses.contains(429), "Excess concurrent requests must be rejected: " + statuses);
        } finally {
            start.countDown();
            executor.shutdownNow();
        }
    }

    @Test
    void shouldLimitEndpointsAndRotateCaptureUrl() throws Exception {
        String token = accessToken();
        String first = createEndpoint(token).andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        createEndpoint(token).andExpect(status().isCreated());
        createEndpoint(token).andExpect(status().isConflict());

        long id = ((Number) JsonPath.read(first, "$.id")).longValue();
        mockMvc.perform(post("/api/v1/endpoints/" + id + "/rotate-token")
                        .header("Authorization", "Bearer " + accessToken()))
                .andExpect(status().isNotFound());

        String rotated = mockMvc.perform(post("/api/v1/endpoints/" + id + "/rotate-token")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        mockMvc.perform(post(path(first))).andExpect(status().isNotFound());
        mockMvc.perform(post(path(rotated))).andExpect(status().isAccepted());
    }

    @Test
    void shouldPreserveFormAndMultipartBodiesAndMaskProviderHeaders() throws Exception {
        String token = accessToken();
        String capturePath = path(createEndpoint(token).andReturn().getResponse().getContentAsString());

        byte[] formBody = "a=1&b=two".getBytes(StandardCharsets.UTF_8);
        String formResponse = mockMvc.perform(put(capturePath)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .header("X-Gitlab-Token", "gitlab-secret")
                        .content(formBody))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();
        long formEventId = ((Number) JsonPath.read(formResponse, "$.eventId")).longValue();

        assertArrayEquals(formBody, jdbcTemplate.queryForObject(
                "SELECT payload FROM webhook_events WHERE id = ?", byte[].class, formEventId));
        String storedHeaders = jdbcTemplate.queryForObject(
                "SELECT CAST(headers AS CHAR) FROM webhook_events WHERE id = ?", String.class, formEventId);
        assertTrue(storedHeaders.contains("[ENCRYPTED]"));
        assertTrue(!storedHeaders.contains("gitlab-secret"));

        String boundary = "HookTraceBoundary";
        byte[] multipartBody = ("--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"payload\"; filename=\"sample.txt\"\r\n"
                + "Content-Type: text/plain\r\n\r\n"
                + "multipart-original-body\r\n"
                + "--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8);

        String multipartResponse = mockMvc.perform(post(capturePath)
                        .contentType("multipart/form-data; boundary=" + boundary)
                        .content(multipartBody))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();
        long multipartEventId = ((Number) JsonPath.read(multipartResponse, "$.eventId")).longValue();

        assertArrayEquals(multipartBody, jdbcTemplate.queryForObject(
                "SELECT payload FROM webhook_events WHERE id = ?", byte[].class, multipartEventId));
    }

    @Test
    void shouldDeleteOnlyOwnedEventsAndCascadeReplayAttempts() throws Exception {
        String ownerToken = accessToken();
        String capturePath = path(createEndpoint(ownerToken).andReturn().getResponse().getContentAsString());

        String response = mockMvc.perform(post(capturePath)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"event\":\"delete-me\"}"))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();
        long eventId = ((Number) JsonPath.read(response, "$.eventId")).longValue();

        jdbcTemplate.update("""
                INSERT INTO replay_attempts (event_id, destination_url, successful, attempted_at)
                VALUES (?, 'https://example.test/hook', FALSE, UTC_TIMESTAMP(6))
                """, eventId);

        mockMvc.perform(delete("/api/v1/events/" + eventId)
                        .header("Authorization", "Bearer " + accessToken()))
                .andExpect(status().isNotFound());

        mockMvc.perform(delete("/api/v1/events/" + eventId)
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isNoContent());

        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM webhook_events WHERE id = ?", Integer.class, eventId));
        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM replay_attempts WHERE event_id = ?", Integer.class, eventId));
    }

    @Test
    void shouldLimitIngestionRequestsPerEndpoint() throws Exception {
        String token = accessToken();
        String capturePath = path(createEndpoint(token).andReturn().getResponse().getContentAsString());

        for (int request = 0; request < 3; request++) {
            mockMvc.perform(post(capturePath)).andExpect(status().isAccepted());
        }

        mockMvc.perform(post(capturePath))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists(HttpHeaders.RETRY_AFTER));
    }

    @Test
    void shouldRemoveExpiredAuthenticationDataAndOldRateLimitBuckets() throws Exception {
        String userEmail = email();
        register(userEmail, uniqueIp()).andExpect(status().isCreated());
        Long userId = jdbcTemplate.queryForObject(
                "SELECT id FROM users WHERE email = ?", Long.class, userEmail);

        String expiredRefreshHash = randomHash();
        String expiredResetHash = randomHash();
        String staleBucketHash = randomHash();

        jdbcTemplate.update("""
                INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)
                VALUES (?, ?, ?, TIMESTAMPADD(HOUR, -1, UTC_TIMESTAMP(6)))
                """, userId, expiredRefreshHash, UUID.randomUUID().toString());

        jdbcTemplate.update("""
                INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
                VALUES (?, ?, TIMESTAMPADD(HOUR, -1, UTC_TIMESTAMP(6)))
                """, userId, expiredResetHash);

        jdbcTemplate.update("""
                INSERT INTO auth_rate_limits (
                    bucket_hash, failure_count, window_started_at, blocked_until, updated_at
                )
                VALUES (?, 1, TIMESTAMPADD(DAY, -8, UTC_TIMESTAMP(6)), NULL,
                        TIMESTAMPADD(DAY, -8, UTC_TIMESTAMP(6)))
                """, staleBucketHash);

        cleanup.purge();

        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM refresh_tokens WHERE token_hash = ?",
                Integer.class, expiredRefreshHash));
        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM password_reset_tokens WHERE token_hash = ?",
                Integer.class, expiredResetHash));
        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_rate_limits WHERE bucket_hash = ?",
                Integer.class, staleBucketHash));
    }

    private ResultActions register(String email, String ip) throws Exception {
        return mockMvc.perform(post("/api/v1/auth/register")
                .with(request -> {
                    request.setRemoteAddr(ip);
                    return request;
                })
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"name":"Teste","email":"%s","password":"senha-segura"}
                        """.formatted(email)));
    }

    private String accessToken() throws Exception {
        String email = email();
        register(email, uniqueIp()).andExpect(status().isCreated());
        String response = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(response, "$.accessToken");
    }

    private ResultActions createEndpoint(String token) throws Exception {
        return mockMvc.perform(post("/api/v1/endpoints")
                .header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"Endpoint\"}"));
    }

    private static String path(String endpointJson) {
        String url = JsonPath.read(endpointJson, "$.captureUrl");
        return java.net.URI.create(url).getPath();
    }

    private static String email() {
        return UUID.randomUUID() + "@example.com";
    }

    private static String randomHash() {
        return UUID.randomUUID().toString().replace("-", "")
                + UUID.randomUUID().toString().replace("-", "");
    }

    private static String uniqueIp() {
        return "203." + ThreadLocalRandom.current().nextInt(0, 256)
                + "." + ThreadLocalRandom.current().nextInt(0, 256)
                + "." + ThreadLocalRandom.current().nextInt(1, 255);
    }
}
