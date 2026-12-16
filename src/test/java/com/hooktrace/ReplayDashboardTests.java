package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import com.hooktrace.webhook.WebhookEventRetentionCleanup;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest(properties = {
        "app.replay.allow-http=true",
        "app.replay.allow-private-addresses=true"
})
@AutoConfigureMockMvc
class ReplayDashboardTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private WebhookEventRetentionCleanup retentionCleanup;

    @Autowired
    private MeterRegistry meterRegistry;

    @Test
    void shouldReplayCapturedRequestAndExposeHistoryAndDashboard() throws Exception {
        String accessToken = registerAndLogin();
        EndpointFixture endpoint = createEndpoint(accessToken);

        try (ReplayReceiver receiver = ReplayReceiver.start()) {
            mockMvc.perform(put("/api/v1/endpoints/" + endpoint.id() + "/destination")
                            .header("Authorization", "Bearer " + accessToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"destinationUrl":"http://127.0.0.1:%d/receive"}
                                    """.formatted(receiver.port())))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.destinationUrl").value("http://127.0.0.1:" + receiver.port() + "/receive"));

            byte[] payload = "{\"event\":\"order.created\"}".getBytes(StandardCharsets.UTF_8);
            String captured = mockMvc.perform(post("/api/v1/ingest/" + endpoint.publicToken())
                            .with(request -> {
                                request.setQueryString("source=checkout&api_key=top-secret-query-value&ref=a%2Fb");
                                return request;
                            })
                            .header("X-Webhook-Signature", "signature-secret")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(payload))
                    .andExpect(status().isAccepted())
                    .andReturn().getResponse().getContentAsString();
            long eventId = ((Number) JsonPath.read(captured, "$.eventId")).longValue();

            String replayJson = mockMvc.perform(post("/api/v1/events/" + eventId + "/replay")
                            .header("Authorization", "Bearer " + accessToken))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.eventId").value(eventId))
                    .andExpect(jsonPath("$.responseStatus").value(201))
                    .andExpect(jsonPath("$.successful").value(true))
                    .andExpect(jsonPath("$.responseBodyBase64").value("cmVwbGF5ZWQh"))
                    .andExpect(jsonPath("$.responseBodyTruncated").value(false))
                    .andExpect(jsonPath("$.destinationUrl").value(
                            "http://127.0.0.1:" + receiver.port()
                                    + "/receive?source=checkout&api_key=[REDACTED]&ref=a%2Fb"))
                    .andReturn().getResponse().getContentAsString();

            long attemptId = ((Number) JsonPath.read(replayJson, "$.id")).longValue();
            String receivedRequest = receiver.receivedRequest().get(5, TimeUnit.SECONDS);
            assertTrue(receivedRequest.startsWith(
                    "POST /receive?source=checkout&api_key=top-secret-query-value&ref=a%2Fb "));
            assertTrue(receivedRequest.toLowerCase().contains("x-webhook-signature: signature-secret"));
            assertTrue(receivedRequest.endsWith(new String(payload, StandardCharsets.UTF_8)));

            mockMvc.perform(get("/api/v1/events/" + eventId)
                            .header("Authorization", "Bearer " + accessToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.rawQueryString").value(
                            "source=checkout&api_key=[REDACTED]&ref=a%2Fb"));

            mockMvc.perform(get("/api/v1/events/" + eventId + "/replays?page=0&size=25")
                            .header("Authorization", "Bearer " + accessToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements").value(1))
                    .andExpect(jsonPath("$.content[0].id").value(attemptId))
                    .andExpect(jsonPath("$.content[0].responseBodyLength").value(9))
                    .andExpect(jsonPath("$.content[0].responseBodyTruncated").value(false));

            mockMvc.perform(get("/api/v1/replays/" + attemptId)
                            .header("Authorization", "Bearer " + accessToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.responseStatus").value(201))
                    .andExpect(jsonPath("$['responseHeaders']['x-reply'][0]").value("ok"));

            mockMvc.perform(get("/api/v1/endpoints/" + endpoint.id() + "/events")
                            .header("Authorization", "Bearer " + accessToken)
                            .param("httpMethod", "POST")
                            .param("from", java.time.Instant.now().minus(java.time.Duration.ofDays(30)).toString())
                            .param("to", java.time.Instant.now().plusSeconds(60).toString()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements").value(1));

            mockMvc.perform(get("/api/v1/dashboard").header("Authorization", "Bearer " + accessToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totals.endpoints").isNumber())
                    .andExpect(jsonPath("$.totals.events").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)))
                    .andExpect(jsonPath("$.totals.replayAttempts").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)))
                    .andExpect(jsonPath("$.eventsByDay").isArray())
                    .andExpect(jsonPath("$.recentEvents[0].id").value(eventId))
                    .andExpect(jsonPath("$.recentReplays[0].id").value(attemptId));
        }
    }


    @Test
    void shouldPersistReplayHistoryForAQueryStringLongerThanTheLegacyDestinationColumn() throws Exception {
        String accessToken = registerAndLogin();
        EndpointFixture endpoint = createEndpoint(accessToken);
        String rawQuery = "reference=" + "x".repeat(2500);

        try (ReplayReceiver receiver = ReplayReceiver.start()) {
            mockMvc.perform(put("/api/v1/endpoints/" + endpoint.id() + "/destination")
                            .header("Authorization", "Bearer " + accessToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"destinationUrl":"http://127.0.0.1:%d/receive"}
                                    """.formatted(receiver.port())))
                    .andExpect(status().isOk());

            String captured = mockMvc.perform(post("/api/v1/ingest/" + endpoint.publicToken())
                            .with(request -> {
                                request.setQueryString(rawQuery);
                                return request;
                            })
                            .contentType(MediaType.TEXT_PLAIN)
                            .content("long-query-replay"))
                    .andExpect(status().isAccepted())
                    .andReturn().getResponse().getContentAsString();
            long eventId = ((Number) JsonPath.read(captured, "$.eventId")).longValue();

            String replay = mockMvc.perform(post("/api/v1/events/" + eventId + "/replay")
                            .header("Authorization", "Bearer " + accessToken))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.successful").value(true))
                    .andReturn().getResponse().getContentAsString();

            String destinationUrl = JsonPath.read(replay, "$.destinationUrl");
            String expectedUrl = "http://127.0.0.1:" + receiver.port() + "/receive?" + rawQuery;
            assertEquals(expectedUrl, destinationUrl);
            assertTrue(destinationUrl.length() > 2048);
            assertTrue(receiver.receivedRequest().get(5, TimeUnit.SECONDS)
                    .startsWith("POST /receive?" + rawQuery + " "));

            mockMvc.perform(get("/api/v1/events/" + eventId + "/replays?page=0&size=25")
                            .header("Authorization", "Bearer " + accessToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalElements").value(1))
                    .andExpect(jsonPath("$.content[0].destinationUrl").value(expectedUrl));
        }
    }

    @Test
    void shouldRejectLocalhostReplayDestinations() throws Exception {
        String accessToken = registerAndLogin();
        EndpointFixture endpoint = createEndpoint(accessToken);

        mockMvc.perform(put("/api/v1/endpoints/" + endpoint.id() + "/destination")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"destinationUrl":"http://localhost:8080/internal"}
                                """))
                .andExpect(status().isBadRequest());
    }

    @Test
    void shouldPurgeExpiredEventsAndTheirReplayAttempts() throws Exception {
        String accessToken = registerAndLogin();
        EndpointFixture endpoint = createEndpoint(accessToken);
        String captured = mockMvc.perform(post("/api/v1/ingest/" + endpoint.publicToken()))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();
        long eventId = ((Number) JsonPath.read(captured, "$.eventId")).longValue();

        jdbcTemplate.update("""
                UPDATE webhook_events
                   SET received_at = TIMESTAMPADD(DAY, -120, UTC_TIMESTAMP(6))
                 WHERE id = ?
                """, eventId);
        jdbcTemplate.update("""
                INSERT INTO replay_attempts (event_id, destination_url, successful, attempted_at)
                VALUES (?, 'https://receiver.example/hook', FALSE,
                        TIMESTAMPADD(DAY, -120, UTC_TIMESTAMP(6)))
                """, eventId);

        assertTrue(retentionCleanup.purgeExpiredEvents() >= 1);
        assertEquals(0L, retentionCleanup.pendingExpiredEvents());
        assertEquals(0.0, meterRegistry.get("hooktrace.retention.expired.events.pending").gauge().value());
        assertTrue(meterRegistry.get("hooktrace.retention.expired.events.deleted").counter().count() >= 1);
        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM webhook_events WHERE id = ?", Integer.class, eventId));
        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM replay_attempts WHERE event_id = ?", Integer.class, eventId));
    }

    private String registerAndLogin() throws Exception {
        String email = UUID.randomUUID() + "@hooktrace.test";
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Replay Test","email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isCreated());

        String response = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(response, "$.accessToken");
    }

    private EndpointFixture createEndpoint(String accessToken) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Replay test endpoint\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        String json = result.getResponse().getContentAsString();
        long id = ((Number) JsonPath.read(json, "$.id")).longValue();
        String captureUrl = JsonPath.read(json, "$.captureUrl");
        return new EndpointFixture(id, captureUrl.substring(captureUrl.lastIndexOf('/') + 1));
    }

    private record EndpointFixture(long id, String publicToken) {
    }

    private static final class ReplayReceiver implements AutoCloseable {
        private final ServerSocket server;
        private final CompletableFuture<String> received = new CompletableFuture<>();
        private final Thread worker;

        private ReplayReceiver(ServerSocket server) {
            this.server = server;
            this.worker = new Thread(this::receiveOneRequest, "hooktrace-replay-test-receiver");
            this.worker.setDaemon(true);
            this.worker.start();
        }

        static ReplayReceiver start() throws IOException {
            return new ReplayReceiver(new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")));
        }

        int port() {
            return server.getLocalPort();
        }

        CompletableFuture<String> receivedRequest() {
            return received;
        }

        private void receiveOneRequest() {
            try (Socket socket = server.accept()) {
                socket.setSoTimeout(5000);
                ByteArrayOutputStream headerBytes = new ByteArrayOutputStream();
                int state = 0;
                while (state < 4) {
                    int value = socket.getInputStream().read();
                    if (value < 0) throw new IOException("Conexão encerrada antes dos headers.");
                    headerBytes.write(value);
                    state = switch (state) {
                        case 0 -> value == 13 ? 1 : 0;
                        case 1 -> value == 10 ? 2 : value == 13 ? 1 : 0;
                        case 2 -> value == 13 ? 3 : 0;
                        case 3 -> value == 10 ? 4 : value == 13 ? 1 : 0;
                        default -> 4;
                    };
                }

                String headers = headerBytes.toString(StandardCharsets.ISO_8859_1);
                int contentLength = 0;
                for (String line : headers.split("\r\n")) {
                    if (line.toLowerCase().startsWith("content-length:")) {
                        contentLength = Integer.parseInt(line.substring(line.indexOf(':') + 1).trim());
                    }
                }
                byte[] body = socket.getInputStream().readNBytes(contentLength);
                received.complete(headers + new String(body, StandardCharsets.UTF_8));

                byte[] response = "replayed!".getBytes(StandardCharsets.UTF_8);
                socket.getOutputStream().write((
                        "HTTP/1.1 201 Created\r\n"
                                + "Content-Type: text/plain\r\n"
                                + "X-Reply: ok\r\n"
                                + "Content-Length: " + response.length + "\r\n"
                                + "Connection: close\r\n\r\n"
                ).getBytes(StandardCharsets.ISO_8859_1));
                socket.getOutputStream().write(response);
                socket.getOutputStream().flush();
            } catch (Exception exception) {
                received.completeExceptionally(exception);
            }
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }
}
