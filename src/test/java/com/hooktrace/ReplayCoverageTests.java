package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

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
        "app.replay.allow-http=true",
        "app.replay.allow-private-addresses=true",
        "app.replay.connect-timeout=PT0.5S",
        "app.replay.request-timeout=PT0.5S",
        "app.replay.max-response-bytes=16"
})
@AutoConfigureMockMvc
class ReplayCoverageTests {

    @Test
    void shouldPersistReplayHistoryWhenQueryDecryptionFailsDuringPreparation() throws Exception {
        Account owner = registerAndLogin();
        Endpoint endpoint = createEndpoint(owner.accessToken());
        long eventId = captureEvent(endpoint.publicToken());

        // Damaged ciphertext simulates corrupted historical data. No outbound
        // request may be sent, but an admitted Replay must remain auditable.
        jdbcTemplate.update(
                "UPDATE webhook_events SET raw_query_ciphertext = ? WHERE id = ?",
                new byte[] {1, 2, 3, 4},
                eventId
        );

        String response = replay(eventId, owner.accessToken(), "http://127.0.0.1:45678/preparation-failure")
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.successful").value(false))
                .andExpect(jsonPath("$.responseStatus").value(org.hamcrest.Matchers.nullValue()))
                .andExpect(jsonPath("$.errorCode").value("REPLAY_PREPARATION_FAILED"))
                .andReturn()
                .getResponse()
                .getContentAsString();
        long attemptId = ((Number) JsonPath.read(response, "$.id")).longValue();

        mockMvc.perform(get("/api/v1/events/" + eventId + "/replays")
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].id").value(attemptId))
                .andExpect(jsonPath("$.content[0].errorCode").value("REPLAY_PREPARATION_FAILED"));
    }


    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void shouldPersistNon2xxResponseSanitizeHeadersAndTruncateResponseBody() throws Exception {
        Account owner = registerAndLogin();
        Endpoint endpoint = createEndpoint(owner.accessToken());
        long eventId = captureEvent(endpoint.publicToken());

        byte[] responseBody = "0123456789ABCDEFGHIJKLMNOP".getBytes(StandardCharsets.UTF_8);
        try (HttpReceiver receiver = HttpReceiver.start(
                422,
                responseBody,
                Map.of(
                        "X-Trace-Id", "trace-123",
                        "Set-Cookie", "session=private",
                        "X-Api-Key", "api-key-secret"
                ),
                0
        )) {
            MvcResult result = replay(eventId, owner.accessToken(), receiver.url("/validation"))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.responseStatus").value(422))
                    .andExpect(jsonPath("$.successful").value(false))
                    .andExpect(jsonPath("$.errorCode").value("HTTP_STATUS"))
                    .andExpect(jsonPath("$.responseBodyLength").value(16))
                    .andExpect(jsonPath("$.responseBodyTruncated").value(true))
                    .andExpect(jsonPath("$.responseBodyBase64").value(
                            Base64.getEncoder().encodeToString(java.util.Arrays.copyOf(responseBody, 16))))
                    .andExpect(jsonPath("$.responseHeaders['x-trace-id'][0]").value("trace-123"))
                    .andReturn();

            assertTrue(receiver.receivedRequest().get(2, TimeUnit.SECONDS).startsWith("POST /validation "));
            String response = result.getResponse().getContentAsString();
            Map<String, Object> responseHeaders = JsonPath.read(response, "$.responseHeaders");
            org.junit.jupiter.api.Assertions.assertFalse(responseHeaders.containsKey("set-cookie"));
            org.junit.jupiter.api.Assertions.assertFalse(responseHeaders.containsKey("x-api-key"));

            mockMvc.perform(get("/api/v1/dashboard")
                            .header("Authorization", "Bearer " + owner.accessToken()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totals.replayAttempts").value(1))
                    .andExpect(jsonPath("$.totals.successfulReplays").value(0))
                    .andExpect(jsonPath("$.totals.failedReplays").value(1))
                    .andExpect(jsonPath("$.recentReplays[0].responseStatus").value(422));
        }
    }

    @Test
    void shouldNotFollowRedirectResponses() throws Exception {
        Account owner = registerAndLogin();
        Endpoint endpoint = createEndpoint(owner.accessToken());
        long eventId = captureEvent(endpoint.publicToken());

        try (ServerSocket redirectTarget = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            redirectTarget.setSoTimeout(350);
            String targetUrl = "http://127.0.0.1:" + redirectTarget.getLocalPort() + "/should-not-run";
            try (HttpReceiver receiver = HttpReceiver.start(
                    302,
                    new byte[0],
                    Map.of("Location", targetUrl),
                    0
            )) {
                replay(eventId, owner.accessToken(), receiver.url("/redirect"))
                        .andExpect(status().isCreated())
                        .andExpect(jsonPath("$.responseStatus").value(302))
                        .andExpect(jsonPath("$.successful").value(false))
                        .andExpect(jsonPath("$.errorCode").value("HTTP_STATUS"));

                assertTrue(receiver.receivedRequest().get(2, TimeUnit.SECONDS).startsWith("POST /redirect "));
                assertThrows(SocketTimeoutException.class, () -> { redirectTarget.accept(); },
                        "The HTTP client must not follow a 3xx Location header.");
            }
        }
    }

    @Test
    void shouldPersistConnectionFailuresAndRequestTimeouts() throws Exception {
        Account owner = registerAndLogin();
        Endpoint endpoint = createEndpoint(owner.accessToken());
        long eventId = captureEvent(endpoint.publicToken());

        int unusedPort;
        try (ServerSocket unused = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            unusedPort = unused.getLocalPort();
        }

        replay(eventId, owner.accessToken(), "http://127.0.0.1:" + unusedPort + "/unreachable")
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.responseStatus").value(org.hamcrest.Matchers.nullValue()))
                .andExpect(jsonPath("$.successful").value(false))
                .andExpect(jsonPath("$.errorCode").value("DESTINATION_UNREACHABLE"));

        try (HttpReceiver slowReceiver = HttpReceiver.start(
                200,
                "late response".getBytes(StandardCharsets.UTF_8),
                Map.of(),
                1400
        )) {
            replay(eventId, owner.accessToken(), slowReceiver.url("/slow"))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.responseStatus").value(org.hamcrest.Matchers.nullValue()))
                    .andExpect(jsonPath("$.successful").value(false))
                    .andExpect(jsonPath("$.errorCode").value("UPSTREAM_TIMEOUT"));
            assertTrue(slowReceiver.receivedRequest().get(2, TimeUnit.SECONDS).startsWith("POST /slow "));
        }
    }

    @Test
    void shouldEnforceReplayOwnershipAndValidateHistoryPagination() throws Exception {
        Account owner = registerAndLogin();
        Account other = registerAndLogin();
        Endpoint endpoint = createEndpoint(owner.accessToken());
        long eventId = captureEvent(endpoint.publicToken());

        long attemptId;
        try (HttpReceiver receiver = HttpReceiver.start(201, "ok".getBytes(StandardCharsets.UTF_8), Map.of(), 0)) {
            String body = replay(eventId, owner.accessToken(), receiver.url("/owned"))
                    .andExpect(status().isCreated())
                    .andReturn().getResponse().getContentAsString();
            attemptId = ((Number) JsonPath.read(body, "$.id")).longValue();
            receiver.receivedRequest().get(2, TimeUnit.SECONDS);
        }

        mockMvc.perform(get("/api/v1/events/" + eventId + "/replays")
                        .header("Authorization", "Bearer " + other.accessToken()))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/replays/" + attemptId)
                        .header("Authorization", "Bearer " + other.accessToken()))
                .andExpect(status().isNotFound());
        replay(eventId, other.accessToken(), "http://127.0.0.1:45678/foreign")
                .andExpect(status().isNotFound());

        mockMvc.perform(get("/api/v1/events/" + eventId + "/replays")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .param("page", "-1"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get("/api/v1/events/" + eventId + "/replays")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .param("size", "0"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get("/api/v1/events/" + eventId + "/replays")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .param("size", "101"))
                .andExpect(status().isBadRequest());

        mockMvc.perform(get("/api/v1/events/" + eventId + "/replays")
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].id").value(attemptId));
        mockMvc.perform(get("/api/v1/replays/" + attemptId)
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isOk());
    }

    @Test
    void shouldEnforceTenReplayAttemptsPerUserPerMinute() throws Exception {
        Account owner = registerAndLogin();
        Endpoint endpoint = createEndpoint(owner.accessToken());
        long eventId = captureEvent(endpoint.publicToken());

        int unusedPort;
        try (ServerSocket unused = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            unusedPort = unused.getLocalPort();
        }
        String destination = "http://127.0.0.1:" + unusedPort + "/unreachable";

        mockMvc.perform(put("/api/v1/endpoints/" + endpoint.id() + "/destination")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"destinationUrl\":\"" + destination + "\"}"))
                .andExpect(status().isOk());

        for (int index = 0; index < 10; index++) {
            mockMvc.perform(post("/api/v1/events/" + eventId + "/replay")
                            .header("Authorization", "Bearer " + owner.accessToken()))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.successful").value(false))
                    .andExpect(jsonPath("$.errorCode").value("DESTINATION_UNREACHABLE"));
        }

        mockMvc.perform(post("/api/v1/events/" + eventId + "/replay")
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));

        Integer attempts = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM replay_attempts WHERE event_id = ?",
                Integer.class,
                eventId
        );
        org.junit.jupiter.api.Assertions.assertEquals(10, attempts);
    }

    private org.springframework.test.web.servlet.ResultActions replay(
            long eventId,
            String accessToken,
            String destinationUrl
    ) throws Exception {
        return mockMvc.perform(post("/api/v1/events/" + eventId + "/replay")
                .header("Authorization", "Bearer " + accessToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"destinationUrl\":\"" + destinationUrl + "\"}"));
    }

    private Account registerAndLogin() throws Exception {
        String email = UUID.randomUUID() + "@hooktrace.test";
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Replay Coverage","email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isCreated());

        String body = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return new Account(JsonPath.read(body, "$.accessToken"));
    }

    private Endpoint createEndpoint(String accessToken) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Replay coverage endpoint\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        String body = result.getResponse().getContentAsString();
        long id = ((Number) JsonPath.read(body, "$.id")).longValue();
        String captureUrl = JsonPath.read(body, "$.captureUrl");
        return new Endpoint(id, captureUrl.substring(captureUrl.lastIndexOf('/') + 1));
    }

    private long captureEvent(String publicToken) throws Exception {
        String body = mockMvc.perform(post("/api/v1/ingest/" + publicToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"event\":\"replay-test\"}"))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(body, "$.eventId")).longValue();
    }

    private record Account(String accessToken) {
    }

    private record Endpoint(long id, String publicToken) {
    }

    private static final class HttpReceiver implements AutoCloseable {
        private final ServerSocket server;
        private final int statusCode;
        private final byte[] responseBody;
        private final Map<String, String> responseHeaders;
        private final long delayMillis;
        private final CompletableFuture<String> received = new CompletableFuture<>();
        private final Thread worker;

        private HttpReceiver(
                ServerSocket server,
                int statusCode,
                byte[] responseBody,
                Map<String, String> responseHeaders,
                long delayMillis
        ) {
            this.server = server;
            this.statusCode = statusCode;
            this.responseBody = responseBody;
            this.responseHeaders = responseHeaders;
            this.delayMillis = delayMillis;
            this.worker = new Thread(this::serveOneRequest, "hooktrace-replay-coverage-receiver");
            this.worker.setDaemon(true);
            this.worker.start();
        }

        static HttpReceiver start(
                int statusCode,
                byte[] responseBody,
                Map<String, String> responseHeaders,
                long delayMillis
        ) throws IOException {
            return new HttpReceiver(
                    new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")),
                    statusCode,
                    responseBody,
                    responseHeaders,
                    delayMillis
            );
        }

        String url(String path) {
            return "http://127.0.0.1:" + server.getLocalPort() + path;
        }

        CompletableFuture<String> receivedRequest() {
            return received;
        }

        private void serveOneRequest() {
            try (Socket socket = server.accept()) {
                socket.setSoTimeout(3000);
                ByteArrayOutputStream headerBytes = new ByteArrayOutputStream();
                int state = 0;
                while (state < 4) {
                    int value = socket.getInputStream().read();
                    if (value < 0) throw new IOException("Connection closed before request headers.");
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
                for (String line : headers.split("\\r\\n")) {
                    if (line.toLowerCase(java.util.Locale.ROOT).startsWith("content-length:")) {
                        contentLength = Integer.parseInt(line.substring(line.indexOf(':') + 1).trim());
                    }
                }
                byte[] requestBody = socket.getInputStream().readNBytes(contentLength);
                received.complete(headers + new String(requestBody, StandardCharsets.UTF_8));

                if (delayMillis > 0) {
                    Thread.sleep(delayMillis);
                }

                String reason = switch (statusCode) {
                    case 200 -> "OK";
                    case 201 -> "Created";
                    case 302 -> "Found";
                    case 422 -> "Unprocessable Entity";
                    default -> "Test Response";
                };
                StringBuilder response = new StringBuilder("HTTP/1.1 ")
                        .append(statusCode).append(' ').append(reason).append("\r\n");
                responseHeaders.forEach((name, value) -> response.append(name).append(": ")
                        .append(value).append("\r\n"));
                response.append("Content-Length: ").append(responseBody.length).append("\r\n")
                        .append("Connection: close\r\n\r\n");

                socket.getOutputStream().write(response.toString().getBytes(StandardCharsets.ISO_8859_1));
                socket.getOutputStream().write(responseBody);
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
