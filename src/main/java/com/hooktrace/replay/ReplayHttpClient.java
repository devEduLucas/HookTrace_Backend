package com.hooktrace.replay;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.hooktrace.common.security.OutboundUrlPolicy.ValidatedDestination;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManager;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.classic.methods.HttpUriRequestBase;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.io.entity.ByteArrayEntity;
import org.apache.hc.core5.util.Timeout;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Synchronous HTTP client for manual Replay.
 *
 * A per-request connection manager resolves the destination exclusively through
 * ValidatedDnsResolver, which returns the exact IP addresses already checked by
 * OutboundUrlPolicy. TLS still uses the original URI hostname, preserving SNI
 * and certificate hostname verification while preventing a second DNS lookup.
 * Redirects and automatic retries are disabled.
 */
@Component
public class ReplayHttpClient {

    private static final java.util.Set<String> BLOCKED_REQUEST_HEADERS = java.util.Set.of(
            "host", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
            "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
            "content-length", "expect"
    );
    private static final java.util.Set<String> BLOCKED_RESPONSE_HEADERS = java.util.Set.of(
            "set-cookie", "set-cookie2", "www-authenticate", "proxy-authenticate",
            "authorization", "connection", "keep-alive", "transfer-encoding", "upgrade"
    );
    private static final java.util.regex.Pattern SENSITIVE_HEADER =
            java.util.regex.Pattern.compile("auth|cookie|token|secret|signature|hmac|password|api-?key");

    private final Duration connectTimeout;
    private final Duration requestTimeout;
    private final int maxResponseBodyBytes;

    public ReplayHttpClient(
            @Value("${app.replay.connect-timeout:PT3S}") Duration connectTimeout,
            @Value("${app.replay.request-timeout:PT10S}") Duration requestTimeout,
            @Value("${app.replay.max-response-bytes:65536}") int maxResponseBodyBytes
    ) {
        if (connectTimeout == null || connectTimeout.isZero() || connectTimeout.isNegative()
                || requestTimeout == null || requestTimeout.isZero() || requestTimeout.isNegative()
                || maxResponseBodyBytes < 1 || maxResponseBodyBytes > 1_048_576) {
            throw new IllegalStateException("Configuração de timeout ou tamanho de resposta do Replay inválida.");
        }
        this.connectTimeout = connectTimeout;
        this.requestTimeout = requestTimeout;
        this.maxResponseBodyBytes = maxResponseBodyBytes;
    }

    public ReplayHttpResult send(
            ValidatedDestination destination,
            String method,
            Map<String, List<String>> headers,
            String contentType,
            byte[] payload
    ) throws IOException, InterruptedException {
        URI uri = destination.uri();
        Timeout connect = Timeout.ofMilliseconds(Math.max(1, connectTimeout.toMillis()));
        Timeout response = Timeout.ofMilliseconds(Math.max(1, requestTimeout.toMillis()));

        PoolingHttpClientConnectionManager connectionManager =
                PoolingHttpClientConnectionManagerBuilder.create()
                        .setDnsResolver(new ValidatedDnsResolver(destination.host(), destination.addresses()))
                        .setDefaultConnectionConfig(
                                org.apache.hc.client5.http.config.ConnectionConfig.custom()
                                        .setConnectTimeout(connect)
                                        .build()
                        )
                        .setMaxConnTotal(1)
                        .setMaxConnPerRoute(1)
                        .build();

        RequestConfig requestConfig = RequestConfig.custom()
                .setConnectionRequestTimeout(connect)
                .setResponseTimeout(response)
                .build();

        try (CloseableHttpClient client = HttpClients.custom()
                .setConnectionManager(connectionManager)
                .setDefaultRequestConfig(requestConfig)
                .disableRedirectHandling()
                .disableAutomaticRetries()
                .build()) {
            HttpUriRequestBase request = new HttpUriRequestBase(method, uri);
            Map<String, List<String>> safeHeaders = headers == null ? Map.of() : headers;

            for (Map.Entry<String, List<String>> entry : safeHeaders.entrySet()) {
                String normalized = entry.getKey().toLowerCase(Locale.ROOT);
                if (BLOCKED_REQUEST_HEADERS.contains(normalized) || entry.getValue() == null) {
                    continue;
                }
                for (String value : entry.getValue()) {
                    if (value == null) continue;
                    try {
                        request.addHeader(entry.getKey(), value);
                    } catch (IllegalArgumentException ignored) {
                        // A malformed captured header must not prevent safe headers
                        // and the original event body from being replayed.
                    }
                }
            }

            if (contentType != null && !contentType.isBlank()
                    && !safeHeaders.keySet().stream().anyMatch(name -> "content-type".equalsIgnoreCase(name))) {
                request.setHeader("Content-Type", contentType);
            }

            byte[] requestBody = payload == null ? new byte[0] : payload;
            if (requestBody.length > 0) {
                request.setEntity(new ByteArrayEntity(requestBody, null));
            }

            return client.execute(request, responseMessage -> {
                Map<String, List<String>> responseHeaders = sanitizeResponseHeaders(responseMessage.getHeaders());
                byte[] responseBody = new byte[0];
                boolean truncated = false;
                HttpEntity entity = responseMessage.getEntity();
                if (entity != null) {
                    try (InputStream input = entity.getContent()) {
                        byte[] received = input.readNBytes(maxResponseBodyBytes + 1);
                        truncated = received.length > maxResponseBodyBytes;
                        responseBody = truncated
                                ? java.util.Arrays.copyOf(received, maxResponseBodyBytes)
                                : received;
                    }
                }
                return new ReplayHttpResult(
                        responseMessage.getCode(),
                        responseHeaders,
                        responseBody,
                        truncated
                );
            });
        } finally {
            connectionManager.close();
        }
    }

    private static Map<String, List<String>> sanitizeResponseHeaders(Header[] source) {
        Map<String, List<String>> safe = new LinkedHashMap<>();
        for (Header header : source) {
            String name = header.getName();
            String normalized = name.toLowerCase(Locale.ROOT);
            if (BLOCKED_RESPONSE_HEADERS.contains(normalized) || SENSITIVE_HEADER.matcher(normalized).find()
                    || safe.size() >= 40) {
                continue;
            }
            String value = header.getValue();
            if (value != null && value.length() <= 2048) {
                safe.computeIfAbsent(normalized, ignored -> new ArrayList<>());
                List<String> values = safe.get(normalized);
                if (values.size() < 10) {
                    values.add(value);
                }
            }
        }
        Map<String, List<String>> immutable = new LinkedHashMap<>();
        safe.forEach((name, values) -> {
            if (!values.isEmpty()) {
                immutable.put(name, List.copyOf(values));
            }
        });
        return Map.copyOf(immutable);
    }

    public record ReplayHttpResult(
            int statusCode,
            Map<String, List<String>> responseHeaders,
            byte[] responseBody,
            boolean responseBodyTruncated
    ) {
    }
}
