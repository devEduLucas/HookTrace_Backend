package com.hooktrace.replay;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Flow;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Synchronous HTTP/1.1 client for manual Replay. It never follows redirects,
 * ignores system proxies, limits the response body and applies request timeouts.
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

    private final HttpClient client;
    private final Duration requestTimeout;
    private final int maxResponseBodyBytes;

    public ReplayHttpClient(
            @Value("$" + "{app.replay.connect-timeout:PT3S}") Duration connectTimeout,
            @Value("$" + "{app.replay.request-timeout:PT10S}") Duration requestTimeout,
            @Value("$" + "{app.replay.max-response-bytes:65536}") int maxResponseBodyBytes
    ) {
        if (connectTimeout == null || connectTimeout.isZero() || connectTimeout.isNegative()
                || requestTimeout == null || requestTimeout.isZero() || requestTimeout.isNegative()
                || maxResponseBodyBytes < 1 || maxResponseBodyBytes > 1_048_576) {
            throw new IllegalStateException("Configuração de timeout ou tamanho de resposta do Replay inválida.");
        }
        this.requestTimeout = requestTimeout;
        this.maxResponseBodyBytes = maxResponseBodyBytes;
        this.client = HttpClient.newBuilder()
                .connectTimeout(connectTimeout)
                .followRedirects(HttpClient.Redirect.NEVER)
                .version(HttpClient.Version.HTTP_1_1)
                .proxy(new DirectOnlyProxySelector())
                .build();
    }

    public ReplayHttpResult send(
            URI destination,
            String method,
            Map<String, List<String>> headers,
            String contentType,
            byte[] payload
    ) throws IOException, InterruptedException {
        HttpRequest.Builder builder = HttpRequest.newBuilder(destination).timeout(requestTimeout);
        Map<String, List<String>> safeHeaders = headers == null ? Map.of() : headers;

        for (Map.Entry<String, List<String>> entry : safeHeaders.entrySet()) {
            String normalized = entry.getKey().toLowerCase(Locale.ROOT);
            if (BLOCKED_REQUEST_HEADERS.contains(normalized) || entry.getValue() == null) {
                continue;
            }
            for (String value : entry.getValue()) {
                if (value == null) continue;
                try {
                    builder.header(entry.getKey(), value);
                } catch (IllegalArgumentException ignored) {
                    // A malformed captured header must not prevent the remaining
                    // safe headers and the event body from being replayed.
                }
            }
        }

        if (contentType != null && !contentType.isBlank()
                && !safeHeaders.keySet().stream().anyMatch(name -> "content-type".equalsIgnoreCase(name))) {
            builder.header("Content-Type", contentType);
        }

        byte[] requestBody = payload == null ? new byte[0] : payload;
        HttpRequest.BodyPublisher publisher = requestBody.length == 0
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofByteArray(requestBody);
        builder.method(method, publisher);

        HttpResponse<CapturedBody> response = client.send(
                builder.build(),
                information -> new LimitedBodySubscriber(maxResponseBodyBytes)
        );

        return new ReplayHttpResult(
                response.statusCode(),
                sanitizeResponseHeaders(response.headers().map()),
                response.body().bytes(),
                response.body().truncated()
        );
    }

    private static Map<String, List<String>> sanitizeResponseHeaders(Map<String, List<String>> source) {
        Map<String, List<String>> safe = new LinkedHashMap<>();
        source.forEach((name, values) -> {
            String normalized = name.toLowerCase(Locale.ROOT);
            if (BLOCKED_RESPONSE_HEADERS.contains(normalized) || SENSITIVE_HEADER.matcher(normalized).find()
                    || safe.size() >= 40 || values == null) {
                return;
            }
            List<String> limitedValues = new ArrayList<>();
            for (String value : values) {
                if (value != null && value.length() <= 2048 && limitedValues.size() < 10) {
                    limitedValues.add(value);
                }
            }
            if (!limitedValues.isEmpty()) {
                safe.put(name, List.copyOf(limitedValues));
            }
        });
        return Map.copyOf(safe);
    }

    public record ReplayHttpResult(
            int statusCode,
            Map<String, List<String>> responseHeaders,
            byte[] responseBody,
            boolean responseBodyTruncated
    ) {
    }

    private record CapturedBody(byte[] bytes, boolean truncated) {
    }

    private static final class LimitedBodySubscriber implements HttpResponse.BodySubscriber<CapturedBody> {
        private final int limit;
        private final ByteArrayOutputStream output = new ByteArrayOutputStream();
        private final CompletableFuture<CapturedBody> body = new CompletableFuture<>();
        private Flow.Subscription subscription;
        private boolean truncated;

        private LimitedBodySubscriber(int limit) {
            this.limit = limit;
        }

        @Override
        public CompletableFuture<CapturedBody> getBody() {
            return body;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(1);
        }

        @Override
        public void onNext(List<ByteBuffer> buffers) {
            for (ByteBuffer buffer : buffers) {
                int remaining = limit - output.size();
                int count = Math.min(remaining, buffer.remaining());
                if (count > 0) {
                    byte[] chunk = new byte[count];
                    buffer.get(chunk);
                    output.writeBytes(chunk);
                }
                if (buffer.hasRemaining()) {
                    truncated = true;
                    subscription.cancel();
                    body.complete(new CapturedBody(output.toByteArray(), true));
                    return;
                }
            }
            subscription.request(1);
        }

        @Override
        public void onError(Throwable throwable) {
            body.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            body.complete(new CapturedBody(output.toByteArray(), truncated));
        }
    }

    private static final class DirectOnlyProxySelector extends ProxySelector {
        @Override
        public List<Proxy> select(URI uri) {
            return List.of(Proxy.NO_PROXY);
        }

        @Override
        public void connectFailed(URI uri, SocketAddress address, IOException exception) {
            // No proxy is used by this client.
        }
    }
}
