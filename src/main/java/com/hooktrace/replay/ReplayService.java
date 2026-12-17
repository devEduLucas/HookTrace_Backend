package com.hooktrace.replay;

import java.io.IOException;
import java.net.ConnectException;
import java.net.URI;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.http.HttpTimeoutException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import com.hooktrace.common.exception.ResourceNotFoundException;
import com.hooktrace.common.security.OutboundUrlPolicy;
import com.hooktrace.replay.ReplayAttemptRepository.NewReplayAttempt;
import com.hooktrace.replay.ReplayAttemptRepository.ReplayAttemptRow;
import com.hooktrace.replay.ReplayDtos.ReplayAttemptPageResponse;
import com.hooktrace.replay.ReplayDtos.ReplayAttemptResponse;
import com.hooktrace.replay.ReplayDtos.ReplayAttemptSummaryResponse;
import com.hooktrace.replay.ReplayDtos.ReplayRequest;
import com.hooktrace.replay.ReplayEventRepository.EventForReplay;
import com.hooktrace.security.AuthRateLimiter;
import com.hooktrace.webhook.SensitiveHeaderEncryptionService;
import com.hooktrace.webhook.QueryStringEncryptionService;
import com.hooktrace.webhook.QueryStringMasker;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class ReplayService {

    private static final int MAX_PAGE_SIZE = 100;
    private static final int MAX_QUERY_LENGTH = 8192;

    private final ReplayEventRepository events;
    private final ReplayAttemptRepository attempts;
    private final OutboundUrlPolicy destinationPolicy;
    private final SensitiveHeaderEncryptionService headerEncryption;
    private final QueryStringEncryptionService queryEncryption;
    private final AuthRateLimiter rateLimiter;
    private final ReplayHttpClient httpClient;

    public ReplayService(
            ReplayEventRepository events,
            ReplayAttemptRepository attempts,
            OutboundUrlPolicy destinationPolicy,
            SensitiveHeaderEncryptionService headerEncryption,
            QueryStringEncryptionService queryEncryption,
            AuthRateLimiter rateLimiter,
            ReplayHttpClient httpClient
    ) {
        this.events = events;
        this.attempts = attempts;
        this.destinationPolicy = destinationPolicy;
        this.headerEncryption = headerEncryption;
        this.queryEncryption = queryEncryption;
        this.rateLimiter = rateLimiter;
        this.httpClient = httpClient;
    }

    public ReplayAttemptResponse replay(long ownerId, long eventId, ReplayRequest request) {
        EventForReplay event = events.findByIdAndOwner(eventId, ownerId)
                .orElseThrow(() -> new ResourceNotFoundException("Evento não encontrado."));

        // Requests rejected by the quota are not attempts. Once admitted, every
        // preparation or transport result is persisted as part of the history.
        rateLimiter.consumeReplay(ownerId);

        String configuredDestination = request != null && request.destinationUrl() != null
                && !request.destinationUrl().isBlank()
                ? request.destinationUrl()
                : event.configuredDestinationUrl();
        String historyDestination = configuredDestination == null || configuredDestination.isBlank()
                ? "[DESTINATION_NOT_CONFIGURED]"
                : QueryStringMasker.maskUrl(configuredDestination);

        long startedAt = System.nanoTime();
        Integer responseStatus = null;
        Map<String, List<String>> responseHeaders = Map.of();
        byte[] responseBody = new byte[0];
        boolean responseBodyTruncated = false;
        boolean successful = false;
        String errorCode = null;
        String errorMessage = null;
        boolean transportStarted = false;

        try {
            OutboundUrlPolicy.ValidatedDestination validatedDestination =
                    destinationPolicy.validateDestination(configuredDestination);

            String method = normalizeMethod(event.httpMethod());
            String rawQuery = event.rawQueryCiphertext() == null
                    ? event.rawQueryString()
                    : queryEncryption.decrypt(event.rawQueryCiphertext());
            URI requestUri = appendCapturedQuery(validatedDestination.uri(), rawQuery);
            OutboundUrlPolicy.ValidatedDestination replayDestination = validatedDestination.withUri(requestUri);
            historyDestination = requestUri.toASCIIString();

            Map<String, List<String>> requestHeaders = new LinkedHashMap<>(event.headers());
            requestHeaders.putAll(headerEncryption.decrypt(event.sensitiveHeadersCiphertext()));

            transportStarted = true;
            ReplayHttpClient.ReplayHttpResult response = httpClient.send(
                    replayDestination,
                    method,
                    requestHeaders,
                    event.contentType(),
                    event.payload()
            );
            responseStatus = response.statusCode();
            responseHeaders = response.responseHeaders();
            responseBody = response.responseBody();
            responseBodyTruncated = response.responseBodyTruncated();
            successful = responseStatus >= 200 && responseStatus < 300;
            if (!successful) {
                errorCode = "HTTP_STATUS";
                errorMessage = "O destino respondeu com HTTP " + responseStatus + ".";
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            errorCode = "REPLAY_INTERRUPTED";
            errorMessage = "A execução do Replay foi interrompida.";
        } catch (IOException | RuntimeException exception) {
            if (transportStarted) {
                errorCode = classifyNetworkError(exception);
                errorMessage = switch (errorCode) {
                    case "UPSTREAM_TIMEOUT" -> "O destino não respondeu dentro do tempo limite.";
                    case "DESTINATION_DNS_FAILED" -> "Não foi possível resolver o endereço do destino.";
                    case "DESTINATION_UNREACHABLE" -> "Não foi possível estabelecer conexão com o destino.";
                    default -> "Não foi possível concluir a chamada ao destino.";
                };
            } else {
                errorCode = "REPLAY_PREPARATION_FAILED";
                errorMessage = "Não foi possível preparar a chamada de Replay. Verifique o destino e os dados capturados.";
            }
        }

        long durationMs = Math.max(0, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt));
        long attemptId = attempts.save(new NewReplayAttempt(
                eventId,
                QueryStringMasker.maskUrl(historyDestination),
                responseStatus,
                responseHeaders,
                responseBody,
                responseBodyTruncated,
                durationMs,
                successful,
                errorCode,
                errorMessage
        ));

        ReplayAttemptRow saved = attempts.findByIdAndOwner(attemptId, ownerId)
                .orElseThrow(() -> new IllegalStateException("A tentativa de Replay foi salva, mas não pôde ser lida."));
        return ReplayAttemptResponse.from(saved);
    }

    public ReplayAttemptPageResponse list(long ownerId, long eventId, int page, int size) {
        if (page < 0 || size < 1 || size > MAX_PAGE_SIZE) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "A paginação deve usar página >= 0 e tamanho entre 1 e 100."
            );
        }
        if (events.findByIdAndOwner(eventId, ownerId).isEmpty()) {
            throw new ResourceNotFoundException("Evento não encontrado.");
        }

        long offset;
        try {
            offset = Math.multiplyExact((long) page, size);
        } catch (ArithmeticException exception) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Página solicitada inválida.");
        }

        long total = attempts.countByEventAndOwner(eventId, ownerId);
        List<ReplayAttemptSummaryResponse> content = attempts
                .findPageByEventAndOwner(eventId, ownerId, size, offset)
                .stream()
                .map(ReplayAttemptSummaryResponse::from)
                .toList();
        int totalPages = total == 0 ? 0 : (int) ((total + size - 1) / size);
        return new ReplayAttemptPageResponse(
                content, page, size, total, totalPages, offset + content.size() < total
        );
    }

    public ReplayAttemptResponse get(long ownerId, long attemptId) {
        ReplayAttemptRow row = attempts.findByIdAndOwner(attemptId, ownerId)
                .orElseThrow(() -> new ResourceNotFoundException("Tentativa de Replay não encontrada."));
        return ReplayAttemptResponse.from(row);
    }

    private static URI appendCapturedQuery(URI destination, String rawQuery) {
        if (rawQuery == null || rawQuery.isBlank()) {
            return destination;
        }
        String separator = destination.getRawQuery() == null ? "?"
                : destination.getRawQuery().isEmpty() ? "" : "&";
        String combined = destination.toASCIIString() + separator + rawQuery;
        if (combined.length() > MAX_QUERY_LENGTH) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "A URL final do Replay excede o limite permitido.");
        }
        try {
            return URI.create(combined);
        } catch (IllegalArgumentException exception) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "A query string do evento não forma uma URL válida.");
        }
    }

    private static String normalizeMethod(String method) {
        String normalized = method == null ? "" : method.trim().toUpperCase(Locale.ROOT);
        if (!normalized.matches("[A-Z]{1,16}") || normalized.equals("CONNECT")
                || normalized.equals("TRACE") || normalized.equals("TRACK")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "O método HTTP capturado não pode ser reproduzido.");
        }
        return normalized;
    }

    private static String classifyNetworkError(Throwable exception) {
        Throwable current = exception;
        while (current != null) {
            if (current instanceof HttpTimeoutException || current instanceof SocketTimeoutException
                    || current instanceof org.apache.hc.client5.http.ConnectTimeoutException) {
                return "UPSTREAM_TIMEOUT";
            }
            if (current instanceof UnknownHostException) return "DESTINATION_DNS_FAILED";
            if (current instanceof ConnectException) return "DESTINATION_UNREACHABLE";
            current = current.getCause();
        }
        return "UPSTREAM_IO_ERROR";
    }
}
