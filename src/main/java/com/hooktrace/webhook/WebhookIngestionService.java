package com.hooktrace.webhook;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.hooktrace.common.exception.ResourceNotFoundException;
import com.hooktrace.endpoint.WebhookEndpoint;
import com.hooktrace.endpoint.WebhookEndpointRepository;
import com.hooktrace.security.TokenDigests;
import com.hooktrace.webhook.WebhookEventDtos.IngestedEventResponse;
import com.hooktrace.webhook.WebhookEventRepository.NewWebhookEvent;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class WebhookIngestionService {

    private static final int MAX_MEDIUM_BLOB_BYTES = 16_777_215;
    private static final String ENCRYPTED_MARKER = "[ENCRYPTED]";

    private static final Set<String> HOP_BY_HOP_HEADERS = Set.of(
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "content-length"
    );

    private static final Set<String> SENSITIVE_HEADERS = Set.of(
            "authorization",
            "cookie",
            "set-cookie",
            "x-api-key",
            "x-auth-token",
            "x-access-token",
            "x-refresh-token",
            "x-webhook-secret",
            "www-authenticate",
            "x-signature",
            "x-webhook-signature",
            "x-hub-signature",
            "x-hub-signature-256",
            "stripe-signature"
    );

    private final WebhookEndpointRepository endpoints;
    private final WebhookEventRepository events;
    private final SensitiveHeaderEncryptionService headerEncryption;
    private final int maxBodyBytes;

    public WebhookIngestionService(
            WebhookEndpointRepository endpoints,
            WebhookEventRepository events,
            SensitiveHeaderEncryptionService headerEncryption,
            @Value("${app.ingest.max-body-bytes:1048576}") int maxBodyBytes
    ) {
        if (maxBodyBytes < 1 || maxBodyBytes > MAX_MEDIUM_BLOB_BYTES) {
            throw new IllegalStateException("INGESTION_MAX_BODY_BYTES deve estar entre 1 e 16777215.");
        }
        this.endpoints = endpoints;
        this.events = events;
        this.headerEncryption = headerEncryption;
        this.maxBodyBytes = maxBodyBytes;
    }

    @Transactional
    public IngestedEventResponse capture(String publicToken, HttpServletRequest request) {
        if (publicToken == null || !publicToken.matches("[A-Za-z0-9_-]{43}")) {
            throw new ResourceNotFoundException("Endpoint de captura não encontrado.");
        }

        byte[] tokenHash = HexFormat.of().parseHex(TokenDigests.sha256(publicToken));
        WebhookEndpoint endpoint = endpoints.findByPublicTokenHashAndActiveTrue(tokenHash)
                .orElseThrow(() -> new ResourceNotFoundException("Endpoint de captura não encontrado."));

        String method = request.getMethod();
        if (method == null || method.length() > 16) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Método HTTP inválido.");
        }

        String contentType = request.getContentType();
        if (contentType != null && contentType.length() > 255) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Content-Type excede o limite permitido.");
        }

        byte[] payload = readPayload(request);
        CapturedHeaders capturedHeaders = captureHeaders(request);

        long eventId = events.save(new NewWebhookEvent(
                endpoint.getId(),
                method,
                capturedHeaders.visibleHeaders(),
                request.getQueryString(),
                headerEncryption.encrypt(capturedHeaders.sensitiveHeaders()),
                payload,
                contentType,
                payload.length
        ));

        return new IngestedEventResponse(eventId, events.findReceivedAt(eventId), payload.length);
    }

    private byte[] readPayload(HttpServletRequest request) {
        long declaredLength = request.getContentLengthLong();
        if (declaredLength > maxBodyBytes) {
            throw payloadTooLarge();
        }

        try {
            byte[] payload = request.getInputStream().readNBytes(maxBodyBytes + 1);
            if (payload.length > maxBodyBytes) {
                throw payloadTooLarge();
            }
            return payload;
        } catch (IOException exception) {
            throw new ResponseStatusException(
                    HttpStatus.INTERNAL_SERVER_ERROR,
                    "Não foi possível ler o corpo da requisição."
            );
        }
    }

    private CapturedHeaders captureHeaders(HttpServletRequest request) {
        Map<String, List<String>> visible = new LinkedHashMap<>();
        Map<String, List<String>> sensitive = new LinkedHashMap<>();
        Set<String> hopByHop = new LinkedHashSet<>(HOP_BY_HOP_HEADERS);

        String connection = request.getHeader("Connection");
        if (connection != null) {
            for (String name : connection.split(",")) {
                if (!name.isBlank()) {
                    hopByHop.add(name.trim().toLowerCase(Locale.ROOT));
                }
            }
        }

        Enumeration<String> names = request.getHeaderNames();
        if (names == null) {
            return new CapturedHeaders(visible, sensitive);
        }

        while (names.hasMoreElements()) {
            String name = names.nextElement();
            String normalizedName = name.toLowerCase(Locale.ROOT);
            if (hopByHop.contains(normalizedName)) {
                continue;
            }

            List<String> values = Collections.list(request.getHeaders(name));
            if (values.isEmpty()) {
                continue;
            }

            if (SENSITIVE_HEADERS.contains(normalizedName)) {
                sensitive.put(name, List.copyOf(values));
                List<String> markers = new ArrayList<>(values.size());
                for (int index = 0; index < values.size(); index++) {
                    markers.add(ENCRYPTED_MARKER);
                }
                visible.put(name, List.copyOf(markers));
            } else {
                visible.put(name, List.copyOf(values));
            }
        }

        return new CapturedHeaders(visible, sensitive);
    }

    private static ResponseStatusException payloadTooLarge() {
        return new ResponseStatusException(
                HttpStatus.PAYLOAD_TOO_LARGE,
                "O corpo da requisição excede o limite de captura."
        );
    }

    private record CapturedHeaders(
            Map<String, List<String>> visibleHeaders,
            Map<String, List<String>> sensitiveHeaders
    ) {
    }
}
