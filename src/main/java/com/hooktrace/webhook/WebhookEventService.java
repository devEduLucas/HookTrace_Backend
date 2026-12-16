package com.hooktrace.webhook;

import java.util.Base64;
import java.util.List;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;

import com.hooktrace.common.exception.ResourceNotFoundException;
import com.hooktrace.endpoint.WebhookEndpointRepository;
import com.hooktrace.user.UserRepository;
import com.hooktrace.webhook.WebhookEventDtos.EventDetailResponse;
import com.hooktrace.webhook.WebhookEventDtos.EventPageResponse;
import com.hooktrace.webhook.WebhookEventDtos.EventSummaryResponse;
import com.hooktrace.webhook.WebhookEventRepository.EventDetailRow;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class WebhookEventService {

    private static final int MAX_PAGE_SIZE = 100;

    private final WebhookEndpointRepository endpoints;
    private final UserRepository users;
    private final WebhookEventRepository events;
    private final QueryStringEncryptionService queryEncryption;

    public WebhookEventService(
            WebhookEndpointRepository endpoints,
            UserRepository users,
            WebhookEventRepository events,
            QueryStringEncryptionService queryEncryption
    ) {
        this.endpoints = endpoints;
        this.users = users;
        this.events = events;
        this.queryEncryption = queryEncryption;
    }

    @Transactional(readOnly = true)
    public EventPageResponse list(
            long userId, long endpointId, int page, int size, String httpMethod, Instant from, Instant to
    ) {
        return listOwned(userId, endpointId, page, size, httpMethod, from, to);
    }

    @Transactional(readOnly = true)
    public EventPageResponse listAll(
            long userId, Long endpointId, int page, int size, String httpMethod, Instant from, Instant to
    ) {
        return listOwned(userId, endpointId, page, size, httpMethod, from, to);
    }

    private EventPageResponse listOwned(
            long userId, Long endpointId, int page, int size, String httpMethod, Instant from, Instant to
    ) {
        if (page < 0 || size < 1 || size > MAX_PAGE_SIZE) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "A paginação deve usar página >= 0 e tamanho entre 1 e 100."
            );
        }

        if ((from == null) != (to == null)) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Informe from e to juntos para filtrar o período."
            );
        }
        if (from != null && !from.isBefore(to)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "O início do período deve ser anterior ao fim.");
        }
        if (from != null) {
            try {
                if (Duration.between(from, to).compareTo(Duration.ofDays(90)) > 0) {
                    throw new ResponseStatusException(
                            HttpStatus.BAD_REQUEST,
                            "O período máximo para filtrar eventos é de 90 dias."
                    );
                }
            } catch (ArithmeticException exception) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Período informado inválido.");
            }
        }
        String normalizedMethod = normalizeMethodFilter(httpMethod);

        if (endpointId != null && !endpoints.existsByIdAndUser_Id(endpointId, userId)) {
            throw new ResourceNotFoundException("Endpoint não encontrado.");
        }

        long offset = (long) page * size;
        long totalElements = events.countByOwner(userId, endpointId, normalizedMethod, from, to);
        List<EventSummaryResponse> content = events
                .findPageByOwner(userId, endpointId, normalizedMethod, from, to, size, offset)
                .stream()
                .map(EventSummaryResponse::from)
                .toList();

        int totalPages = totalElements == 0 ? 0 : (int) ((totalElements + size - 1) / size);
        return new EventPageResponse(
                content,
                page,
                size,
                totalElements,
                totalPages,
                offset + content.size() < totalElements
        );
    }

    private static String normalizeMethodFilter(String httpMethod) {
        if (httpMethod == null || httpMethod.isBlank()) {
            return null;
        }
        String normalized = httpMethod.trim().toUpperCase(Locale.ROOT);
        if (!normalized.matches("[A-Z]{1,16}")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Filtro de método HTTP inválido.");
        }
        return normalized;
    }

    @Transactional(readOnly = true)
    public EventDetailResponse get(long userId, long eventId) {
        EventDetailRow event = events.findByIdAndOwner(eventId, userId)
                .orElseThrow(() -> new ResourceNotFoundException("Evento não encontrado."));

        return new EventDetailResponse(
                event.id(),
                event.endpointId(),
                event.httpMethod(),
                event.headers(),
                QueryStringMasker.mask(event.rawQueryCiphertext() == null
                        ? event.rawQueryString()
                        : queryEncryption.decrypt(event.rawQueryCiphertext())),
                event.contentType(),
                event.contentLength(),
                Base64.getEncoder().encodeToString(event.payload() == null ? new byte[0] : event.payload()),
                event.receivedAt()
        );
    }

    @Transactional
    public void delete(long userId, long eventId) {
        // Use the same per-owner lock as ingestion so quota reads and deletes
        // remain serialized while the database trigger adjusts the counters.
        users.findByIdForUpdate(userId)
                .orElseThrow(() -> new ResourceNotFoundException("Usuário não encontrado."));
        WebhookEventRepository.StorageUsage usage = events.findEventStorageUsageByIdAndOwner(eventId, userId)
                .orElseThrow(() -> new ResourceNotFoundException("Evento não encontrado."));
        if (events.deleteByIdAndOwner(eventId, userId) == 0) {
            throw new ResourceNotFoundException("Evento não encontrado.");
        }
        events.decreaseStorageUsage(userId, usage.eventCount(), usage.payloadBytes());
    }
}
