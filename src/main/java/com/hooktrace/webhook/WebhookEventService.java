package com.hooktrace.webhook;

import java.util.Base64;
import java.util.List;

import com.hooktrace.common.exception.ResourceNotFoundException;
import com.hooktrace.endpoint.WebhookEndpointRepository;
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
    private final WebhookEventRepository events;

    public WebhookEventService(
            WebhookEndpointRepository endpoints,
            WebhookEventRepository events
    ) {
        this.endpoints = endpoints;
        this.events = events;
    }

    @Transactional(readOnly = true)
    public EventPageResponse list(long userId, long endpointId, int page, int size) {
        if (page < 0 || size < 1 || size > MAX_PAGE_SIZE) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "A paginação deve usar página >= 0 e tamanho entre 1 e 100."
            );
        }

        if (!endpoints.existsByIdAndUser_Id(endpointId, userId)) {
            throw new ResourceNotFoundException("Endpoint não encontrado.");
        }

        long offset = (long) page * size;
        long totalElements = events.countByEndpointAndOwner(endpointId, userId);
        List<EventSummaryResponse> content = events
                .findPageByEndpointAndOwner(endpointId, userId, size, offset)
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

    @Transactional(readOnly = true)
    public EventDetailResponse get(long userId, long eventId) {
        EventDetailRow event = events.findByIdAndOwner(eventId, userId)
                .orElseThrow(() -> new ResourceNotFoundException("Evento não encontrado."));

        return new EventDetailResponse(
                event.id(),
                event.endpointId(),
                event.httpMethod(),
                event.headers(),
                event.rawQueryString(),
                event.contentType(),
                event.contentLength(),
                Base64.getEncoder().encodeToString(event.payload() == null ? new byte[0] : event.payload()),
                event.receivedAt()
        );
    }

    @Transactional
    public void delete(long userId, long eventId) {
        if (events.deleteByIdAndOwner(eventId, userId) == 0) {
            throw new ResourceNotFoundException("Evento não encontrado.");
        }
    }
}
