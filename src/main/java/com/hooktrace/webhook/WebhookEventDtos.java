package com.hooktrace.webhook;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public final class WebhookEventDtos {

    private WebhookEventDtos() {
    }

    public record IngestedEventResponse(long eventId, Instant receivedAt, long contentLength) {
    }

    public record EventSummaryResponse(
            long id,
            long endpointId,
            String endpointName,
            String httpMethod,
            String contentType,
            long contentLength,
            Instant receivedAt
    ) {
        static EventSummaryResponse from(WebhookEventRepository.EventSummaryRow event) {
            return new EventSummaryResponse(
                    event.id(),
                    event.endpointId(),
                    event.endpointName(),
                    event.httpMethod(),
                    event.contentType(),
                    event.contentLength(),
                    event.receivedAt()
            );
        }
    }

    public record EventPageResponse(
            List<EventSummaryResponse> content,
            int page,
            int size,
            long totalElements,
            int totalPages,
            boolean hasNext
    ) {
    }

    public record EventDetailResponse(
            long id,
            long endpointId,
            String httpMethod,
            Map<String, List<String>> headers,
            String rawQueryString,
            String contentType,
            long contentLength,
            String payloadBase64,
            Instant receivedAt
    ) {
    }
}
