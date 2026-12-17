package com.hooktrace.webhook;

import com.hooktrace.webhook.WebhookEventDtos.EventDetailResponse;
import com.hooktrace.webhook.WebhookEventDtos.EventPageResponse;
import java.time.Instant;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class WebhookEventController {

    private final WebhookEventService eventService;

    public WebhookEventController(WebhookEventService eventService) {
        this.eventService = eventService;
    }

    /**
     * Global, owner-scoped event history. The optional endpointId narrows the
     * global feed without changing the endpoint-specific legacy route.
     */
    @GetMapping("/api/v1/events")
    public EventPageResponse listAll(
            @AuthenticationPrincipal Jwt jwt,
            @RequestParam(required = false) Long endpointId,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size,
            @RequestParam(required = false) String httpMethod,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to
    ) {
        return eventService.listAll(userId(jwt), endpointId, page, size, httpMethod, from, to);
    }

    @GetMapping("/api/v1/endpoints/{endpointId}/events")
    public EventPageResponse list(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable Long endpointId,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size,
            @RequestParam(required = false) String httpMethod,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to
    ) {
        return eventService.list(userId(jwt), endpointId, page, size, httpMethod, from, to);
    }

    @GetMapping("/api/v1/events/{eventId}")
    public EventDetailResponse get(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable Long eventId
    ) {
        return eventService.get(userId(jwt), eventId);
    }

    @DeleteMapping("/api/v1/events/{eventId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable Long eventId
    ) {
        eventService.delete(userId(jwt), eventId);
    }

    private static long userId(Jwt jwt) {
        return Long.parseLong(jwt.getSubject());
    }
}
