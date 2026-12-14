package com.hooktrace.endpoint;

import java.util.List;
import com.hooktrace.endpoint.EndpointDtos.*;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/endpoints")
public class WebhookEndpointController {
    private final WebhookEndpointService endpointService;

    public WebhookEndpointController(WebhookEndpointService endpointService) {
        this.endpointService = endpointService;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public CreatedEndpointResponse create(@AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody CreateEndpointRequest request) {
        return endpointService.create(userId(jwt), request);
    }

    @GetMapping
    public List<EndpointResponse> list(@AuthenticationPrincipal Jwt jwt) {
        return endpointService.list(userId(jwt));
    }

    @GetMapping("/{id}")
    public EndpointResponse get(@AuthenticationPrincipal Jwt jwt, @PathVariable Long id) {
        return endpointService.get(userId(jwt), id);
    }

    @PutMapping("/{id}")
    public EndpointResponse update(@AuthenticationPrincipal Jwt jwt, @PathVariable Long id,
            @Valid @RequestBody UpdateEndpointRequest request) {
        return endpointService.update(userId(jwt), id, request);
    }

    @PutMapping("/{id}/destination")
    public EndpointResponse setDestination(@AuthenticationPrincipal Jwt jwt, @PathVariable Long id,
            @Valid @RequestBody SetDestinationRequest request) {
        return endpointService.setDestination(userId(jwt), id, request.destinationUrl());
    }

    @DeleteMapping("/{id}/destination")
    public EndpointResponse clearDestination(@AuthenticationPrincipal Jwt jwt, @PathVariable Long id) {
        return endpointService.clearDestination(userId(jwt), id);
    }

    @PostMapping("/{id}/rotate-token")
    public CreatedEndpointResponse rotateToken(@AuthenticationPrincipal Jwt jwt, @PathVariable Long id) {
        return endpointService.rotateToken(userId(jwt), id);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@AuthenticationPrincipal Jwt jwt, @PathVariable Long id) {
        endpointService.delete(userId(jwt), id);
    }

    private static Long userId(Jwt jwt) {
        return Long.valueOf(jwt.getSubject());
    }
}
