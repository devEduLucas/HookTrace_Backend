package com.hooktrace.endpoint;

import java.time.Instant;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public final class EndpointDtos {
    private EndpointDtos() {}

    public record CreateEndpointRequest(
            @NotBlank @Size(max = 120) String name,
            @Size(max = 500) String description
    ) {}

    public record SetDestinationRequest(@NotBlank @Size(max = 2048) String destinationUrl) {}

    public record UpdateEndpointRequest(
            @NotBlank @Size(max = 120) String name,
            @Size(max = 500) String description,
            @NotNull Boolean active
    ) {}

    public record EndpointResponse(Long id, String name, String description, boolean active,
                                   String destinationUrl, Instant createdAt, Instant updatedAt) {
        static EndpointResponse from(WebhookEndpoint endpoint) {
            return new EndpointResponse(endpoint.getId(), endpoint.getName(), endpoint.getDescription(),
                    endpoint.isActive(), endpoint.getDestinationUrl(), endpoint.getCreatedAt(), endpoint.getUpdatedAt());
        }
    }

    public record CreatedEndpointResponse(Long id, String name, String description, boolean active,
                                          String captureUrl, Instant createdAt) {
        static CreatedEndpointResponse from(WebhookEndpoint endpoint, String captureUrl) {
            return new CreatedEndpointResponse(endpoint.getId(), endpoint.getName(), endpoint.getDescription(),
                    endpoint.isActive(), captureUrl, endpoint.getCreatedAt());
        }
    }
}
