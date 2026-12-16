package com.hooktrace.endpoint;

import java.util.HexFormat;
import java.util.List;
import com.hooktrace.common.exception.ResourceNotFoundException;
import com.hooktrace.common.security.OutboundUrlPolicy;
import com.hooktrace.security.TokenDigests;
import com.hooktrace.user.User;
import com.hooktrace.user.UserRepository;
import com.hooktrace.webhook.WebhookEventRepository;
import com.hooktrace.endpoint.EndpointDtos.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.UriComponentsBuilder;

@Service
public class WebhookEndpointService {
    private final WebhookEndpointRepository endpoints;
    private final UserRepository users;
    private final WebhookEventRepository events;
    private final String ingestBaseUrl;
    private final int maxPerUser;
    private final OutboundUrlPolicy destinationPolicy;

    public WebhookEndpointService(WebhookEndpointRepository endpoints, UserRepository users,
            @Value("${app.ingest.base-url}") String ingestBaseUrl,
            @Value("${app.endpoints.max-per-user:50}") int maxPerUser,
            OutboundUrlPolicy destinationPolicy,
            WebhookEventRepository events) {
        if (maxPerUser < 1) {
            throw new IllegalStateException("ENDPOINTS_MAX_PER_USER deve ser maior que zero.");
        }
        this.maxPerUser = maxPerUser;
        this.endpoints = endpoints;
        this.users = users;
        this.destinationPolicy = destinationPolicy;
        this.events = events;
        this.ingestBaseUrl = ingestBaseUrl.replaceAll("/+$", "");
    }

    @Transactional
    public CreatedEndpointResponse create(Long userId, CreateEndpointRequest request) {
        // Locking the owner row serializes parallel endpoint creation for this account.
        User owner = users.findByIdForUpdate(userId)
                .orElseThrow(() -> new ResourceNotFoundException("Usuário não encontrado."));
        if (endpoints.countByUser_Id(userId) >= maxPerUser) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Limite de endpoints atingido.");
        }

        String publicToken = TokenDigests.newOpaqueToken();
        WebhookEndpoint endpoint = endpoints.saveAndFlush(new WebhookEndpoint(
                owner,
                request.name().trim(),
                normalizeDescription(request.description()),
                hash(publicToken)
        ));
        return CreatedEndpointResponse.from(endpoint, captureUrl(publicToken));
    }

    /** Invalidates the old capture URL immediately without deleting captured events. */
    @Transactional
    public CreatedEndpointResponse rotateToken(Long userId, Long endpointId) {
        WebhookEndpoint endpoint = getOwnedEndpoint(userId, endpointId);
        String publicToken = TokenDigests.newOpaqueToken();
        endpoint.changePublicTokenHash(hash(publicToken));
        return CreatedEndpointResponse.from(endpoints.saveAndFlush(endpoint), captureUrl(publicToken));
    }

    private String captureUrl(String publicToken) {
        return UriComponentsBuilder.fromUriString(ingestBaseUrl)
                .pathSegment(publicToken).build().toUriString();
    }

    private static byte[] hash(String publicToken) {
        return HexFormat.of().parseHex(TokenDigests.sha256(publicToken));
    }

    @Transactional(readOnly = true)
    public List<EndpointResponse> list(Long userId) {
        return endpoints.findAllByUser_IdOrderByCreatedAtDesc(userId).stream()
                .map(EndpointResponse::from).toList();
    }

    @Transactional(readOnly = true)
    public EndpointResponse get(Long userId, Long endpointId) {
        return EndpointResponse.from(getOwnedEndpoint(userId, endpointId));
    }

    @Transactional
    public EndpointResponse update(Long userId, Long endpointId, UpdateEndpointRequest request) {
        WebhookEndpoint endpoint = getOwnedEndpoint(userId, endpointId);
        endpoint.update(request.name().trim(), normalizeDescription(request.description()), request.active());
        return EndpointResponse.from(endpoints.saveAndFlush(endpoint));
    }

    @Transactional
    public EndpointResponse setDestination(Long userId, Long endpointId, String destinationUrl) {
        WebhookEndpoint endpoint = getOwnedEndpoint(userId, endpointId);
        endpoint.setDestinationUrl(destinationPolicy.validate(destinationUrl).toASCIIString());
        return EndpointResponse.from(endpoints.saveAndFlush(endpoint));
    }

    @Transactional
    public EndpointResponse clearDestination(Long userId, Long endpointId) {
        WebhookEndpoint endpoint = getOwnedEndpoint(userId, endpointId);
        endpoint.setDestinationUrl(null);
        return EndpointResponse.from(endpoints.saveAndFlush(endpoint));
    }

    @Transactional
    public void delete(Long userId, Long endpointId) {
        // Serialize endpoint deletion with ingestion for this owner. Delete the
        // child events explicitly so the storage-accounting trigger can update
        // the aggregate before the endpoint row itself is removed.
        users.findByIdForUpdate(userId)
                .orElseThrow(() -> new ResourceNotFoundException("Usuário não encontrado."));
        WebhookEndpoint endpoint = getOwnedEndpoint(userId, endpointId);
        WebhookEventRepository.StorageUsage usage =
                events.findStorageUsageByEndpointAndOwner(endpointId, userId);
        int deletedEvents = events.deleteAllByEndpointId(endpointId);
        if (deletedEvents != usage.eventCount()) {
            throw new IllegalStateException(
                    "A quantidade de eventos removidos não corresponde ao agregado de armazenamento.");
        }
        events.decreaseStorageUsage(userId, usage.eventCount(), usage.payloadBytes());
        endpoints.delete(endpoint);
    }

    private WebhookEndpoint getOwnedEndpoint(Long userId, Long endpointId) {
        return endpoints.findByIdAndUser_Id(endpointId, userId)
                .orElseThrow(() -> new ResourceNotFoundException("Endpoint não encontrado."));
    }

    private static String normalizeDescription(String description) {
        return description == null || description.isBlank() ? null : description.trim();
    }
}
