package com.hooktrace.endpoint;

import java.util.HexFormat;
import java.util.List;
import com.hooktrace.common.exception.ResourceNotFoundException;
import com.hooktrace.security.TokenDigests;
import com.hooktrace.user.User;
import com.hooktrace.user.UserRepository;
import com.hooktrace.endpoint.EndpointDtos.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.util.UriComponentsBuilder;

@Service
public class WebhookEndpointService {
    private final WebhookEndpointRepository endpoints;
    private final UserRepository users;
    private final String ingestBaseUrl;

    public WebhookEndpointService(WebhookEndpointRepository endpoints, UserRepository users,
            @Value("${app.ingest.base-url:http://localhost:8080/api/v1/ingest}") String ingestBaseUrl) {
        this.endpoints = endpoints;
        this.users = users;
        this.ingestBaseUrl = ingestBaseUrl.replaceAll("/+$", "");
    }

    @Transactional
    public CreatedEndpointResponse create(Long userId, CreateEndpointRequest request) {
        User owner = users.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("Usuário não encontrado."));
        // The raw token is returned once; only its SHA-256 digest is persisted.
        String publicToken = TokenDigests.newOpaqueToken();
        byte[] tokenHash = HexFormat.of().parseHex(TokenDigests.sha256(publicToken));
        WebhookEndpoint endpoint = endpoints.saveAndFlush(new WebhookEndpoint(owner, request.name().trim(),
                normalizeDescription(request.description()), tokenHash));
        String captureUrl = UriComponentsBuilder.fromUriString(ingestBaseUrl)
                .pathSegment(publicToken).build().toUriString();
        return CreatedEndpointResponse.from(endpoint, captureUrl);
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
        return EndpointResponse.from(endpoints.save(endpoint));
    }

    @Transactional
    public void delete(Long userId, Long endpointId) {
        endpoints.delete(getOwnedEndpoint(userId, endpointId));
    }

    private WebhookEndpoint getOwnedEndpoint(Long userId, Long endpointId) {
        return endpoints.findByIdAndUser_Id(endpointId, userId)
                .orElseThrow(() -> new ResourceNotFoundException("Endpoint não encontrado."));
    }

    private static String normalizeDescription(String description) {
        return description == null || description.isBlank() ? null : description.trim();
    }
}
