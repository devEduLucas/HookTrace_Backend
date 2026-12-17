package com.hooktrace.webhook;

import com.hooktrace.common.exception.ResourceNotFoundException;
import com.hooktrace.user.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Serializes a user's ingestion quota check and event insert by locking the
 * owner row. The request body is read before this service is called, so slow
 * network clients do not hold a database connection while uploading.
 *
 * The byte quota deliberately measures raw webhook payload bytes. Headers and
 * ciphertext overhead are excluded and described as such in the API contract.
 */
@Service
public class WebhookEventStorageService {

    private final UserRepository users;
    private final WebhookEventRepository events;
    private final long maxEventsPerUser;
    private final long maxPayloadBytesPerUser;

    public WebhookEventStorageService(
            UserRepository users,
            WebhookEventRepository events,
            @Value("${app.ingest.storage-quota.max-events-per-user:100000}") long maxEventsPerUser,
            @Value("${app.ingest.storage-quota.max-payload-bytes-per-user:1073741824}") long maxPayloadBytesPerUser
    ) {
        if (maxEventsPerUser < 1 || maxPayloadBytesPerUser < 1) {
            throw new IllegalStateException("Os limites de armazenamento por usuário devem ser positivos.");
        }
        this.users = users;
        this.events = events;
        this.maxEventsPerUser = maxEventsPerUser;
        this.maxPayloadBytesPerUser = maxPayloadBytesPerUser;
    }

    @Transactional(isolation = Isolation.READ_COMMITTED)
    public long save(long ownerId, WebhookEventRepository.NewWebhookEvent event) {
        users.findByIdForUpdate(ownerId)
                .orElseThrow(() -> new ResourceNotFoundException("Usuário não encontrado."));

        WebhookEventRepository.StorageUsage usage = events.findStorageUsageByOwner(ownerId);
        long incomingPayloadBytes = event.contentLength();

        if (usage.eventCount() >= maxEventsPerUser
                || incomingPayloadBytes > maxPayloadBytesPerUser - usage.payloadBytes()) {
            throw new ResponseStatusException(
                    HttpStatus.INSUFFICIENT_STORAGE,
                    "O limite de armazenamento de eventos desta conta foi atingido. Exclua eventos antigos ou aguarde a retenção automática."
            );
        }

        long eventId = events.save(event);
        events.increaseStorageUsage(ownerId, 1, incomingPayloadBytes);
        return eventId;
    }
}
