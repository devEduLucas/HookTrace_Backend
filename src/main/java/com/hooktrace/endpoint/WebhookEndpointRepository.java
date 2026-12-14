package com.hooktrace.endpoint;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface WebhookEndpointRepository extends JpaRepository<WebhookEndpoint, Long> {
    List<WebhookEndpoint> findAllByUser_IdOrderByCreatedAtDesc(Long userId);
    Optional<WebhookEndpoint> findByIdAndUser_Id(Long id, Long userId);
    boolean existsByIdAndUser_Id(Long id, Long userId);
    long countByUser_Id(Long userId);
    Optional<WebhookEndpoint> findByPublicTokenHashAndActiveTrue(byte[] publicTokenHash);
}
