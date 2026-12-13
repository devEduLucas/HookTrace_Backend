package com.hooktrace.security;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.hooktrace.user.User;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RefreshTokenService {

    private final RefreshTokenRepository repository;
    private final Duration expiration;

    public RefreshTokenService(
            RefreshTokenRepository repository,
            @Value("${app.auth.refresh-token-expiration:PT720H}") Duration expiration
    ) {
        if (expiration.isZero() || expiration.isNegative()) {
            throw new IllegalArgumentException("REFRESH_TOKEN_EXPIRATION deve ser maior que zero.");
        }
        this.repository = repository;
        this.expiration = expiration;
    }

    @Transactional
    public IssuedRefreshToken issue(User user) {
        Instant now = Instant.now();
        String rawToken = TokenDigests.newOpaqueToken();
        String familyId = UUID.randomUUID().toString();
        repository.save(new RefreshToken(
                user,
                TokenDigests.sha256(rawToken),
                familyId,
                now.plus(expiration),
                now
        ));
        return new IssuedRefreshToken(rawToken, expiration.toSeconds());
    }

    /**
     * Rotation is serialized by a pessimistic lock. Reusing a revoked token
     * revokes every token in its family, including the latest descendant.
     */
    @Transactional
    public RotationResult rotate(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            return RotationResult.invalid();
        }

        Optional<RefreshToken> found = repository.findByTokenHashForUpdate(
                TokenDigests.sha256(rawToken)
        );
        if (found.isEmpty()) {
            return RotationResult.invalid();
        }

        RefreshToken current = found.get();
        Instant now = Instant.now();

        if (current.getRevokedAt() != null) {
            repository.revokeFamily(current.getFamilyId(), now);
            return RotationResult.invalid();
        }

        if (current.isExpired(now)) {
            current.revoke(now);
            return RotationResult.invalid();
        }

        current.revoke(now);
        String nextRawToken = TokenDigests.newOpaqueToken();
        repository.save(new RefreshToken(
                current.getUser(),
                TokenDigests.sha256(nextRawToken),
                current.getFamilyId(),
                now.plus(expiration),
                now
        ));

        return new RotationResult(
                true,
                current.getUser().getId(),
                new IssuedRefreshToken(nextRawToken, expiration.toSeconds())
        );
    }

    @Transactional
    public void revokeFamilyForUser(String rawToken, Long userId) {
        if (rawToken == null || rawToken.isBlank()) {
            return;
        }

        repository.findByTokenHashForUpdate(TokenDigests.sha256(rawToken))
                .filter(token -> token.getUser().getId().equals(userId))
                .ifPresent(token -> repository.revokeFamily(token.getFamilyId(), Instant.now()));
    }

    @Transactional
    public void revokeAllForUser(Long userId) {
        repository.revokeAllForUser(userId, Instant.now());
    }

    public record IssuedRefreshToken(String value, long expiresInSeconds) {
    }

    public record RotationResult(
            boolean valid,
            Long userId,
            IssuedRefreshToken refreshToken
    ) {
        public static RotationResult invalid() {
            return new RotationResult(false, null, null);
        }
    }
}
