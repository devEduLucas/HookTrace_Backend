package com.hooktrace.security;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.hooktrace.common.exception.ResourceNotFoundException;
import com.hooktrace.user.User;
import com.hooktrace.user.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RefreshTokenService {

    private final RefreshTokenRepository repository;
    private final UserRepository users;
    private final Duration expiration;

    public RefreshTokenService(
            RefreshTokenRepository repository,
            UserRepository users,
            @Value("${app.auth.refresh-token-expiration:PT720H}") Duration expiration
    ) {
        if (expiration.isZero() || expiration.isNegative()) {
            throw new IllegalArgumentException("REFRESH_TOKEN_EXPIRATION deve ser maior que zero.");
        }
        this.repository = repository;
        this.users = users;
        this.expiration = expiration;
    }

    @Transactional
    public IssuedRefreshToken issue(User user) {
        // Use the same account-first lock order as rotation and password changes.
        User lockedUser = users.findByIdForUpdate(user.getId())
                .orElseThrow(() -> new ResourceNotFoundException("Usuário não encontrado."));

        Instant now = Instant.now();
        String rawToken = TokenDigests.newOpaqueToken();
        String familyId = UUID.randomUUID().toString();
        repository.save(new RefreshToken(
                lockedUser,
                TokenDigests.sha256(rawToken),
                familyId,
                now.plus(expiration),
                now
        ));
        return new IssuedRefreshToken(rawToken, expiration.toSeconds());
    }

    /**
     * All session mutations acquire locks in the same order: User, then token.
     * This serializes simultaneous refresh, logout and password-reset operations.
     */
    @Transactional
    public RotationResult rotate(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) return RotationResult.invalid();

        String tokenHash = TokenDigests.sha256(rawToken);
        Optional<Long> ownerId = repository.findUserIdByTokenHash(tokenHash);
        if (ownerId.isEmpty()) return RotationResult.invalid();

        Optional<User> lockedUser = users.findByIdForUpdate(ownerId.get());
        if (lockedUser.isEmpty()) return RotationResult.invalid();

        Optional<RefreshToken> found = repository.findByTokenHashForUpdate(tokenHash);
        if (found.isEmpty()) return RotationResult.invalid();

        RefreshToken current = found.get();
        User owner = lockedUser.get();
        if (!current.getUser().getId().equals(owner.getId())) return RotationResult.invalid();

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
                owner,
                TokenDigests.sha256(nextRawToken),
                current.getFamilyId(),
                now.plus(expiration),
                now
        ));

        return new RotationResult(
                true,
                owner.getId(),
                new IssuedRefreshToken(nextRawToken, expiration.toSeconds())
        );
    }

    @Transactional
    public void revokeFamilyForUser(String rawToken, Long userId) {
        if (rawToken == null || rawToken.isBlank()) return;

        Optional<User> owner = users.findByIdForUpdate(userId);
        if (owner.isEmpty()) return;

        repository.findByTokenHashForUpdate(TokenDigests.sha256(rawToken))
                .filter(token -> token.getUser().getId().equals(userId))
                .ifPresent(token -> repository.revokeFamily(token.getFamilyId(), Instant.now()));
    }

    @Transactional
    public void revokeAllForUser(Long userId) {
        if (users.findByIdForUpdate(userId).isPresent()) {
            repository.revokeAllForUser(userId, Instant.now());
        }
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
