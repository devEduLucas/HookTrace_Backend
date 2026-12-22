package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.time.Instant;
import java.util.UUID;

import com.hooktrace.security.RefreshToken;
import com.hooktrace.security.RefreshTokenRepository;
import com.hooktrace.security.TokenDigests;
import com.hooktrace.user.User;
import com.hooktrace.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;

/**
 * Regression coverage for the pessimistic-lock queries used during login
 * and refresh-token rotation. The native SQL deliberately uses the portable
 * "FOR UPDATE" form without an alias target.
 */
@SpringBootTest
class TiDbPessimisticLockCompatibilityTests {

    @Autowired
    private UserRepository users;

    @Autowired
    private RefreshTokenRepository refreshTokens;

    @Test
    @Transactional
    void shouldAcquireUserRowLockWithoutForUpdateAliasTarget() {
        String email = UUID.randomUUID() + "@tidb-lock.test";
        User saved = users.saveAndFlush(new User(
                "TiDB lock test",
                email,
                "not-a-real-password-hash"
        ));

        User locked = users.findByIdForUpdate(saved.getId()).orElseThrow();

        assertNotNull(locked);
        assertEquals(saved.getId(), locked.getId());
        assertEquals(email, locked.getEmail());
    }

    @Test
    @Transactional
    void shouldAcquireRefreshTokenRowLockWithoutForUpdateAliasTarget() {
        String email = UUID.randomUUID() + "@tidb-lock.test";
        User savedUser = users.saveAndFlush(new User(
                "TiDB refresh lock test",
                email,
                "not-a-real-password-hash"
        ));
        String tokenHash = TokenDigests.sha256(UUID.randomUUID().toString());
        Instant now = Instant.now();
        RefreshToken savedToken = refreshTokens.saveAndFlush(new RefreshToken(
                savedUser,
                tokenHash,
                UUID.randomUUID().toString(),
                now.plusSeconds(3600),
                now
        ));

        RefreshToken locked = refreshTokens.findByTokenHashForUpdate(tokenHash).orElseThrow();

        assertNotNull(locked);
        assertEquals(savedToken.getId(), locked.getId());
        assertEquals(savedUser.getId(), locked.getUser().getId());
    }
}
