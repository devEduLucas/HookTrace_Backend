package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.UUID;

import com.hooktrace.security.AuthRateLimiter;
import com.hooktrace.security.RateLimitExceededException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = {
        "app.security.login.account.max-failures=1",
        "app.security.login.account.window=PT15M",
        "app.security.login.account.block=PT15M",
        "app.security.login.ip.max-failures=2",
        "app.security.login.ip.window=PT15M",
        "app.security.login.ip.block=PT15M"
})
class LoginRateLimitBoundaryTests {

    @Autowired
    private AuthRateLimiter rateLimiter;

    @Test
    void shouldCountFailuresInSharedIpBucketEvenAfterAccountBucketBlocks() {
        String account = "rate-limit-" + UUID.randomUUID() + "@hooktrace.test";
        String ipAddress = "198.51.100." + (1 + Math.floorMod(UUID.randomUUID().hashCode(), 200));

        assertThrows(RateLimitExceededException.class,
                () -> rateLimiter.recordLoginFailure(account, ipAddress));
        assertThrows(RateLimitExceededException.class,
                () -> rateLimiter.recordLoginFailure(account, ipAddress));

        // The third failure exceeds the shared IP threshold. With the old
        // account-first order, the blocked account prevented this bucket update.
        assertThrows(RateLimitExceededException.class,
                () -> rateLimiter.recordLoginFailure(account, ipAddress));
        assertThrows(RateLimitExceededException.class,
                () -> rateLimiter.ensureAllowed("login-ip", ipAddress));
    }
}
