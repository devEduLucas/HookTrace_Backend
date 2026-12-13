package com.hooktrace.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Database-backed rate limiting shared by all application instances.
 * Raw e-mail addresses and IP addresses are never persisted in the limiter table.
 */
@Service
public class AuthRateLimiter {

    private static final String UPSERT_SQL = """
            INSERT INTO auth_rate_limits
                (bucket_hash, failure_count, window_started_at, blocked_until, updated_at)
            VALUES (?, 1, UTC_TIMESTAMP(6), NULL, UTC_TIMESTAMP(6))
            ON DUPLICATE KEY UPDATE
                failure_count = CASE
                    WHEN window_started_at <= TIMESTAMPADD(SECOND, ?, UTC_TIMESTAMP(6)) THEN 1
                    ELSE failure_count + 1
                END,
                blocked_until = CASE
                    WHEN (
                        CASE
                            WHEN window_started_at <= TIMESTAMPADD(SECOND, ?, UTC_TIMESTAMP(6)) THEN 1
                            ELSE failure_count + 1
                        END
                    ) >= ? THEN TIMESTAMPADD(SECOND, ?, UTC_TIMESTAMP(6))
                    WHEN blocked_until <= UTC_TIMESTAMP(6) THEN NULL
                    ELSE blocked_until
                END,
                window_started_at = CASE
                    WHEN window_started_at <= TIMESTAMPADD(SECOND, ?, UTC_TIMESTAMP(6))
                    THEN UTC_TIMESTAMP(6)
                    ELSE window_started_at
                END,
                updated_at = UTC_TIMESTAMP(6)
            """;

    private final JdbcTemplate jdbcTemplate;
    private final byte[] hmacKey;

    @Value("${app.security.login.account.max-failures:5}")
    private int accountMaxFailures;

    @Value("${app.security.login.account.window:PT15M}")
    private Duration accountWindow;

    @Value("${app.security.login.account.block:PT15M}")
    private Duration accountBlock;

    @Value("${app.security.login.ip.max-failures:20}")
    private int ipMaxFailures;

    @Value("${app.security.login.ip.window:PT15M}")
    private Duration ipWindow;

    @Value("${app.security.login.ip.block:PT15M}")
    private Duration ipBlock;

    @Value("${app.security.password-reset.account.max-requests:3}")
    private int resetAccountMaxRequests;

    @Value("${app.security.password-reset.account.window:PT1H}")
    private Duration resetAccountWindow;

    @Value("${app.security.password-reset.account.block:PT1H}")
    private Duration resetAccountBlock;

    @Value("${app.security.password-reset.ip.max-requests:10}")
    private int resetIpMaxRequests;

    @Value("${app.security.password-reset.ip.window:PT1H}")
    private Duration resetIpWindow;

    @Value("${app.security.password-reset.ip.block:PT1H}")
    private Duration resetIpBlock;

    public AuthRateLimiter(
            JdbcTemplate jdbcTemplate,
            @Value("${app.jwt.secret}") String hmacSecret
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.hmacKey = hmacSecret.getBytes(StandardCharsets.UTF_8);
    }

    public void ensureLoginAllowed(String normalizedEmail, String ipAddress) {
        ensureAllowed(
                "login-account", normalizedEmail,
                accountMaxFailures, accountWindow, accountBlock
        );
        ensureAllowed("login-ip", safeIp(ipAddress), ipMaxFailures, ipWindow, ipBlock);
    }

    public void recordLoginFailure(String normalizedEmail, String ipAddress) {
        increment("login-account", normalizedEmail, accountMaxFailures, accountWindow, accountBlock);
        increment("login-ip", safeIp(ipAddress), ipMaxFailures, ipWindow, ipBlock);
    }

    public void clearLoginAccountFailures(String normalizedEmail) {
        jdbcTemplate.update(
                "DELETE FROM auth_rate_limits WHERE bucket_hash = ?",
                bucketHash("login-account", normalizedEmail)
        );
    }

    public void ensurePasswordResetAllowed(String normalizedEmail, String ipAddress) {
        ensureAllowed(
                "password-reset-account", normalizedEmail,
                resetAccountMaxRequests, resetAccountWindow, resetAccountBlock
        );
        ensureAllowed(
                "password-reset-ip", safeIp(ipAddress),
                resetIpMaxRequests, resetIpWindow, resetIpBlock
        );
    }

    public void recordPasswordResetRequest(String normalizedEmail, String ipAddress) {
        increment(
                "password-reset-account", normalizedEmail,
                resetAccountMaxRequests, resetAccountWindow, resetAccountBlock
        );
        increment(
                "password-reset-ip", safeIp(ipAddress),
                resetIpMaxRequests, resetIpWindow, resetIpBlock
        );
    }

    private void ensureAllowed(
            String scope,
            String identifier,
            int maxFailures,
            Duration window,
            Duration block
    ) {
        Instant blockedUntil = jdbcTemplate.query(
                "SELECT blocked_until FROM auth_rate_limits WHERE bucket_hash = ?",
                resultSet -> resultSet.next()
                        ? resultSet.getTimestamp("blocked_until") == null
                            ? null
                            : resultSet.getTimestamp("blocked_until").toInstant()
                        : null,
                bucketHash(scope, identifier)
        );

        if (blockedUntil != null && blockedUntil.isAfter(Instant.now())) {
            long seconds = Math.max(1, Duration.between(Instant.now(), blockedUntil).toSeconds());
            throw new RateLimitExceededException(seconds);
        }
    }

    private void increment(
            String scope,
            String identifier,
            int maxFailures,
            Duration window,
            Duration block
    ) {
        jdbcTemplate.update(
                UPSERT_SQL,
                bucketHash(scope, identifier),
                -Math.toIntExact(window.toSeconds()),
                -Math.toIntExact(window.toSeconds()),
                maxFailures,
                Math.toIntExact(block.toSeconds()),
                -Math.toIntExact(window.toSeconds())
        );
    }

    private String bucketHash(String scope, String identifier) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacKey, "HmacSHA256"));
            byte[] digest = mac.doFinal(
                    (scope + ":" + identifier).getBytes(StandardCharsets.UTF_8)
            );
            return HexFormat.of().formatHex(digest);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Não foi possível calcular a chave de rate limit.", exception);
        }
    }

    private static String safeIp(String ipAddress) {
        return ipAddress == null || ipAddress.isBlank() ? "unknown" : ipAddress;
    }
}
