package com.hooktrace.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * MySQL-backed limiter shared by application instances.
 * Identifiers are HMACed before persistence; raw e-mails and IPs are never stored.
 */
@Service
public class AuthRateLimiter {

    /*
     * MySQL evaluates duplicate-key assignments from left to right. Assign
     * blocked_until first so the threshold check reads the prior failure_count.
     */
    private static final String UPSERT_SQL = """
            INSERT INTO auth_rate_limits
                (bucket_hash, failure_count, window_started_at, blocked_until, updated_at)
            VALUES (?, 1, UTC_TIMESTAMP(6),
                    CASE WHEN ? <= 1 THEN TIMESTAMPADD(SECOND, ?, UTC_TIMESTAMP(6)) ELSE NULL END,
                    UTC_TIMESTAMP(6))
            ON DUPLICATE KEY UPDATE
                blocked_until = CASE
                    WHEN window_started_at <= TIMESTAMPADD(SECOND, ?, UTC_TIMESTAMP(6)) THEN
                        CASE WHEN 1 >= ? THEN TIMESTAMPADD(SECOND, ?, UTC_TIMESTAMP(6)) ELSE NULL END
                    WHEN failure_count + 1 >= ? THEN TIMESTAMPADD(SECOND, ?, UTC_TIMESTAMP(6))
                    WHEN blocked_until IS NOT NULL AND blocked_until <= UTC_TIMESTAMP(6) THEN NULL
                    ELSE blocked_until
                END,
                failure_count = CASE
                    WHEN window_started_at <= TIMESTAMPADD(SECOND, ?, UTC_TIMESTAMP(6)) THEN 1
                    ELSE failure_count + 1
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
    @Value("${app.security.register.ip.max-requests:20}")
    private int registerIpMaxRequests;
    @Value("${app.security.register.ip.window:PT1H}")
    private Duration registerIpWindow;
    @Value("${app.ingest.rate-limit.max-requests:120}")
    private int ingestMaxRequests;
    @Value("${app.ingest.rate-limit.window:PT1M}")
    private Duration ingestWindow;
    @Value("${app.replay.rate-limit.max-requests:10}")
    private int replayMaxRequests;
    @Value("${app.replay.rate-limit.window:PT1M}")
    private Duration replayWindow;

    public AuthRateLimiter(
            JdbcTemplate jdbcTemplate,
            @Value("${app.jwt.secret}") String jwtSecret
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.hmacKey = deriveKey(jwtSecret);
    }

    @PostConstruct
    void validateConfiguration() {
        validateLimit("LOGIN_ACCOUNT_MAX_FAILURES", accountMaxFailures, accountWindow, accountBlock);
        validateLimit("LOGIN_IP_MAX_FAILURES", ipMaxFailures, ipWindow, ipBlock);
        validateLimit("PASSWORD_RESET_ACCOUNT_MAX_REQUESTS",
                resetAccountMaxRequests, resetAccountWindow, resetAccountBlock);
        validateLimit("PASSWORD_RESET_IP_MAX_REQUESTS", resetIpMaxRequests, resetIpWindow, resetIpBlock);
        validateLimit("REGISTER_IP_MAX_REQUESTS", registerIpMaxRequests, registerIpWindow, registerIpWindow);
        validateLimit("INGESTION_RATE_LIMIT_MAX_REQUESTS", ingestMaxRequests, ingestWindow, ingestWindow);
        validateLimit("REPLAY_RATE_LIMIT_MAX_REQUESTS", replayMaxRequests, replayWindow, replayWindow);
    }

    /**
     * The whole check/increment/check sequence is serialized by the MySQL row
     * lock acquired by the upsert. The extra threshold slot means exactly the
     * configured number of requests are accepted; the next one receives 429.
     * noRollbackFor preserves the counter and its block when 429 is returned.
     */
    @Transactional(noRollbackFor = RateLimitExceededException.class)
    public void consumeRegistration(String ipAddress) {
        consume("register-ip", safeIp(ipAddress), registerIpMaxRequests, registerIpWindow);
    }

    @Transactional(noRollbackFor = RateLimitExceededException.class)
    public void consumeIngestion(long endpointId) {
        consume("ingest-endpoint", Long.toString(endpointId), ingestMaxRequests, ingestWindow);
    }

    @Transactional(noRollbackFor = RateLimitExceededException.class)
    public void consumeReplay(long userId) {
        consume("replay-user", Long.toString(userId), replayMaxRequests, replayWindow);
    }

    private void consume(String scope, String identifier, int maxRequests, Duration window) {
        consume(scope, identifier, maxRequests, window, window);
    }

    private void consume(
            String scope, String identifier, int maxRequests, Duration window, Duration block
    ) {
        ensureAllowed(scope, identifier);
        increment(scope, identifier, Math.addExact(maxRequests, 1), window, block);
        // Re-check after the serialized upsert. This prevents parallel requests
        // that all passed the first check from exceeding the configured quota.
        ensureAllowed(scope, identifier);
    }

    public void ensureLoginAllowed(String normalizedEmail, String ipAddress) {
        ensureAllowed("login-account", normalizedEmail);
        ensureAllowed("login-ip", safeIp(ipAddress));
    }

    /**
     * Consumes the failed-login slots with the same serialized check/increment/
     * check operation used by other limits. This is important for the shared IP
     * bucket: requests against different accounts do not share an account lock.
     */
    @Transactional(noRollbackFor = RateLimitExceededException.class)
    public void recordLoginFailure(String normalizedEmail, String ipAddress) {
        // Always account for the request in the shared IP bucket first. If the
        // per-account bucket blocks this attempt, the IP counter must still see it.
        consume("login-ip", safeIp(ipAddress), ipMaxFailures, ipWindow, ipBlock);
        consume("login-account", normalizedEmail, accountMaxFailures, accountWindow, accountBlock);
    }

    public void clearLoginAccountFailures(String normalizedEmail) {
        jdbcTemplate.update(
                "DELETE FROM auth_rate_limits WHERE bucket_hash = ?",
                bucketHash("login-account", normalizedEmail)
        );
    }

    public void ensurePasswordResetAllowed(String normalizedEmail, String ipAddress) {
        ensureAllowed("password-reset-account", normalizedEmail);
        ensureAllowed("password-reset-ip", safeIp(ipAddress));
    }

    public void recordPasswordResetRequest(String normalizedEmail, String ipAddress) {
        consume("password-reset-account", normalizedEmail,
                resetAccountMaxRequests, resetAccountWindow, resetAccountBlock);
        consume("password-reset-ip", safeIp(ipAddress),
                resetIpMaxRequests, resetIpWindow, resetIpBlock);
    }

    private void ensureAllowed(String scope, String identifier) {
        Long secondsLeft = jdbcTemplate.query(
                """
                SELECT GREATEST(1, TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(6), blocked_until))
                  FROM auth_rate_limits
                 WHERE bucket_hash = ?
                   AND blocked_until > UTC_TIMESTAMP(6)
                """,
                resultSet -> resultSet.next() ? resultSet.getLong(1) : null,
                bucketHash(scope, identifier)
        );

        if (secondsLeft != null) {
            throw new RateLimitExceededException(secondsLeft);
        }
    }

    private void increment(
            String scope,
            String identifier,
            int maxFailures,
            Duration window,
            Duration block
    ) {
        int windowSeconds = Math.toIntExact(window.toSeconds());
        int blockSeconds = Math.toIntExact(block.toSeconds());
        jdbcTemplate.update(
                UPSERT_SQL,
                bucketHash(scope, identifier),
                maxFailures,
                blockSeconds,
                -windowSeconds,
                maxFailures,
                blockSeconds,
                maxFailures,
                blockSeconds,
                -windowSeconds,
                -windowSeconds
        );
    }

    private String bucketHash(String scope, String identifier) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacKey, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(
                    (scope + ":" + identifier).getBytes(StandardCharsets.UTF_8)
            ));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Não foi possível calcular a chave de rate limit.", exception);
        }
    }

    private static byte[] deriveKey(String jwtSecret) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(jwtSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return mac.doFinal("hooktrace:auth-rate-limiter:v1".getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Não foi possível derivar a chave de rate limit.", exception);
        }
    }

    private static void validateLimit(String name, int attempts, Duration window, Duration block) {
        if (attempts < 1 || window == null || window.toSeconds() < 1
                || block == null || block.toSeconds() < 1) {
            throw new IllegalStateException(name + " e as durações de rate limit devem ser positivas (>= 1s).");
        }
        try {
            Math.addExact(attempts, 1);
            Math.toIntExact(window.toSeconds());
            Math.toIntExact(block.toSeconds());
        } catch (ArithmeticException exception) {
            throw new IllegalStateException(name + " possui um limite ou duração acima do suportado.", exception);
        }
    }

    private static String safeIp(String ipAddress) {
        return ipAddress == null || ipAddress.isBlank() ? "unknown" : ipAddress;
    }
}
