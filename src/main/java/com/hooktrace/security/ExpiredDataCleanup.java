package com.hooktrace.security;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Remove expired authentication tokens and stale rate-limit buckets.
 * Revoked refresh tokens are retained until expiry to detect reuse.
 */
@Component
public class ExpiredDataCleanup {

    private final JdbcTemplate jdbcTemplate;

    public ExpiredDataCleanup(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Scheduled(cron = "0 17 3 * * *", zone = "UTC")
    public void purge() {
        jdbcTemplate.update("DELETE FROM refresh_tokens WHERE expires_at < UTC_TIMESTAMP(6)");
        jdbcTemplate.update("DELETE FROM password_reset_tokens WHERE expires_at < UTC_TIMESTAMP(6)");
        jdbcTemplate.update("""
                DELETE FROM auth_rate_limits
                 WHERE updated_at < TIMESTAMPADD(DAY, -7, UTC_TIMESTAMP(6))
                   AND (blocked_until IS NULL OR blocked_until < UTC_TIMESTAMP(6))
                """);
    }
}
