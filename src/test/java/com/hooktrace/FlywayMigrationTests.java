package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

@SpringBootTest
class FlywayMigrationTests {

    private static final List<String> REQUIRED_TABLES = List.of(
            "users",
            "webhook_endpoints",
            "webhook_events",
            "webhook_user_storage_usage",
            "replay_attempts",
            "auth_rate_limits",
            "refresh_tokens",
            "password_reset_tokens"
    );

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void shouldCreateCoreAndAuthenticationSecurityTables() {
        List<String> existingTables = jdbcTemplate.queryForList(
                """
                SELECT table_name
                FROM information_schema.tables
                WHERE table_schema = DATABASE()
                """,
                String.class
        );

        assertTrue(
                existingTables.containsAll(REQUIRED_TABLES),
                () -> "Flyway did not create all required tables. Existing tables: " + existingTables
        );
    }


    @Test
    void shouldMaintainStorageUsageAggregatesWithInsertAndDeleteTriggers() {
        Integer triggerCount = jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                  FROM information_schema.triggers
                 WHERE trigger_schema = DATABASE()
                   AND trigger_name IN (
                       'trg_webhook_events_storage_after_insert',
                       'trg_webhook_events_storage_after_delete'
                   )
                """, Integer.class);
        assertEquals(2, triggerCount);
    }

    @Test
    void shouldStoreReplayDestinationUrlsAsMediumTextToAllowMaskingExpansion() {
        String columnType = jdbcTemplate.queryForObject(
                """
                SELECT column_type
                  FROM information_schema.columns
                 WHERE table_schema = DATABASE()
                   AND table_name = 'replay_attempts'
                   AND column_name = 'destination_url'
                """,
                String.class
        );
        assertEquals("mediumtext", columnType.toLowerCase(java.util.Locale.ROOT));
    }

    @Test
    void shouldBackfillExistingEventsIntoThePerUserStorageAggregate() {
        String email = UUID.randomUUID() + "@storage-migration.test";
        jdbcTemplate.update("""
                INSERT INTO users (name, email, password_hash)
                VALUES ('Migration test', ?, 'not-a-login-password')
                """, email);
        Long userId = jdbcTemplate.queryForObject(
                "SELECT id FROM users WHERE email = ?", Long.class, email);

        String tokenHash = UUID.randomUUID().toString().replace("-", "");
        jdbcTemplate.update("""
                INSERT INTO webhook_endpoints (user_id, name, public_token_hash)
                VALUES (?, 'Legacy endpoint', UNHEX(?))
                """, userId, tokenHash);
        Long endpointId = jdbcTemplate.queryForObject(
                "SELECT id FROM webhook_endpoints WHERE user_id = ?", Long.class, userId);

        jdbcTemplate.update("""
                INSERT INTO webhook_events (endpoint_id, http_method, content_length)
                VALUES (?, 'POST', 7), (?, 'PUT', 4)
                """, endpointId, endpointId);

        assertStorageUsage(userId, 2, 11);

        // Recreate a missing aggregate from existing event rows, matching the
        // V7 backfill query used during deployments upgrading an older schema.
        jdbcTemplate.update("DELETE FROM webhook_user_storage_usage WHERE user_id = ?", userId);
        jdbcTemplate.update("""
                INSERT INTO webhook_user_storage_usage (user_id, event_count, payload_bytes)
                SELECT endpoint.user_id,
                       COUNT(*),
                       COALESCE(SUM(event.content_length), 0)
                  FROM webhook_events event
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE endpoint.user_id = ?
                 GROUP BY endpoint.user_id
                """, userId);

        assertStorageUsage(userId, 2, 11);

        jdbcTemplate.update("DELETE FROM webhook_events WHERE endpoint_id = ?", endpointId);
        jdbcTemplate.update("DELETE FROM webhook_endpoints WHERE id = ?", endpointId);
        jdbcTemplate.update("DELETE FROM users WHERE id = ?", userId);
    }

    private void assertStorageUsage(long userId, long expectedEvents, long expectedBytes) {
        List<Long> usage = jdbcTemplate.queryForList("""
                SELECT event_count, payload_bytes
                  FROM webhook_user_storage_usage
                 WHERE user_id = ?
                """, Long.class, userId);
        assertEquals(expectedEvents, usage.get(0));
        Long payloadBytes = jdbcTemplate.queryForObject("""
                SELECT payload_bytes
                  FROM webhook_user_storage_usage
                 WHERE user_id = ?
                """, Long.class, userId);
        assertEquals(expectedBytes, payloadBytes);
    }

    @Test
    void shouldAddReplayResponseTruncationColumn() {
        Integer columnCount = jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM information_schema.columns
                WHERE table_schema = DATABASE()
                  AND table_name = 'replay_attempts'
                  AND column_name = 'response_body_truncated'
                """,
                Integer.class
        );
        assertEquals(1, columnCount);
    }

    @Test
    void shouldAddRawQueryAndEncryptedHeadersColumnsToWebhookEvents() {
        Integer columnCount = jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*)
                FROM information_schema.columns
                WHERE table_schema = DATABASE()
                  AND table_name = 'webhook_events'
                  AND column_name IN ('raw_query_string', 'sensitive_headers_ciphertext')
                """,
                Integer.class
        );
        assertEquals(2, columnCount);
    }
}
