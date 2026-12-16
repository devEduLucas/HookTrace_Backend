package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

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
