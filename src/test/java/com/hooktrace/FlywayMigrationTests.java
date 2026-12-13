package com.hooktrace;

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
}
