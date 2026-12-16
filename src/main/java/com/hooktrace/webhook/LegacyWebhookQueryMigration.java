package com.hooktrace.webhook;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Converts query strings written in plaintext by earlier releases and masks
 * query credentials stored in historical Replay destination URLs. Runs after
 * Flyway at startup and processes bounded batches without holding one large
 * database transaction.
 */
@Component
public class LegacyWebhookQueryMigration implements ApplicationRunner {

    private static final Logger LOGGER = LoggerFactory.getLogger(LegacyWebhookQueryMigration.class);
    private static final int BATCH_SIZE = 500;
    private static final String MIGRATION_KEY = "encrypted-webhook-query-strings-v1";

    private final JdbcTemplate jdbcTemplate;
    private final QueryStringEncryptionService queryEncryption;

    public LegacyWebhookQueryMigration(
            JdbcTemplate jdbcTemplate,
            QueryStringEncryptionService queryEncryption
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.queryEncryption = queryEncryption;
    }

    @Override
    public void run(ApplicationArguments args) {
        Integer completed = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM hooktrace_data_migrations WHERE migration_key = ?",
                Integer.class,
                MIGRATION_KEY
        );
        if (completed != null && completed > 0) {
            return;
        }

        int migratedQueries = encryptLegacyQueries();
        int sanitizedReplayUrls = sanitizeLegacyReplayUrls();
        jdbcTemplate.update(
                "INSERT IGNORE INTO hooktrace_data_migrations (migration_key, completed_at) VALUES (?, UTC_TIMESTAMP(6))",
                MIGRATION_KEY
        );
        if (migratedQueries > 0 || sanitizedReplayUrls > 0) {
            LOGGER.info("Completed legacy query protection: {} event queries encrypted, {} Replay URLs masked.",
                    migratedQueries, sanitizedReplayUrls);
        }
    }

    int encryptLegacyQueries() {
        int migrated = 0;
        while (true) {
            List<LegacyQuery> batch = jdbcTemplate.query("""
                    SELECT id, raw_query_string
                      FROM webhook_events
                     WHERE raw_query_string IS NOT NULL
                       AND raw_query_ciphertext IS NULL
                     ORDER BY id
                     LIMIT ?
                    """, (resultSet, rowNumber) ->
                    new LegacyQuery(resultSet.getLong("id"), resultSet.getString("raw_query_string")),
                    BATCH_SIZE);
            if (batch.isEmpty()) {
                return migrated;
            }

            for (LegacyQuery row : batch) {
                int updated = jdbcTemplate.update("""
                        UPDATE webhook_events
                           SET raw_query_ciphertext = ?, raw_query_string = NULL
                         WHERE id = ?
                           AND raw_query_ciphertext IS NULL
                           AND raw_query_string = ?
                        """, queryEncryption.encrypt(row.rawQuery()), row.id(), row.rawQuery());
                migrated += updated;
            }
        }
    }

    int sanitizeLegacyReplayUrls() {
        int sanitized = 0;
        long lastId = 0;
        while (true) {
            List<LegacyReplayUrl> batch = jdbcTemplate.query("""
                    SELECT id, destination_url
                      FROM replay_attempts
                     WHERE id > ?
                       AND INSTR(destination_url, '?') > 0
                     ORDER BY id
                     LIMIT ?
                    """, (resultSet, rowNumber) ->
                    new LegacyReplayUrl(resultSet.getLong("id"), resultSet.getString("destination_url")),
                    lastId, BATCH_SIZE);
            if (batch.isEmpty()) {
                return sanitized;
            }

            for (LegacyReplayUrl row : batch) {
                lastId = Math.max(lastId, row.id());
                String masked = QueryStringMasker.maskUrl(row.destinationUrl());
                if (!masked.equals(row.destinationUrl())) {
                    sanitized += jdbcTemplate.update(
                            "UPDATE replay_attempts SET destination_url = ? WHERE id = ?",
                            masked, row.id());
                }
            }
        }
    }

    private record LegacyQuery(long id, String rawQuery) {
    }

    private record LegacyReplayUrl(long id, String destinationUrl) {
    }
}
