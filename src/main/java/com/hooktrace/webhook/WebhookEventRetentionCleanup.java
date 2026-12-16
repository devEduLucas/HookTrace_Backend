package com.hooktrace.webhook;

import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Applies the event retention policy in bounded batches. Replay attempts are
 * removed by the existing ON DELETE CASCADE foreign key.
 */
@Component
public class WebhookEventRetentionCleanup {

    private static final int BATCH_SIZE = 1000;
    private static final int MAX_BATCHES_PER_RUN = 100;

    private final JdbcTemplate jdbcTemplate;
    private final int retentionDays;

    public WebhookEventRetentionCleanup(
            JdbcTemplate jdbcTemplate,
            @Value("$" + "{app.data-retention.event-days:90}") int retentionDays
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.retentionDays = retentionDays;
    }

    @PostConstruct
    void validateConfiguration() {
        if (retentionDays < 0 || retentionDays > 36500) {
            throw new IllegalStateException("EVENT_RETENTION_DAYS deve estar entre 0 e 36500.");
        }
    }

    @Scheduled(cron = "0 17 4 * * *", zone = "UTC")
    public void purgeExpiredEventsOnSchedule() {
        purgeExpiredEvents();
    }

    public int purgeExpiredEvents() {
        if (retentionDays == 0) {
            return 0;
        }

        int totalDeleted = 0;
        for (int batch = 0; batch < MAX_BATCHES_PER_RUN; batch++) {
            int deleted = jdbcTemplate.update("""
                    DELETE FROM webhook_events
                     WHERE received_at < TIMESTAMPADD(DAY, ?, UTC_TIMESTAMP(6))
                     ORDER BY received_at ASC
                     LIMIT ?
                    """, -retentionDays, BATCH_SIZE);
            totalDeleted += deleted;
            if (deleted < BATCH_SIZE) {
                break;
            }
        }
        return totalDeleted;
    }
}
