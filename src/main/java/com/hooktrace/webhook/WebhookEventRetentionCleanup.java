package com.hooktrace.webhook;

import java.util.concurrent.atomic.AtomicLong;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Applies the event retention policy in bounded batches. Replay attempts are
 * removed by the existing ON DELETE CASCADE foreign key.
 *
 * Pending expired records and deletions are exposed through Micrometer so an
 * operator can alert when one daily run cannot keep up with the incoming data.
 */
@Component
public class WebhookEventRetentionCleanup {

    private static final Logger LOGGER = LoggerFactory.getLogger(WebhookEventRetentionCleanup.class);
    private static final int BATCH_SIZE = 1000;
    private static final int MAX_BATCHES_PER_RUN = 100;

    private final JdbcTemplate jdbcTemplate;
    private final MeterRegistry meterRegistry;
    private final int retentionDays;
    private final AtomicLong pendingExpiredEvents = new AtomicLong();
    private final Counter deletedEventsCounter;

    public WebhookEventRetentionCleanup(
            JdbcTemplate jdbcTemplate,
            MeterRegistry meterRegistry,
            @Value("$" + "{app.data-retention.event-days:90}") int retentionDays
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.meterRegistry = meterRegistry;
        this.retentionDays = retentionDays;
        this.deletedEventsCounter = Counter.builder("hooktrace.retention.expired.events.deleted")
                .description("Total webhook events removed by the configured retention policy.")
                .register(meterRegistry);
        Gauge.builder("hooktrace.retention.expired.events.pending",
                        pendingExpiredEvents, AtomicLong::get)
                .description("Number of webhook events older than the retention window awaiting deletion.")
                .register(meterRegistry);
    }

    @PostConstruct
    void validateConfiguration() {
        if (retentionDays < 0 || retentionDays > 36500) {
            throw new IllegalStateException("EVENT_RETENTION_DAYS deve estar entre 0 e 36500.");
        }
        pendingExpiredEvents.set(countExpiredEvents());
    }

    @Scheduled(cron = "0 17 4 * * *", zone = "UTC")
    public void purgeExpiredEventsOnSchedule() {
        purgeExpiredEvents();
    }

    public int purgeExpiredEvents() {
        if (retentionDays == 0) {
            pendingExpiredEvents.set(0);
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

        if (totalDeleted > 0) {
            deletedEventsCounter.increment(totalDeleted);
        }
        long remaining = countExpiredEvents();
        pendingExpiredEvents.set(remaining);
        if (remaining > 0) {
            LOGGER.warn("Webhook event retention has {} expired events remaining after the bounded cleanup run.",
                    remaining);
        }
        return totalDeleted;
    }

    public long pendingExpiredEvents() {
        return pendingExpiredEvents.get();
    }

    private long countExpiredEvents() {
        if (retentionDays == 0) {
            return 0;
        }
        Long count = jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                  FROM webhook_events
                 WHERE received_at < TIMESTAMPADD(DAY, ?, UTC_TIMESTAMP(6))
                """, Long.class, -retentionDays);
        return count == null ? 0 : count;
    }
}
