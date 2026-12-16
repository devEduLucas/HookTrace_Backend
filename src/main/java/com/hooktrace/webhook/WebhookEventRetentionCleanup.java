package com.hooktrace.webhook;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import com.hooktrace.user.UserRepository;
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
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Applies the event retention policy in bounded transactions. Replay attempts
 * are removed by the existing ON DELETE CASCADE foreign key.
 *
 * Storage aggregates are adjusted explicitly in the same transaction as each
 * deletion batch; this does not require database triggers or elevated MySQL
 * privileges. User rows are locked in sorted order, matching ingestion and
 * explicit delete paths.
 */
@Component
public class WebhookEventRetentionCleanup {

    private static final Logger LOGGER = LoggerFactory.getLogger(WebhookEventRetentionCleanup.class);
    private static final int BATCH_SIZE = 1000;
    private static final int MAX_BATCHES_PER_RUN = 100;

    private final JdbcTemplate jdbcTemplate;
    private final UserRepository users;
    private final WebhookEventRepository events;
    private final TransactionTemplate transactionTemplate;
    private final int retentionDays;
    private final AtomicLong pendingExpiredEvents = new AtomicLong();
    private final Counter deletedEventsCounter;

    public WebhookEventRetentionCleanup(
            JdbcTemplate jdbcTemplate,
            UserRepository users,
            WebhookEventRepository events,
            PlatformTransactionManager transactionManager,
            MeterRegistry meterRegistry,
            @Value("$" + "{app.data-retention.event-days:90}") int retentionDays
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.users = users;
        this.events = events;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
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
            Integer deleted = transactionTemplate.execute(status -> purgeExpiredBatch());
            int deletedCount = deleted == null ? 0 : deleted;
            totalDeleted += deletedCount;
            if (deletedCount < BATCH_SIZE) {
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

    private int purgeExpiredBatch() {
        List<WebhookEventRepository.ExpiredEventRow> candidates =
                events.findExpiredEventBatch(retentionDays, BATCH_SIZE);
        if (candidates.isEmpty()) {
            return 0;
        }

        // Lock owners in deterministic order before locking event rows. This
        // serializes retention with ingestion and explicit deletion and avoids
        // acquiring shared owner locks in opposite orders.
        List<Long> ownerIds = candidates.stream()
                .map(WebhookEventRepository.ExpiredEventRow::ownerId)
                .distinct()
                .sorted(Comparator.naturalOrder())
                .toList();
        for (Long ownerId : ownerIds) {
            users.findByIdForUpdate(ownerId)
                    .orElseThrow(() -> new IllegalStateException(
                            "O proprietário de um evento expirado não foi encontrado."));
        }

        List<Long> candidateIds = candidates.stream()
                .map(WebhookEventRepository.ExpiredEventRow::id)
                .toList();
        List<WebhookEventRepository.ExpiredEventRow> expired =
                events.findExpiredEventBatchByIds(candidateIds, retentionDays);
        if (expired.isEmpty()) {
            return 0;
        }

        Map<Long, long[]> usageByOwner = new HashMap<>();
        for (WebhookEventRepository.ExpiredEventRow row : expired) {
            long[] usage = usageByOwner.computeIfAbsent(row.ownerId(), ignored -> new long[2]);
            usage[0]++;
            usage[1] += row.contentLength();
        }

        List<Long> expiredIds = expired.stream()
                .map(WebhookEventRepository.ExpiredEventRow::id)
                .toList();
        int deleted = events.deleteByIds(expiredIds);
        if (deleted != expired.size()) {
            throw new IllegalStateException(
                    "A quantidade de eventos removidos pela retenção não corresponde às linhas bloqueadas.");
        }

        usageByOwner.entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .forEach(entry -> events.decreaseStorageUsage(
                        entry.getKey(),
                        entry.getValue()[0],
                        entry.getValue()[1]
                ));
        return deleted;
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
