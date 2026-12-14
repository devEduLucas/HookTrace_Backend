package com.hooktrace.dashboard;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class DashboardRepository {

    private final JdbcTemplate jdbcTemplate;

    public DashboardRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public DashboardCounts findCounts(long userId, Instant from, Instant to) {
        Long endpoints = jdbcTemplate.queryForObject("""
                SELECT COUNT(*) FROM webhook_endpoints WHERE user_id = ?
                """, Long.class, userId);
        Long events = jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                  FROM webhook_events event
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE endpoint.user_id = ?
                   AND event.received_at >= ?
                   AND event.received_at < ?
                """, Long.class, userId, Timestamp.from(from), Timestamp.from(to));
        Long replayAttempts = jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                  FROM replay_attempts attempt
                  JOIN webhook_events event ON event.id = attempt.event_id
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE endpoint.user_id = ?
                   AND attempt.attempted_at >= ?
                   AND attempt.attempted_at < ?
                """, Long.class, userId, Timestamp.from(from), Timestamp.from(to));
        Long successful = jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                  FROM replay_attempts attempt
                  JOIN webhook_events event ON event.id = attempt.event_id
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE endpoint.user_id = ?
                   AND attempt.successful = TRUE
                   AND attempt.attempted_at >= ?
                   AND attempt.attempted_at < ?
                """, Long.class, userId, Timestamp.from(from), Timestamp.from(to));

        long endpointCount = endpoints == null ? 0 : endpoints;
        long eventCount = events == null ? 0 : events;
        long replayCount = replayAttempts == null ? 0 : replayAttempts;
        long successCount = successful == null ? 0 : successful;
        return new DashboardCounts(
                endpointCount,
                eventCount,
                replayCount,
                successCount,
                replayCount - successCount
        );
    }

    public List<DailyEventRow> findEventsByDay(long userId, Instant from, Instant to) {
        return jdbcTemplate.query("""
                SELECT DATE(event.received_at) AS event_date, COUNT(*) AS total
                  FROM webhook_events event
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE endpoint.user_id = ?
                   AND event.received_at >= ?
                   AND event.received_at < ?
                 GROUP BY DATE(event.received_at)
                 ORDER BY event_date
                """, (resultSet, rowNumber) -> new DailyEventRow(
                resultSet.getDate("event_date").toLocalDate(),
                resultSet.getLong("total")
        ), userId, Timestamp.from(from), Timestamp.from(to));
    }

    public List<RecentEventRow> findRecentEvents(long userId, Instant from, Instant to) {
        return jdbcTemplate.query("""
                SELECT event.id,
                       event.endpoint_id,
                       endpoint.name AS endpoint_name,
                       event.http_method,
                       event.content_type,
                       event.content_length,
                       event.received_at
                  FROM webhook_events event
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE endpoint.user_id = ?
                   AND event.received_at >= ?
                   AND event.received_at < ?
                 ORDER BY event.received_at DESC, event.id DESC
                 LIMIT 10
                """, (resultSet, rowNumber) -> new RecentEventRow(
                resultSet.getLong("id"),
                resultSet.getLong("endpoint_id"),
                resultSet.getString("endpoint_name"),
                resultSet.getString("http_method"),
                resultSet.getString("content_type"),
                resultSet.getLong("content_length"),
                resultSet.getTimestamp("received_at").toInstant()
        ), userId, Timestamp.from(from), Timestamp.from(to));
    }

    public List<RecentReplayRow> findRecentReplays(long userId, Instant from, Instant to) {
        return jdbcTemplate.query("""
                SELECT attempt.id,
                       attempt.event_id,
                       attempt.response_status,
                       attempt.duration_ms,
                       attempt.successful,
                       attempt.error_code,
                       attempt.attempted_at
                  FROM replay_attempts attempt
                  JOIN webhook_events event ON event.id = attempt.event_id
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE endpoint.user_id = ?
                   AND attempt.attempted_at >= ?
                   AND attempt.attempted_at < ?
                 ORDER BY attempt.attempted_at DESC, attempt.id DESC
                 LIMIT 10
                """, (resultSet, rowNumber) -> {
            int status = resultSet.getInt("response_status");
            Integer responseStatus = resultSet.wasNull() ? null : status;
            return new RecentReplayRow(
                    resultSet.getLong("id"),
                    resultSet.getLong("event_id"),
                    responseStatus,
                    resultSet.getLong("duration_ms"),
                    resultSet.getBoolean("successful"),
                    resultSet.getString("error_code"),
                    resultSet.getTimestamp("attempted_at").toInstant()
            );
        }, userId, Timestamp.from(from), Timestamp.from(to));
    }

    public record DashboardCounts(
            long endpoints,
            long events,
            long replayAttempts,
            long successfulReplays,
            long failedReplays
    ) {
    }

    public record DailyEventRow(LocalDate date, long total) {
    }

    public record RecentEventRow(
            long id,
            long endpointId,
            String endpointName,
            String httpMethod,
            String contentType,
            long contentLength,
            Instant receivedAt
    ) {
    }

    public record RecentReplayRow(
            long id,
            long eventId,
            Integer responseStatus,
            long durationMs,
            boolean successful,
            String errorCode,
            Instant attemptedAt
    ) {
    }
}
