package com.hooktrace.dashboard;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

public final class DashboardDtos {

    private DashboardDtos() {
    }

    public record DashboardResponse(
            Instant from,
            Instant to,
            DashboardTotals totals,
            List<DailyEventCount> eventsByDay,
            List<RecentEvent> recentEvents,
            List<RecentReplay> recentReplays
    ) {
    }

    public record DashboardTotals(
            long endpoints,
            long events,
            long replayAttempts,
            long successfulReplays,
            long failedReplays
    ) {
    }

    public record DailyEventCount(LocalDate date, long total) {
    }

    public record RecentEvent(
            long id,
            long endpointId,
            String endpointName,
            String httpMethod,
            String contentType,
            long contentLength,
            Instant receivedAt
    ) {
    }

    public record RecentReplay(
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
