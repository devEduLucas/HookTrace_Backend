package com.hooktrace.dashboard;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.hooktrace.dashboard.DashboardDtos.DailyEventCount;
import com.hooktrace.dashboard.DashboardDtos.DashboardResponse;
import com.hooktrace.dashboard.DashboardDtos.DashboardTotals;
import com.hooktrace.dashboard.DashboardDtos.RecentEvent;
import com.hooktrace.dashboard.DashboardDtos.RecentReplay;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class DashboardService {

    private static final Duration DEFAULT_PERIOD = Duration.ofDays(7);
    private static final Duration MAX_PERIOD = Duration.ofDays(90);

    private final DashboardRepository repository;

    public DashboardService(DashboardRepository repository) {
        this.repository = repository;
    }

    public DashboardResponse get(long userId, Instant requestedFrom, Instant requestedTo) {
        Instant now = Instant.now();
        Instant to = requestedTo == null ? now : requestedTo;
        Instant from = requestedFrom == null ? to.minus(DEFAULT_PERIOD) : requestedFrom;

        if (!from.isBefore(to)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "O início do período deve ser anterior ao fim.");
        }
        try {
            if (Duration.between(from, to).compareTo(MAX_PERIOD) > 0) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "O período máximo do Dashboard é de 90 dias.");
            }
        } catch (ArithmeticException exception) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Período informado inválido.");
        }
        if (to.isAfter(now.plusSeconds(60))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "O fim do período não pode estar no futuro.");
        }

        DashboardRepository.DashboardCounts counts = repository.findCounts(userId, from, to);
        Map<LocalDate, Long> dailyCounts = new HashMap<>();
        for (DashboardRepository.DailyEventRow row : repository.findEventsByDay(userId, from, to)) {
            dailyCounts.put(row.date(), row.total());
        }

        LocalDate firstDay = from.atZone(ZoneOffset.UTC).toLocalDate();
        LocalDate lastDay = to.minusNanos(1).atZone(ZoneOffset.UTC).toLocalDate();
        List<DailyEventCount> eventsByDay = new ArrayList<>();
        for (LocalDate date = firstDay; !date.isAfter(lastDay); date = date.plusDays(1)) {
            eventsByDay.add(new DailyEventCount(date, dailyCounts.getOrDefault(date, 0L)));
        }

        List<RecentEvent> recentEvents = repository.findRecentEvents(userId, from, to).stream()
                .map(row -> new RecentEvent(
                        row.id(), row.endpointId(), row.endpointName(), row.httpMethod(),
                        row.contentType(), row.contentLength(), row.receivedAt()
                ))
                .toList();
        List<RecentReplay> recentReplays = repository.findRecentReplays(userId, from, to).stream()
                .map(row -> new RecentReplay(
                        row.id(), row.eventId(), row.responseStatus(), row.durationMs(),
                        row.successful(), row.errorCode(), row.attemptedAt()
                ))
                .toList();

        return new DashboardResponse(
                from,
                to,
                new DashboardTotals(
                        counts.endpoints(),
                        counts.events(),
                        counts.replayAttempts(),
                        counts.successfulReplays(),
                        counts.failedReplays()
                ),
                eventsByDay,
                recentEvents,
                recentReplays
        );
    }
}
